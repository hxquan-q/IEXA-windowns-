const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { EvidenceStore } = require('../dist/main/context/EvidenceStore');
const { ToolRuntime } = require('../dist/main/runtime/ToolRuntime');

test('evidence store appends a verifiable hash chain and generates a markdown report', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-evidence-'));
  const store = new EvidenceStore(path.join(dir, 'evidence'));
  await store.append({ ts: 1, sessionId: 's1', toolCallId: 't1', tool: 'grep', status: 'completed', success: true, durationMs: 2, argsSha256: 'a', outputSha256: 'b', outputChars: 3 });
  await store.append({ ts: 2, sessionId: 's1', toolCallId: 't2', tool: 'file_read', status: 'failed', success: false, durationMs: 4, argsSha256: 'c', outputSha256: 'd', outputChars: 5 });

  const records = await store.read('s1');
  assert.equal(records.length, 2);
  assert.notEqual(records[0].hash, records[1].hash);
  assert.equal(records[1].previousHash, records[0].hash);
  assert.deepEqual(store.verify(records), { ok: true });

  const report = await store.report('s1');
  assert.equal(report.verified, true);
  assert.equal(report.recordCount, 2);
  const markdown = fs.readFileSync(report.path, 'utf8');
  assert.match(markdown, /Hash chains: verified/);
  assert.match(markdown, /file_read/);
});

test('audit report aggregates child-agent evidence chains for the root session', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-evidence-tree-'));
  const store = new EvidenceStore(path.join(dir, 'evidence'));
  await store.append({ ts: 1, sessionId: 'root', rootSessionId: 'root', toolCallId: 'r1', tool: 'spawn_agent', status: 'completed', success: true, durationMs: 1, argsSha256: 'a', outputSha256: 'b', outputChars: 1 });
  await store.append({ ts: 2, sessionId: 'child', rootSessionId: 'root', toolCallId: 'c1', tool: 'file_read', status: 'completed', success: true, durationMs: 1, argsSha256: 'c', outputSha256: 'd', outputChars: 1 });
  await store.append({ ts: 3, sessionId: 'other', rootSessionId: 'other', toolCallId: 'o1', tool: 'file_read', status: 'completed', success: true, durationMs: 1, argsSha256: 'e', outputSha256: 'f', outputChars: 1 });

  const report = await store.report('root', [
    { id: 'child', parentId: 'root', depth: 1, status: 'completed', nickname: 'scanner', prompt: 'inspect safely', output: 'done', inputTokens: 10, outputTokens: 4, createdAt: 1, updatedAt: 2 },
  ]);
  assert.equal(report.recordCount, 2);
  assert.equal(report.verified, true);
  const markdown = fs.readFileSync(report.path, 'utf8');
  assert.match(markdown, /Agent evidence chains: 2/);
  assert.match(markdown, /## Agent task tree/);
  assert.match(markdown, /scanner/);
  assert.match(markdown, /`child`/);
  assert.doesNotMatch(markdown, /`other`/);
});

test('timeline report unifies tool, task and agent events in one verified chain', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-evidence-timeline-'));
  const store = new EvidenceStore(path.join(dir, 'evidence'));
  await store.append({ ts: 1, sessionId: 's1', rootSessionId: 's1', toolCallId: 'tool-1', tool: 'file_read', status: 'completed', success: true, durationMs: 3, argsSha256: 'a', outputSha256: 'b', outputChars: 1 });
  await store.append({ ts: 2, sessionId: 's1', rootSessionId: 's1', toolCallId: 'task-1', tool: 'task_plan', status: 'in_progress', success: true, durationMs: 0, argsSha256: 'c', outputSha256: 'd', outputChars: 1, kind: 'task', subjectId: 't1', label: 'Audit the change' });
  await store.append({ ts: 3, sessionId: 's1', rootSessionId: 's1', toolCallId: 'agent-1', tool: 'subagent', status: 'completed', success: true, durationMs: 0, argsSha256: 'e', outputSha256: 'f', outputChars: 1, kind: 'agent', subjectId: 'child-1', label: 'scanner' });

  const records = await store.read('s1');
  assert.deepEqual(store.verify(records), { ok: true });

  const report = await store.report('s1', [], {
    title: 'Release',
    objective: 'ship a verified change',
    tasks: [{ id: 't1', title: 'Audit the change', status: 'in_progress', role: 'auditor', dependsOn: [], assignedAgentId: 'child-1', note: 'running' }],
  });
  assert.equal(report.verified, true);
  const markdown = fs.readFileSync(report.path, 'utf8');
  assert.match(markdown, /## Execution timeline/);
  assert.match(markdown, /## Task plan/);
  assert.match(markdown, /Tool executions: 1/);
  assert.match(markdown, /Task plan events: 1/);
  assert.match(markdown, /Agent lifecycle events: 1/);
  assert.match(markdown, /`t1` · Audit the change/);
  assert.match(markdown, /\| task \| `s1` \| task_plan \|/);
  assert.match(markdown, /\| agent \| `s1` \| subagent \|/);
  assert.match(markdown, /Hash chains: verified/);
});

test('tool runtime records execution evidence before audit_report reads it', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-evidence-runtime-'));
  const runtime = new ToolRuntime({ workspaceDir: dir, memoryDir: dir, memoryEnabled: false });
  runtime.registerDynamicTool(
    { name: 'probe_evidence', description: 'probe', parameters: {}, required: [] },
    async () => ({ output: 'observed output', success: true }),
    { risk: 'low', requiresApproval: false, parallelSafe: false, cancellable: false },
  );
  const signal = new AbortController().signal;
  const result = await runtime.execute('probe_evidence', {}, { signal, sessionId: 'audit-session', toolCallId: 'call-1', workspaceDir: dir });
  assert.equal(result.success, true);

  const store = new EvidenceStore(path.join(dir, '.iexa-artifacts', 'evidence'));
  const records = await store.read('audit-session');
  assert.equal(records.length, 1);
  assert.equal(records[0].tool, 'probe_evidence');
  assert.equal(records[0].status, 'completed');
  assert.equal(store.verify(records).ok, true);

  const report = await store.report('audit-session');
  assert.equal(report.recordCount, 1);
  assert.equal(report.verified, true);
});
