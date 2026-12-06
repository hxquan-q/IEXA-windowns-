const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { AgentRuntime } = require('../dist/main/runtime/AgentRuntime');
const { TaskPlanStore } = require('../dist/main/agent/TaskPlanStore');
const { EvidenceStore } = require('../dist/main/context/EvidenceStore');

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

function runtimeOptions(directory) {
  const workspaceDir = path.join(directory, 'workspace');
  fs.mkdirSync(workspaceDir, { recursive: true });
  return {
    directory: workspaceDir,
    options: {
      sessionId: 'root', workspaceDir, memoryDir: path.join(directory, 'memory'), memoryEnabled: false,
      provider: {
        name: 'fixture', model: 'fixture', defaultMaxTokens: 512,
        async *streamMessage() {
          yield { type: 'textDelta', text: 'done' };
          yield { type: 'done', stopReason: 'endTurn' };
        },
      },
      contextWindow: 200_000, maxTokens: 512,
      subAgentDir: path.join(directory, 'subagents'), planDir: path.join(directory, 'plans'),
    },
  };
}

async function waitFor(store, sessionId, count) {
  for (let attempt = 0; attempt < 400; attempt++) {
    const records = await store.read(sessionId);
    if (records.length >= count) return records;
    await pause(10);
  }
  return store.read(sessionId);
}

test('restart recovery releases a bound task and records it in the evidence timeline', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-recovery-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const { options } = runtimeOptions(directory);
  const before = new TaskPlanStore({ directory: options.planDir, rootSessionId: 'root' });
  before.create({ title: 'Recover', tasks: [{ key: 'audit', title: 'Audit the change' }] }, 'root');
  before.bindTask('audit', 'ghost-agent', 'root');

  const runtime = new AgentRuntime(options);
  t.after(async () => { runtime.cancel(); await runtime.settleBackground(); });

  const store = new EvidenceStore(path.join(options.workspaceDir, '.iexa-artifacts', 'evidence'));
  const records = await waitFor(store, 'root', 2);
  assert.ok(records.length >= 2, `expected recovery evidence, got ${records.length}`);
  assert.ok(records.every(record => record.kind === 'task'));
  assert.deepEqual(records.map(record => record.status), ['interrupted', 'ready']);
  assert.deepEqual(records.map(record => record.subjectId), ['audit', 'audit']);
  assert.equal(store.verify(records).ok, true);

  const recovered = TaskPlanStore.read(options.planDir, 'root');
  assert.equal(recovered.tasks[0].status, 'ready');
  assert.equal(recovered.tasks[0].assignedAgentId, undefined);
  assert.match(recovered.tasks[0].note, /子代理记录不存在/);

  const report = await store.report('root', runtime.getSubAgents()?.list() || [], recovered);
  const markdown = fs.readFileSync(report.path, 'utf8');
  assert.equal(report.verified, true);
  assert.match(markdown, /## Execution timeline/);
  assert.match(markdown, /## Task plan/);
  assert.match(markdown, /\| task \| `root` \| task_plan \| `audit` · Audit the change \| interrupted \|/);
  assert.match(markdown, /\| task \| `root` \| task_plan \| `audit` · Audit the change \| ready \|/);
});

test('a completed child blocks its bound task and the transition joins the audited timeline', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-child-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const { options } = runtimeOptions(directory);
  const plan = new TaskPlanStore({ directory: options.planDir, rootSessionId: 'root' });
  plan.create({ title: 'Delegate', tasks: [{ key: 'audit', title: 'Audit the change', role: 'auditor' }] }, 'root');

  const runtime = new AgentRuntime(options);
  t.after(async () => { runtime.cancel(); await runtime.settleBackground(); });
  const runtimePlan = runtime.getTaskPlan();
  const manager = runtime.getSubAgents();
  const child = manager.spawn('root', 'run the audit', false, 'worker', 'auditor', 'audit');
  assert.equal(runtimePlan.find('audit').status, 'in_progress');
  assert.equal(runtimePlan.find('audit').assignedAgentId, child.id);

  await manager.wait('root', [child.id], 3000);
  await manager.settleAll();
  for (let attempt = 0; attempt < 400 && runtimePlan.find('audit').status !== 'blocked'; attempt++) await pause(10);
  assert.equal(manager.detail(child.id).status, 'completed');
  assert.equal(runtimePlan.find('audit').status, 'blocked');
  assert.equal(runtimePlan.find('audit').assignedAgentId, undefined);
  assert.match(runtimePlan.find('audit').note, /核对输出与证据/);

  const store = new EvidenceStore(path.join(options.workspaceDir, '.iexa-artifacts', 'evidence'));
  const records = await waitFor(store, 'root', 2);
  const taskRecords = records.filter(record => record.kind === 'task');
  const agentRecords = records.filter(record => record.kind === 'agent');
  assert.ok(taskRecords.some(record => record.status === 'in_progress'), 'bind transition missing');
  assert.ok(taskRecords.some(record => record.status === 'blocked'), 'completion reconciliation missing');
  assert.ok(agentRecords.some(record => record.status === 'completed'), 'agent completion missing from the timeline');
  assert.ok(agentRecords.every(record => record.subjectId === child.id && record.tool === 'subagent'));
  assert.ok(taskRecords.every(record => record.subjectId === 'audit' && record.tool === 'task_plan'));
  assert.equal(store.verify(records).ok, true);
});
