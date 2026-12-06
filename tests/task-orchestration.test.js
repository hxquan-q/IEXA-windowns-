const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { TaskPlanStore } = require('../dist/main/agent/TaskPlanStore');
const { ToolRuntime } = require('../dist/main/runtime/ToolRuntime');
const { SubAgentManager } = require('../dist/main/runtime/SubAgentManager');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-orchestration-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const plan = new TaskPlanStore({ directory: path.join(dir, 'plans'), rootSessionId: 'root' });
  const runtime = new ToolRuntime({
    workspaceDir: dir, memoryDir: dir, memoryEnabled: false, plan, evidenceRootSessionId: 'root',
    jobBridge: { list: () => [], output: () => null },
  });
  runtime.registerDefaults();
  const signal = new AbortController().signal;
  const call = (args, sessionId = 'root', toolCallId = `call-${Math.random()}`) => runtime.execute('task_plan', args, { signal, sessionId, toolCallId, workspaceDir: dir });
  return { dir, plan, runtime, call, signal };
}

function childrenFactory(calls) {
  return () => ({
    initialize: async () => {},
    seedHistoryFromChat: () => {},
    setSessionContext: () => {},
    contextSnapshot: () => '',
    setPermissionMode: () => {},
    toolDefinitions: () => [],
    cancel: () => {},
    run: async ({ message, callbacks }) => {
      calls.push(message);
      callbacks.onTextDelta('done', `done:${message.slice(0, 20)}`);
      callbacks.onDone('endTurn');
    },
  });
}

test('task_plan tool enforces root-only creation and dependency order', async t => {
  const { plan, call } = fixture(t);
  const created = await call({ tool_title: 'Plan release', action: 'create', title: 'Release', objective: 'ship', tasks: [
    { key: 'recon', title: 'Map the workspace', role: 'recon' },
    { key: 'audit', title: 'Audit the change', role: 'auditor', depends_on: ['recon'] },
  ] });
  assert.equal(created.success, true);
  assert.match(created.output, /`audit`/);
  assert.match(plan.format(), /pending/);

  const gated = await call({ tool_title: 'Start audit', action: 'update', task_id: 'audit', status: 'in_progress' });
  assert.equal(gated.success, false);
  assert.match(gated.output, /依赖尚未完成/);

  const childCreate = await call({ tool_title: 'Child create', action: 'create', tasks: [{ title: 'x' }] }, 'child');
  assert.equal(childCreate.success, false);
  assert.match(childCreate.output, /只有主代理/);

  const next = await call({ tool_title: 'Ready tasks', action: 'next' }, 'child');
  assert.equal(next.success, true);
  assert.match(next.output, /`recon`/);

  await call({ tool_title: 'Finish recon', action: 'update', task_id: 'recon', status: 'completed', note: 'mapped 12 files' });
  const ready = await call({ tool_title: 'Ready tasks', action: 'next' });
  assert.match(ready.output, /`audit`/);
  assert.match(ready.output, /mapped 12 files/);
  assert.equal(plan.find('audit').status, 'ready');
});

test('a child can only update the task assigned to it', async t => {
  const { plan, call } = fixture(t);
  await call({ tool_title: 'Plan', action: 'create', tasks: [{ key: 'one', title: 'One' }, { key: 'two', title: 'Two' }] });
  plan.bindTask('one', 'child-1', 'root');
  const foreign = await call({ tool_title: 'Update two', action: 'update', task_id: 'two', status: 'completed' }, 'child-2');
  assert.equal(foreign.success, false);
  assert.match(foreign.output, /分配给自己的任务/);
  const own = await call({ tool_title: 'Finish one', action: 'update', task_id: 'one', status: 'completed', note: 'checked' }, 'child-1');
  assert.equal(own.success, true);
  assert.equal(plan.find('one').status, 'completed');
  assert.equal(plan.find('two').status, 'ready');
  const resumeByChild = await call({ tool_title: 'Resume', action: 'resume', task_id: 'one' }, 'child-1');
  assert.equal(resumeByChild.success, false);
  assert.match(resumeByChild.output, /只有主代理/);
});

test('spawn_agent task_id binds a ready task, inherits its role and dependency notes', async t => {
  const { dir, plan, call } = fixture(t);
  await call({ tool_title: 'Plan', action: 'create', title: 'Audit', tasks: [
    { key: 'recon', title: 'Map entry points', role: 'recon' },
    { key: 'audit', title: 'Audit the change', objective: 'verify the patch', role: 'auditor', depends_on: ['recon'] },
    { key: 'later', title: 'Report', role: 'reporter', depends_on: ['audit'] },
  ] });
  await call({ tool_title: 'Recon done', action: 'update', task_id: 'recon', status: 'completed', note: 'mapped cli.ts' });
  assert.equal(plan.find('audit').status, 'ready');

  const prompts = [];
  const manager = new SubAgentManager({
    rootSessionId: 'root', directory: path.join(dir, 'subagents'), model: 'fixture', workspaceDir: dir,
    rootContext: () => '', plan: { taskForAgent: id => plan.taskForAgent(id), bindTask: (id, agentId, actor) => plan.bindTask(id, agentId, actor) },
    factory: childrenFactory(prompts),
  });
  t.after(async () => { manager.cancelAll(); await manager.settleAll(); });
  const definitions = manager.definitions('root');
  const spawn = definitions.find(definition => definition.name === 'spawn_agent');
  const context = { signal: new AbortController().signal, sessionId: 'root', toolCallId: 'spawn-1', workspaceDir: dir };

  const pending = await spawn.execute({ message: 'inspect later task', task_id: 'later' }, context).then(result => result, error => ({ success: false, output: String(error.message) }));
  assert.equal(pending.success, false);
  assert.match(pending.output, /only ready tasks/);

  const result = await spawn.execute({ message: 'check the patch', task_id: 'audit', nickname: 'auditor' }, context);
  assert.equal(result.success, true);
  const child = JSON.parse(result.output);
  assert.equal(child.role, 'auditor');
  const record = manager.detail(child.id);
  assert.match(record.prompt, /^任务 audit：Audit the change/);
  assert.match(record.prompt, /目标：verify the patch/);
  assert.match(record.prompt, /已完成依赖：\n- recon · Map entry points — mapped cli\.ts/);
  assert.match(record.prompt, /check the patch/);
  assert.equal(plan.find('audit').status, 'in_progress');
  assert.equal(plan.find('audit').assignedAgentId, child.id);

  await manager.wait('root', [child.id], 2000);
  await manager.settleAll();
  assert.equal(manager.detail(child.id).status, 'completed');
  assert.equal(prompts.length, 1);

  const blocked = plan.reconcileAgents(manager.list(), 'root');
  assert.equal(blocked.length, 1);
  assert.equal(plan.find('audit').status, 'blocked');
});

test('orchestrate_agents rejects a non-ready task before spawning any child', async t => {
  const { dir, plan } = fixture(t);
  plan.create({ title: 'Fan out', tasks: [{ key: 'a', title: 'A' }, { key: 'b', title: 'B', depends_on: ['a'] }] }, 'root');
  const prompts = [];
  const manager = new SubAgentManager({
    rootSessionId: 'root', directory: path.join(dir, 'subagents-fanout'), model: 'fixture', workspaceDir: dir,
    rootContext: () => '', plan: { taskForAgent: id => plan.taskForAgent(id), bindTask: (id, agentId, actor) => plan.bindTask(id, agentId, actor) },
    factory: childrenFactory(prompts),
  });
  t.after(async () => { manager.cancelAll(); await manager.settleAll(); });
  const orchestrate = manager.definitions('root').find(definition => definition.name === 'orchestrate_agents');
  const context = { signal: new AbortController().signal, sessionId: 'root', toolCallId: 'fanout-1', workspaceDir: dir };
  await assert.rejects(orchestrate.execute({ tasks: [
    { message: 'run A', task_id: 'a' },
    { message: 'run B', task_id: 'b' },
  ] }, context), /only ready tasks/);
  assert.equal(manager.list().length, 0);
  assert.equal(plan.find('a').status, 'ready');
});

test('tool_catalog reports registered tools and this conversation execution stats', async t => {
  const { runtime, call } = fixture(t);
  await call({ tool_title: 'Plan', action: 'create', tasks: [{ key: 'one', title: 'One' }] });
  const catalog = await runtime.execute('tool_catalog', { tool_title: 'Inspect tools' }, {
    signal: new AbortController().signal, sessionId: 'root', toolCallId: 'catalog-1', workspaceDir: process.cwd(),
  });
  assert.equal(catalog.success, true);
  assert.match(catalog.output, /## 工具目录/);
  assert.match(catalog.output, /`task_plan` \| medium \| [1-9]\d* \| 0 \|/);
  assert.match(catalog.output, /`tool_catalog`/);
  assert.match(catalog.output, /`shell_execute` \| high \| 0/);
  assert.match(catalog.output, /本对话尚未使用/);
});
