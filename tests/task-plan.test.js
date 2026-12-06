const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { TaskPlanStore } = require('../dist/main/agent/TaskPlanStore');

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-plan-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new TaskPlanStore({ directory: dir, rootSessionId: 'root', now: () => 1_000 });
  return { dir, store };
}

test('task plan gates dependencies, promotes ready tasks and carries dependency context', async t => {
  const { store } = fixture(t);
  const plan = store.create({ title: 'Release', objective: 'ship a verified change', tasks: [
    { key: 'recon', title: 'Map the workspace', role: 'recon' },
    { key: 'audit', title: 'Audit the change', role: 'auditor', depends_on: ['recon'] },
    { key: 'report', title: 'Draft the report', role: 'reporter', depends_on: ['audit'] },
  ] }, 'root');
  assert.deepEqual(plan.tasks.map(task => [task.id, task.status]), [['recon', 'ready'], ['audit', 'pending'], ['report', 'pending']]);
  assert.match(store.format(), /完成 0\/3/);

  assert.throws(() => store.update('audit', { status: 'in_progress' }, 'root'), /依赖尚未完成/);
  assert.throws(() => store.update('audit', { status: 'completed' }, 'root'), /依赖尚未完成/);

  store.update('recon', { status: 'in_progress' }, 'root');
  store.update('recon', { status: 'completed', note: 'mapped 12 files' }, 'root');
  assert.equal(store.find('audit').status, 'ready');
  assert.match(store.format(), /完成 1\/3/);
  assert.match(store.formatNext(), /audit/);
  assert.match(store.formatNext(), /mapped 12 files/);

  const assignment = store.taskForAgent('audit');
  assert.equal(assignment.status, 'ready');
  assert.equal(assignment.role, 'auditor');
  assert.match(assignment.dependencyNotes[0], /`?recon`?.*mapped 12 files/);
  assert.equal(store.taskForAgent('missing'), null);
});

test('restart marks running tasks interrupted, releases dead agents and resumes them', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-plan-restart-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const first = new TaskPlanStore({ directory: dir, rootSessionId: 'root', now: () => 2_000 });
  first.create({ title: 'Build', tasks: [{ key: 'build', title: 'Build the package' }] }, 'root');
  const bound = first.bindTask('build', 'child-1', 'root');
  assert.equal(bound.status, 'in_progress');
  assert.equal(bound.assignedAgentId, 'child-1');
  assert.throws(() => first.bindTask('build', 'child-2', 'root'), /只有 ready 任务/);

  const reopened = new TaskPlanStore({ directory: dir, rootSessionId: 'root', now: () => 3_000 });
  const recovered = reopened.recover('root');
  assert.equal(recovered.length, 1);
  assert.equal(reopened.find('build').status, 'interrupted');
  assert.match(reopened.find('build').note, /进程已重启/);
  assert.equal(reopened.find('build').assignedAgentId, 'child-1');

  const released = reopened.reconcileAgents([{ id: 'child-1', status: 'interrupted' }], 'root');
  assert.equal(released.length, 1);
  assert.equal(reopened.find('build').status, 'ready');
  assert.equal(reopened.find('build').assignedAgentId, undefined);
  assert.match(reopened.find('build').note, /已释放/);

  const resumed = reopened.resume('build', 'root', 'retry after restart');
  assert.equal(resumed.status, 'ready');
  assert.equal(resumed.note, 'retry after restart');
  assert.equal(reopened.recover('root').length, 0);
});

test('a completed child blocks its task for parent review instead of silently re-running it', async t => {
  const { store } = fixture(t);
  store.create({ tasks: [{ key: 'check', title: 'Check output' }] }, 'root');
  store.bindTask('check', 'child-9', 'root');
  const blocked = store.reconcileAgents([{ id: 'child-9', status: 'completed' }], 'root');
  assert.equal(blocked.length, 1);
  assert.equal(store.find('check').status, 'blocked');
  assert.match(store.find('check').note, /核对输出与证据/);
  assert.equal(store.reconcileAgents([{ id: 'child-9', status: 'completed' }], 'root').length, 0);
  assert.equal(store.resume('check', 'root').status, 'ready');
  assert.equal(store.find('check').assignedAgentId, undefined);
});

test('invalid task plans are rejected without replacing the saved plan', async t => {
  const { dir, store } = fixture(t);
  assert.throws(() => store.create({ tasks: [{ key: 'a', title: 'A' }, { key: 'b', title: 'B', depends_on: ['a', 'a'] }] }, 'root'), /依赖/);
  assert.equal(store.get(), null);
  assert.throws(() => store.create({ tasks: [{ key: 'a', title: 'A', depends_on: ['ghost'] }] }, 'root'), /依赖/);
  assert.throws(() => store.create({ tasks: [{ key: 'a', title: 'A', depends_on: ['b'] }, { key: 'b', title: 'B', depends_on: ['a'] }] }, 'root'), /依赖形成环/);
  assert.throws(() => store.create({ tasks: [{ key: 'dup', title: 'A' }, { key: 'dup', title: 'B' }] }, 'root'), /重复/);
  assert.throws(() => store.create({ tasks: [{ title: 'A', role: 'attacker' }] }, 'root'), /角色未知/);

  store.create({ tasks: [{ key: 'a', title: 'A' }] }, 'root');
  assert.throws(() => store.create({ tasks: [{ key: 'b', title: 'B' }] }, 'root'), /replace=true/);
  const replaced = store.create({ replace: true, tasks: [{ key: 'c', title: 'C' }] }, 'root');
  assert.deepEqual(replaced.tasks.map(task => task.id), ['c']);

  const file = TaskPlanStore.storePath(dir, 'root');
  fs.writeFileSync(file, JSON.stringify({ version: 1, rootSessionId: 'root', title: 'bad', objective: '', createdAt: 1, updatedAt: 1, revision: 1, tasks: 'not-an-array' }));
  const before = fs.readFileSync(file, 'utf8');
  assert.throws(() => new TaskPlanStore({ directory: dir, rootSessionId: 'root' }), /结构异常/);
  assert.equal(fs.readFileSync(file, 'utf8'), before);
  assert.throws(() => TaskPlanStore.read(dir, 'root'), /结构异常/);
  const other = TaskPlanStore.read(dir, 'another-root');
  assert.equal(other, null);
});

test('auto ids, keyed ids and role validation stay stable across add and reload', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-task-plan-ids-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new TaskPlanStore({ directory: dir, rootSessionId: 'root' });
  const created = store.create({ tasks: [{ title: 'First' }] }, 'root');
  assert.equal(created.tasks[0].id, 't1');
  const added = store.add({ tasks: [{ title: 'Second', depends_on: ['t1'] }, { key: 'review', title: 'Review', role: 'verifier' }] }, 'root');
  assert.deepEqual(added.tasks.map(task => task.id), ['t1', 't2', 'review']);
  assert.deepEqual(added.tasks[1].dependsOn, ['t1']);

  const reopened = new TaskPlanStore({ directory: dir, rootSessionId: 'root' });
  assert.deepEqual(reopened.get().tasks.map(task => [task.id, task.role, task.dependsOn]),
    [['t1', 'general', []], ['t2', 'general', ['t1']], ['review', 'verifier', []]]);
  const next = reopened.add({ tasks: [{ title: 'Third' }] }, 'root');
  assert.equal(next.tasks.at(-1).id, 't3');
  assert.throws(() => reopened.add({ tasks: [{ key: 'review', title: 'Duplicate' }] }, 'root'), /重复/);
});
