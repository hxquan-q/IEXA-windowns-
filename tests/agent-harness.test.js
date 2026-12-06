const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { AgentLoop } = require('../dist/main/agent/AgentLoop');
const { ToolRuntime } = require('../dist/main/runtime/ToolRuntime');
const { BudgetManager } = require('../dist/main/runtime/BudgetManager');

const noop = () => {};

function callbacks(overrides = {}) {
  return {
    onTextDelta: noop,
    onThinkingDelta: noop,
    onToolCallStart: noop,
    onToolInputDelta: noop,
    onToolCallComplete: noop,
    onToolResult: noop,
    onUsage: noop,
    onContext: noop,
    onError: (error) => { throw new Error(error); },
    onDone: noop,
    onCancelled: noop,
    ...overrides,
  };
}

function makeLoop(provider, maxTurns, toolRuntimeOverrides = {}) {
  const runSignal = new AbortController().signal;
  return new AgentLoop({
    sessionId: 'harness-fixture',
    workspaceDir: process.cwd(),
    memoryDir: process.cwd(),
    memoryEnabled: false,
    provider,
    toolRuntime: {
      initialize: async () => {},
      beginTurn: () => {},
      getBudget: () => ({ maxTurns }),
      recordInputTokens: noop,
      isParallelSafe: () => false,
      execute: async () => ({ success: true, output: 'TOOL_OUTPUT' }),
      ...toolRuntimeOverrides,
    },
    contextWindow: 200_000,
    maxTokens: 512,
    getAbortSignal: () => runSignal,
  });
}

test('maxTokens continuation resumes the partial answer without spending another primary turn', async () => {
  const requests = [];
  const provider = {
    name: 'fixture',
    model: 'fixture',
    defaultMaxTokens: 512,
    async *streamMessage(messages) {
      requests.push(JSON.parse(JSON.stringify(messages)));
      if (requests.length === 1) {
        yield { type: 'textDelta', text: 'first half' };
        yield { type: 'done', stopReason: 'maxTokens' };
        return;
      }
      yield { type: 'textDelta', text: ' second half' };
      yield { type: 'done', stopReason: 'endTurn' };
    },
  };
  const done = [];
  const loop = makeLoop(provider, 1);

  await loop.run('write a long answer', [], callbacks({ onDone: (reason) => done.push(reason) }));

  assert.deepEqual(done, ['endTurn']);
  assert.equal(requests.length, 2);
  const second = requests[1];
  assert.ok(second.some((message) => message.role === 'assistant'
    && (message.parts || []).some((part) => part.type === 'text' && part.text === 'first half')));
  assert.equal(second[second.length - 1].role, 'user');
  assert.match(second[second.length - 1].parts[0].text, /Resume directly/);
});

test('max turns enters a bounded settlement phase and blocks mutating tools', async () => {
  const requests = [];
  const requestTools = [];
  const executed = [];
  const provider = {
    name: 'fixture',
    model: 'fixture',
    defaultMaxTokens: 512,
    async *streamMessage(messages, _system, tools) {
      requests.push(JSON.parse(JSON.stringify(messages)));
      requestTools.push((tools || []).map((tool) => tool.name));
      if (requests.length === 1) {
        yield { type: 'toolCallComplete', id: 'primary-shell', name: 'shell_execute', args: { command: 'echo primary' } };
        yield { type: 'done', stopReason: 'toolUse' };
        return;
      }
      if (requests.length === 2) {
        yield { type: 'toolCallComplete', id: 'settlement-shell', name: 'shell_execute', args: { command: 'echo forbidden' } };
        yield { type: 'done', stopReason: 'toolUse' };
        return;
      }
      yield { type: 'textDelta', text: 'checkpoint: primary work is complete' };
      yield { type: 'done', stopReason: 'endTurn' };
    },
  };
  const errors = [];
  const toolResults = [];
  const loop = makeLoop(provider, 1, {
    execute: async (name, args) => {
      executed.push([name, args.command]);
      return { success: true, output: `ran:${args.command}` };
    },
  });
  const tools = [
    { name: 'shell_execute', description: 'run shell', parameters: {}, required: [] },
    { name: 'grep', description: 'search', parameters: {}, required: [] },
  ];

  await loop.run('do work', tools, callbacks({
    onError: (error) => errors.push(error),
    onToolResult: (id, result) => toolResults.push([id, result.output]),
  }));

  assert.equal(errors.length, 1);
  assert.match(errors[0], /maximum agent turns/);
  assert.deepEqual(executed, [['shell_execute', 'echo primary']], 'settlement must not execute the hidden mutating tool');
  assert.deepEqual(requestTools[0], ['shell_execute', 'grep']);
  assert.deepEqual(requestTools[1], ['grep'], 'the settlement request hides mutating tools');
  assert.ok(requests[1].some((message) => message.role === 'user'
    && (message.parts || []).some((part) => part.type === 'text' && /Maximum primary agent turns reached/.test(part.text))));
  assert.ok(toolResults.some(([id, output]) => id === 'settlement-shell' && /disabled during the max-turns settlement/.test(output)));
});

test('input-aware parallel safety is fail-closed when the probe throws', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-harness-'));
  const runtime = new ToolRuntime({ workspaceDir: dir, memoryDir: dir, memoryEnabled: false });
  runtime.registerDynamicTool(
    { name: 'probe_tool', description: 'probe', parameters: {}, required: [] },
    async () => ({ success: true, output: 'ok' }),
    {
      parallelSafe: true,
      parallelSafeFor: (args) => {
        if (args.throw) throw new Error('probe failure');
        return args.mode === 'read';
      },
    },
  );

  assert.equal(runtime.isParallelSafe('probe_tool', { mode: 'read' }), true);
  assert.equal(runtime.isParallelSafe('probe_tool', { mode: 'write' }), false);
  assert.equal(runtime.isParallelSafe('probe_tool', { throw: true }), false);
});

test('settlement turns sit outside the exhausted primary turn budget', () => {
  const budget = new BudgetManager({ maxTurns: 1 });
  budget.beginTurn();
  assert.throws(() => budget.beginTurn(), /最大执行轮数/);
  assert.doesNotThrow(() => budget.beginTurn(true));
  assert.doesNotThrow(() => budget.beginTurn(true));
});
