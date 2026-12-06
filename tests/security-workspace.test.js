const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const { ToolRuntime } = require('../dist/main/runtime/ToolRuntime');
const { FindingsStore } = require('../dist/main/context/FindingsStore');
const { EvidenceStore } = require('../dist/main/context/EvidenceStore');

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-security-workspace-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const securityDir = path.join(dir, '.iexa-security');
  let calls = 0;
  const make = (sessionId = 'root') => {
    const runtime = new ToolRuntime({
      workspaceDir: dir, memoryDir: dir, memoryEnabled: false, evidenceRootSessionId: 'root',
      securityDir, permissionMode: 'full', jobBridge: { list: () => [], output: () => null },
    });
    runtime.registerDefaults();
    const signal = new AbortController().signal;
    return (name, args) => runtime.execute(name, args, { signal, sessionId, toolCallId: `security-workspace-${++calls}`, workspaceDir: dir });
  };
  return { dir, call: make(), child: make('child-1') };
}

async function listen(server) {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

async function waitForTraffic(dir, predicate) {
  const runtime = new ToolRuntime({ workspaceDir: dir, memoryDir: dir, memoryEnabled: false, evidenceRootSessionId: 'root',
    securityDir: path.join(dir, '.iexa-security'), permissionMode: 'full', jobBridge: { list: () => [], output: () => null } });
  runtime.registerDefaults();
  const signal = new AbortController().signal;
  for (let attempt = 0; attempt < 200; attempt++) {
    const result = await runtime.execute('traffic', { tool_title: 'poll', action: 'list', limit: 50 }, { signal, sessionId: 'root', toolCallId: `traffic-poll-${attempt}`, workspaceDir: dir });
    if (predicate(result.output)) return result;
    await pause(10);
  }
  return runtime.execute('traffic', { tool_title: 'poll', action: 'list', limit: 50 }, { signal, sessionId: 'root', toolCallId: 'traffic-poll-final', workspaceDir: dir });
}

test('company scope, asset graph, finding lifecycle, coverage and pentest report stay linked', async t => {
  const { dir, call } = fixture(t);
  const authorized = await call('security_scope', {
    tool_title: 'Authorize engagement', action: 'set',
    statement: 'Owned staging environment, authorized by the repository owner.',
    targets: ['https://acme.example', '10.0.0.5'], capabilities: ['scan', 'web', 'defense'],
  });
  assert.equal(authorized.success, true);

  const company = await call('company_scope', { tool_title: 'Set company', action: 'set', company: 'Acme' });
  assert.equal(company.success, true);
  assert.match(company.output, /Acme/);

  await call('asset_graph', { tool_title: 'Add web', action: 'add', value: 'https://acme.example', kind: 'url' });
  const assets = await call('asset_graph', { tool_title: 'Add host', action: 'add', value: '10.0.0.5', kind: 'ip' });
  assert.equal(assets.success, true);
  assert.match(assets.output, /https:\/\/acme\.example/);

  const finding = await call('finding', {
    tool_title: 'Record XSS', action: 'create', severity: 'high', category: 'xss',
    title: 'Reflected marker in q', target: 'https://acme.example', evidence: '响应原样反射无害标记',
    poc: "GET /search?q=<iexa-vuln-marker-9f3a> HTTP/1.1\nHost: acme.example",
  });
  assert.equal(finding.success, true);
  const findingId = finding.output.match(/`(finding_[a-f0-9]+)`/)?.[1];
  assert.ok(findingId, `finding id missing: ${finding.output}`);

  const coverage = await call('coverage', { tool_title: 'Coverage', company: 'Acme' });
  assert.match(coverage.output, /资产：2/);
  assert.match(coverage.output, /已测试：1（50%）/);

  const retested = await call('finding', { tool_title: 'Retest XSS', action: 'retest', finding_id: findingId, result: 'passed', evidence: '复测响应已编码' });
  assert.equal(retested.success, true);
  assert.match(retested.output, /fixed/);

  const list = await call('finding', { tool_title: 'List findings', action: 'list' });
  assert.match(list.output, /fixed/);
  assert.match(list.output, new RegExp(findingId));
  assert.doesNotMatch(list.output, /iexa-vuln-marker-9f3a/);

  const report = await call('pentest_report', { tool_title: 'Pentest report' });
  assert.equal(report.success, true);
  const reportPath = report.output.match(/渗透测试报告已生成：(.+)\n/)?.[1];
  assert.ok(reportPath && fs.existsSync(reportPath), `report missing: ${report.output}`);
  const markdown = fs.readFileSync(reportPath, 'utf8');
  assert.match(markdown, /# 渗透测试报告 — Acme/);
  assert.match(markdown, /## 摘要/);
  assert.match(markdown, /## 范围与授权/);
  assert.match(markdown, /## 资产与覆盖率/);
  assert.match(markdown, /## 漏洞发现/);
  assert.match(markdown, /Reflected marker in q/);
  assert.match(markdown, /iexa-vuln-marker-9f3a/);
  assert.match(markdown, /复测：passed/);
  assert.match(markdown, /## 执行时间线/);
  assert.match(markdown, /## 证据与完整性/);
  assert.match(markdown, /工具\/任务\/代理事件共享同一哈希链：校验通过/);

  const findingStore = new FindingsStore(path.join(dir, '.iexa-security', 'findings'));
  const findings = await findingStore.read('root');
  assert.equal(findingStore.verify(findings).ok, true);
  const evidence = await new EvidenceStore(path.join(dir, '.iexa-artifacts', 'evidence')).read('root');
  assert.ok(evidence.length >= 3);
  assert.doesNotMatch(JSON.stringify(evidence), /iexa-vuln-marker-9f3a/);
});

test('blackboard is shared with child agents while llm pool, usage and health stay inspectable', async t => {
  const { dir, call, child } = fixture(t);
  const written = await call('blackboard', { tool_title: 'Record decision', action: 'set', kind: 'decision', content: '扫描只覆盖已授权 staging 资产' });
  assert.equal(written.success, true);
  const childWrite = await child('blackboard', { tool_title: 'Record fact', action: 'set', kind: 'fact', content: '登录页使用 HTTP Basic，已确认在授权范围内' });
  assert.equal(childWrite.success, true);

  const seen = await child('blackboard', { tool_title: 'Read board', action: 'list' });
  assert.equal(seen.success, true);
  assert.match(seen.output, /staging/);
  assert.match(seen.output, /child-1/);

  const clearedByChild = await child('blackboard', { tool_title: 'Clear board', action: 'clear' });
  assert.equal(clearedByChild.success, false);
  assert.match(clearedByChild.output, /只有主代理/);

  await call('llm_pool', { tool_title: 'Add profile', action: 'add', profile_id: 'profile-a', model: 'fixture-model' });
  const marked = await call('llm_pool', { tool_title: 'Mark profile', action: 'mark', profile_id: 'profile-a', health: 'unhealthy', note: 'provider 502' });
  assert.equal(marked.success, true);
  assert.match(marked.output, /unhealthy/);

  const usage = await call('usage_db', { tool_title: 'Usage status', action: 'status' });
  assert.equal(usage.success, true);
  assert.match(usage.output, /PostgreSQL 用量后端未启用/);

  const health = await call('health', { tool_title: 'Health' });
  assert.equal(health.success, true);
  const snapshot = JSON.parse(health.output);
  assert.equal(snapshot.status, 'ok');
  assert.equal(snapshot.usageBackend, 'local');
  assert.ok(snapshot.assets >= 0);
  assert.ok(Array.isArray(snapshot.pool));
  assert.equal(snapshot.pool[0].profileId, 'profile-a');
});

test('local interception proxy records redacted traffic and stops cleanly', async t => {
  const { dir, call } = fixture(t);
  const target = http.createServer((request, response) => { response.writeHead(200, { 'content-type': 'text/plain', server: 'fixture/1.0' }); response.end(`hello ${request.url}`); });
  const base = await listen(target);
  t.after(() => { target.closeAllConnections?.(); target.close(); });

  const refused = await call('proxy', { tool_title: 'Start without scope', action: 'start' });
  assert.equal(refused.success, false);
  assert.match(refused.output, /未声明授权范围/);

  await call('security_scope', {
    tool_title: 'Authorize proxy', action: 'set', statement: 'Owned loopback web fixture, authorized for interception testing.',
    targets: ['127.0.0.1'], capabilities: ['web'], max_requests_per_second: 20,
  });
  const started = await call('proxy', { tool_title: 'Start proxy', action: 'start' });
  t.after(async () => { await call('proxy', { tool_title: 'Cleanup proxy', action: 'stop' }); });
  assert.equal(started.success, true);
  const proxyPort = Number(started.output.match(/127\.0\.0\.1:(\d+)/)?.[1]);
  assert.ok(proxyPort, started.output);

  const body = await new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port: proxyPort, path: `${base}/hello`, method: 'GET',
      headers: { authorization: 'Bearer secret-token-12345' } }, response => {
      let text = '';
      response.setEncoding('utf8');
      response.on('data', chunk => text += chunk);
      response.on('end', () => resolve(text));
    });
    request.on('error', reject);
    request.end();
  });
  assert.equal(body, 'hello /hello');

  const traffic = await waitForTraffic(dir, output => output.includes('/hello') && output.includes('proxy'));
  assert.equal(traffic.success, true);
  assert.match(traffic.output, /127\.0\.0\.1/);
  assert.doesNotMatch(traffic.output, /secret-token-12345/);
  const trafficId = traffic.output.match(/`(traffic_[a-z0-9_]+)`/)?.[1];
  assert.ok(trafficId, traffic.output);

  const detail = await call('traffic', { tool_title: 'Read traffic', action: 'get', id: trafficId });
  assert.equal(detail.success, true);
  assert.match(detail.output, /\[redacted/);
  assert.doesNotMatch(detail.output, /secret-token-12345/);

  const stopped = await call('proxy', { tool_title: 'Stop proxy', action: 'stop' });
  assert.equal(stopped.success, true);
});

test('ScopeSentry pull/push uses environment credentials and never echoes the token', async t => {
  const { call } = fixture(t);
  const token = 'scopesentry-test-token-123456';
  const requests = [];
  const server = http.createServer((request, response) => {
    requests.push({ url: request.url, authorization: request.headers.authorization });
    if (request.url === '/api/scopes') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ companies: [{ company: 'Acme', assets: [{ value: 'api.acme.example', type: 'host' }, { value: 'https://acme.example', type: 'url' }] }] }));
      return;
    }
    if (request.url === '/api/findings') {
      let text = '';
      request.on('data', chunk => text += chunk);
      request.on('end', () => {
        const body = JSON.parse(text || '{}');
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify({ received: (body.findings || []).length }));
      });
      return;
    }
    response.writeHead(404); response.end('{}');
  });
  const base = await listen(server);
  t.after(() => { server.closeAllConnections?.(); server.close(); });
  const previous = { url: process.env.IEXA_SCOPESENTRY_URL, token: process.env.IEXA_SCOPESENTRY_TOKEN };
  process.env.IEXA_SCOPESENTRY_URL = base;
  process.env.IEXA_SCOPESENTRY_TOKEN = token;
  t.after(() => {
    if (previous.url === undefined) delete process.env.IEXA_SCOPESENTRY_URL; else process.env.IEXA_SCOPESENTRY_URL = previous.url;
    if (previous.token === undefined) delete process.env.IEXA_SCOPESENTRY_TOKEN; else process.env.IEXA_SCOPESENTRY_TOKEN = previous.token;
  });

  const pulled = await call('scopesentry_sync', { tool_title: 'Pull ScopeSentry', action: 'pull' });
  assert.equal(pulled.success, true);
  assert.match(pulled.output, /api\.acme\.example/);
  assert.doesNotMatch(pulled.output, new RegExp(token));
  const coverage = await call('coverage', { tool_title: 'Coverage' });
  assert.match(coverage.output, /资产：2/);
  assert.equal(requests[0].authorization, `Bearer ${token}`);

  await call('finding', { tool_title: 'Record', action: 'create', severity: 'low', title: 'Header missing', target: 'https://acme.example', evidence: 'CSP 缺失' });
  const pushed = await call('scopesentry_sync', { tool_title: 'Push ScopeSentry', action: 'push' });
  assert.equal(pushed.success, true);
  assert.doesNotMatch(pushed.output, new RegExp(token));
  const pushRequest = requests.find(request => request.url === '/api/findings');
  assert.ok(pushRequest);
  assert.equal(pushRequest.authorization, `Bearer ${token}`);
});
