const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('net');

const { ToolRuntime } = require('../dist/main/runtime/ToolRuntime');
const { FindingsStore } = require('../dist/main/context/FindingsStore');
const { EvidenceStore } = require('../dist/main/context/EvidenceStore');
const { EngagementScopeStore, scopeCovers } = require('../dist/main/securityops/EngagementScope');

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-security-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new ToolRuntime({
    workspaceDir: dir, memoryDir: dir, memoryEnabled: false, evidenceRootSessionId: 'root',
    securityDir: path.join(dir, '.iexa-security'), permissionMode: 'full',
    jobBridge: { list: () => [], output: () => null },
  });
  runtime.registerDefaults();
  const signal = new AbortController().signal;
  let calls = 0;
  const call = (name, args) => runtime.execute(name, args, {
    signal, sessionId: 'root', toolCallId: `security-${++calls}`, workspaceDir: dir,
  });
  return { dir, runtime, call };
}

async function findingsFor(dir, predicate = () => true) {
  const store = new FindingsStore(path.join(dir, '.iexa-security', 'findings'));
  for (let attempt = 0; attempt < 400; attempt++) {
    const records = await store.read('root');
    if (records.length && predicate(records)) return records;
    await pause(5);
  }
  return store.read('root');
}

async function listen(server) {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

test('active tools refuse to run until an authorized scope covers the target', async t => {
  const { call } = fixture(t);
  const refused = await call('vuln_scan', { tool_title: 'scan', mode: 'web', target: 'http://127.0.0.1:9/' });
  assert.equal(refused.success, false);
  assert.match(refused.output, /未声明授权范围/);

  const scope = await call('security_scope', {
    tool_title: 'Authorize local tests', action: 'set',
    statement: 'Owned local test environment; authorized by the repository owner.',
    targets: ['127.0.0.1'], capabilities: ['scan', 'web', 'defense'],
  });
  assert.equal(scope.success, true);
  assert.match(scope.output, /授权说明/);

  const outside = await call('vuln_scan', { tool_title: 'scan', mode: 'web', target: 'http://192.0.2.10/' });
  assert.equal(outside.success, false);
  assert.match(outside.output, /不在已声明范围内/);

  const cleared = await call('security_scope', { tool_title: 'Clear scope', action: 'clear' });
  assert.equal(cleared.success, true);
  assert.match(cleared.output, /已清除/);
});

test('scope matching covers exact hosts, subdomain wildcards and IPv4 CIDR', () => {
  assert.equal(scopeCovers('api.example.com', '*.example.com'), true);
  assert.equal(scopeCovers('example.com', '*.example.com'), true);
  assert.equal(scopeCovers('evil-example.com', '*.example.com'), false);
  assert.equal(scopeCovers('10.4.5.6', '10.0.0.0/8'), true);
  assert.equal(scopeCovers('11.4.5.6', '10.0.0.0/8'), false);
  assert.equal(scopeCovers('http://EXAMPLE.com:8080/path', 'example.com'), true);
  assert.equal(scopeCovers('example.com', 'example.com.evil.test'), false);
});

test('scopes expire and reject credentials in targets', t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-scope-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  let clock = 1_000;
  const store = new EngagementScopeStore({ directory, rootSessionId: 'root', now: () => clock });
  assert.throws(() => store.set({ statement: 'short', targets: ['127.0.0.1'] }), /10–500/);
  assert.throws(() => store.set({ statement: 'authorized local testing only', targets: ['http://user:pass@127.0.0.1/'] }), /不能带凭据/);
  assert.throws(() => store.set({ statement: 'authorized local testing only', targets: ['*'] }), /目标无效/);
  store.set({ statement: 'authorized local testing only', targets: ['127.0.0.1'], expires_in_minutes: 1 });
  clock += 61_000;
  assert.throws(() => store.authorize('127.0.0.1', 'scan'), /已过期/);
  assert.equal(store.clear(), true);
  assert.throws(() => store.authorizeCapability('defense'), /未声明授权范围/);
});

test('authorized port scan finds the listening port and records a finding', async t => {
  const { dir, call } = fixture(t);
  const server = net.createServer(socket => socket.destroy());
  t.after(() => server.close());
  await listen(server);
  const openPort = server.address().port;
  const closedPort = openPort === 9 ? 10 : 9;
  await call('security_scope', {
    tool_title: 'Authorize loopback', action: 'set',
    statement: 'Owned loopback test service, authorized for this task.',
    targets: ['127.0.0.1'], capabilities: ['scan'], max_requests_per_second: 20,
  });
  const result = await call('vuln_scan', { tool_title: 'Scan loopback', mode: 'ports', target: '127.0.0.1', ports: [openPort, closedPort], timeout_ms: 300 });
  assert.equal(result.success, true);
  assert.match(result.output, new RegExp(String(openPort)));
  assert.match(result.output, /open/);

  const findings = await findingsFor(dir);
  const exposure = findings.find(finding => finding.category === 'exposure');
  assert.ok(exposure, 'port exposure finding missing');
  assert.equal(exposure.target, '127.0.0.1');
  assert.match(exposure.title, new RegExp(String(openPort)));
});

test('web scan and defense review flag missing hardening headers and cookies', async t => {
  const { dir, call } = fixture(t);
  const server = http.createServer((request, response) => {
    if (request.url === '/robots.txt') { response.writeHead(200); response.end('User-agent: *\nDisallow: /admin\n'); return; }
    response.writeHead(200, {
      server: 'test-server/1.2.3',
      'access-control-allow-origin': '*',
      'set-cookie': 'sid=abc; Path=/',
    });
    response.end('ok');
  });
  const base = await listen(server);
  t.after(() => server.close());
  await call('security_scope', {
    tool_title: 'Authorize local web', action: 'set',
    statement: 'Owned local web fixture, authorized for defensive review.',
    targets: ['127.0.0.1'], capabilities: ['scan', 'web', 'defense'],
  });
  const scan = await call('vuln_scan', { tool_title: 'Check web', mode: 'web', target: `${base}/` });
  assert.equal(scan.success, true);
  assert.match(scan.output, /明文 HTTP/);
  assert.match(scan.output, /CORS/);
  assert.match(scan.output, /Cookie 缺少安全属性/);

  const review = await call('defense_review', { tool_title: 'Review web', mode: 'web', target: `${base}/` });
  assert.equal(review.success, true);
  assert.match(review.output, /防御审查（Web）/);

  const findings = await findingsFor(dir, records => records.some(finding => finding.category === 'web' && /CORS/.test(finding.title)));
  assert.ok(findings.some(finding => finding.severity === 'high' && finding.title === '明文 HTTP'));
  assert.ok(findings.some(finding => finding.category === 'web' && /CORS/.test(finding.title)));
});

test('credential guessing is not exposed as a tool', async t => {
  const { runtime } = fixture(t);
  assert.equal(runtime.registry.get('brute_test'), undefined);
});

test('bounded vulnerability verification flags reflection and SQL error signals without exploiting', async t => {
  const { dir, call } = fixture(t);
  const server = http.createServer((request, response) => {
    const url = new URL(request.url || '/', 'http://127.0.0.1');
    const value = url.searchParams.get('q') || '';
    if (url.pathname === '/reflect') { response.writeHead(200); response.end(`<html>${value}</html>`); return; }
    if (url.pathname === '/sql') { response.writeHead(value.includes("'") ? 500 : 200); response.end(value.includes("'") ? 'You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version' : 'ok'); return; }
    response.writeHead(404); response.end('no');
  });
  const base = await listen(server);
  t.after(() => server.close());

  const unacknowledged = await call('vuln_check', { tool_title: 'Check', target: `${base}/reflect?q=value`, parameter: 'q' });
  assert.equal(unacknowledged.success, false);
  assert.match(unacknowledged.output, /authorization_ack/);

  await call('security_scope', {
    tool_title: 'Authorize verification', action: 'set',
    statement: 'Owned local test endpoints, authorized for bounded injection verification.',
    targets: ['127.0.0.1'], capabilities: ['exploit'], max_requests_per_second: 20,
  });
  const reflection = await call('vuln_check', { tool_title: 'Verify reflection', target: `${base}/reflect?q=value`, parameter: 'q', probes: ['reflection'], authorization_ack: true });
  assert.equal(reflection.success, true);
  assert.match(reflection.output, /参数反射（未编码）/);

  const injected = await call('vuln_check', { tool_title: 'Verify SQL signal', target: `${base}/sql?q=value`, parameter: 'q', probes: ['sql_error'], authorization_ack: true });
  assert.equal(injected.success, true);
  assert.match(injected.output, /疑似错误型 SQL 注入信号/);
  assert.doesNotMatch(injected.output, /DROP TABLE|UNION SELECT/);

  const findings = await findingsFor(dir, records => records.filter(finding => finding.category === 'web').length >= 2);
  assert.ok(findings.some(finding => finding.severity === 'high' && /反射/.test(finding.title)));
  assert.ok(findings.some(finding => finding.severity === 'medium' && /SQL/.test(finding.title)));
});

test('workspace defense review reports redacted secret locations and the report summarizes findings', async t => {
  const { dir, call } = fixture(t);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'config.js'), 'const aws = "AKIA1234567890ABCDEF";\nconst key = "-----BEGIN RSA PRIVATE KEY-----";\n');
  fs.writeFileSync(path.join(dir, 'readme.txt'), 'ordinary documentation');
  await call('security_scope', {
    tool_title: 'Authorize workspace review', action: 'set',
    statement: 'Owned workspace, authorized for defensive secret review.',
    targets: ['127.0.0.1'], capabilities: ['defense'],
  });
  const review = await call('defense_review', { tool_title: 'Review workspace', mode: 'workspace', max_files: 50 });
  assert.equal(review.success, true);
  assert.match(review.output, /命中/);
  assert.match(review.output, /config\.js/);
  assert.doesNotMatch(review.output, /AKIA1234567890ABCDEF/);
  assert.doesNotMatch(review.output, /BEGIN RSA PRIVATE KEY/);

  const findings = await findingsFor(dir, records => records.some(finding => finding.severity === 'critical' && finding.category === 'secret'));
  assert.ok(findings.some(finding => finding.severity === 'critical' && finding.category === 'secret'));
  assert.ok(findings.every(finding => !JSON.stringify(finding).includes('AKIA1234567890ABCDEF')));

  const report = await call('audit_report', { tool_title: 'Security report' });
  assert.equal(report.success, true);
  assert.match(report.output, /安全发现：\d+/);
  const generated = report.output.split('\n')[0].replace('审计报告已生成：', '');
  const markdown = fs.readFileSync(generated, 'utf8');
  assert.match(markdown, /## Security findings/);
  assert.match(markdown, /Security findings: \d+ \(chain verified\)/);
});

test('the audit report verifies the findings hash chain', async t => {
  const { dir, call } = fixture(t);
  await call('security_scope', {
    tool_title: 'Authorize', action: 'set', statement: 'Owned local testing, authorized for evidence.',
    targets: ['127.0.0.1'], capabilities: ['defense'],
  });
  await call('defense_review', { tool_title: 'Review', mode: 'workspace', max_files: 10 });
  const store = new FindingsStore(path.join(dir, '.iexa-security', 'findings'));
  const findings = await store.read('root');
  assert.equal(store.verify(findings).ok, true);
  assert.deepEqual(await store.verifyAll('root'), { ok: true });
  const evidence = new EvidenceStore(path.join(dir, '.iexa-artifacts', 'evidence'));
  const records = await evidence.read('root');
  assert.equal(evidence.verify(records).ok, true);
});
