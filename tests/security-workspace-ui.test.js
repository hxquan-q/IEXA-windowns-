const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');

const ROOT = path.join(__dirname, '..');

test('the dedicated security workspace view renders scope, coverage, findings, timeline and health', async t => {
  const html = fs.readFileSync(path.join(ROOT, 'src/renderer/index.html'), 'utf8');
  const dom = new JSDOM(html, { runScripts: 'dangerously', url: 'http://127.0.0.1/' });
  t.after(() => dom.window.close());
  const window = dom.window;
  const now = Date.now();
  const posts = [];
  window.IexaApi = {
    async json(url, options) {
      if (url === '/api/sessions') return { activeSessionId: 'session-1' };
      if (url.startsWith('/api/security/overview')) {
        return {
          company: 'Acme', scope: { statement: 'Owned staging, authorized by the owner.', targets: ['127.0.0.1'], capabilities: ['scan'], maxRequestsPerSecond: 5, expiresAt: now + 60_000 },
          coverage: { assets: 2, tested: 1, percent: 50, withFindings: 1, byCompany: [{ company: 'Acme', assets: 2, tested: 1, percent: 50 }] },
          findings: [{ findingId: 'finding_abc', severity: 'high', status: 'fixed', title: 'Reflected marker', target: 'https://acme.example', retest: { status: 'passed' } }],
          plan: { title: 'Release', objective: 'ship safely', tasks: [{ id: 't1', status: 'ready', role: 'recon', dependsOn: [], title: 'Map assets' }] },
          events: [{ ts: now, kind: 'tool', tool: 'vuln_scan', status: 'completed', durationMs: 5 }],
          traffic: [{ ts: now, source: 'proxy', method: 'GET', status: 200, url: 'https://acme.example' }],
          health: { assets: 2, findings: 1, traffic: 1, uptimeSeconds: 10, usageBackend: 'local', proxy: { running: false }, scope: true },
          pool: [{ profileId: 'profile-a', health: 'healthy', failures: 0 }],
          approvals: [{ id: 'perm_123', tool: 'vuln_scan', expiresAt: now + 1_000 }],
        };
      }
      if (options && options.method === 'POST') { posts.push({ url, body: JSON.parse(options.body || '{}') }); return { success: true, output: 'ok' }; }
      return {};
    },
  };
  window.eval(fs.readFileSync(path.join(ROOT, 'src/renderer/services/SecurityWorkspaceView.js'), 'utf8'));

  assert.ok(window.document.querySelector('[data-view="security-workspace"]'), 'navigation entry missing');
  await window.IexaSecurityWorkspace.init();
  await new Promise(resolve => setTimeout(resolve, 10));

  const $ = id => window.document.getElementById(id);
  assert.equal($('securityEmpty').hidden, true);
  assert.equal($('securityWorkspaceBody').hidden, false);
  assert.match($('securityScopeState').textContent, /Owned staging/);
  assert.match($('securityCoverageStats').textContent, /50%/);
  assert.match($('securityFindingsTable').textContent, /Reflected marker/);
  assert.match($('securityFindingsTable').textContent, /passed/);
  assert.match($('securityPlan').textContent, /Map assets/);
  assert.match($('securityTimeline').textContent, /vuln_scan/);
  assert.match($('securityTraffic').textContent, /https:\/\/acme\.example/);
  assert.match($('securityHealth').textContent, /local/);
  assert.match($('securityPool').textContent, /profile-a/);
  assert.match($('securityApprovals').textContent, /perm_123/);

  $('securitySaveScope').click();
  await new Promise(resolve => setTimeout(resolve, 20));
  const scopePost = posts.find(post => post.url === '/api/security/scope');
  assert.ok(scopePost, 'scope form did not post');
  assert.equal(scopePost.body.company, 'Acme');
  assert.deepEqual(scopePost.body.targets, ['127.0.0.1']);
});
