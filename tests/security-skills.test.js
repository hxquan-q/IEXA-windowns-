const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { SkillStore, ensureBundledSkills } = require('../dist/main/skills/SkillStore');

test('ARTEX security workflows ship as visible bundled skills', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-security-skills-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new SkillStore(dir);
  ensureBundledSkills(store);
  const ids = store.list().map(skill => skill.id);
  for (const id of ['security-recon', 'vuln-verify', 'pentest-report', 'code-review', 'git-commit']) {
    assert.ok(ids.includes(id), `missing bundled skill ${id}: ${ids.join(', ')}`);
  }
  const body = fs.readFileSync(store.skillMdPath('vuln-verify'), 'utf8');
  assert.match(body, /vuln_check/);
  assert.match(body, /授权/);
});

test('an existing user skill is never overwritten by a bundled security skill', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'iexa-security-skills-existing-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const store = new SkillStore(dir);
  store.importFromContent('---\nname: security-recon\ndescription: 用户自己的侦察流程\nversion: 1.0.0\n---\n\n# Mine\n', 'file');
  ensureBundledSkills(store);
  const skill = store.get('security-recon');
  assert.ok(skill);
  assert.match(skill.description, /用户自己的侦察流程/);
  assert.ok(store.get('vuln-verify'), 'missing security skills should still be added');
});
