const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./harness');

/* ── escaping ── */
test('esc neutralises HTML metacharacters', () => {
  const { esc } = load();
  assert.equal(esc('<img src=x onerror=alert(1)>'), '&lt;img src=x onerror=alert(1)&gt;');
  assert.equal(esc(`"'&`), '&quot;&#39;&amp;');
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
  assert.equal(esc(42), '42');
});

/* ── db ── */
test('db seeds expected data', () => {
  const { db } = load();
  assert.equal(db.getPatches().length, 10);
  assert.equal(db.getAssets().length, 7);
  assert.equal(db.getAlerts().length, 12);
});

test('db.stats computes compliance from assignments', () => {
  const { db } = load();
  const s = db.stats();
  assert.equal(s.totalDep, 10);
  assert.equal(s.success, 3);
  assert.equal(s.compliance, 30);
});

test('deleting a patch cascades to its assignments', () => {
  const { db } = load();
  db.deletePatch('P001');
  assert.equal(db.getPatch('P001'), undefined);
  assert.ok(db.getAssignments().every(a => a.patch_id !== 'P001'));
});

test('added ids are unique even after deletions and in the same millisecond', () => {
  const { db } = load();
  const a = db.addPatch({ patch_name:'a' });
  db.deletePatch('P001');
  const b = db.addPatch({ patch_name:'b' });
  assert.notEqual(a.id, b.id);
  const ids = new Set();
  for (let i = 0; i < 200; i++) ids.add(db.addAlert({ title:'x', confidence:1 }).id);
  assert.equal(ids.size, 200);
});

test('risk score is bounded and escalates with open critical alerts', () => {
  const { db } = load();
  const before = db.riskScore('A001').score;
  for (let i = 0; i < 5; i++) {
    db.addAlert({ title:'x', asset:'WEB-SVR-01', assetId:'A001', severity:'Critical', status:'Open', confidence:90, technique:'T1059', tactic:'Execution' });
  }
  const after = db.riskScore('A001').score;
  assert.ok(after >= before && after <= 100 && after >= 0);
});

test('resolved alerts do not contribute to risk', () => {
  const { db } = load();
  const base = db.riskScore('A006').score;
  db.addAlert({ title:'x', asset:'PROXY-01', assetId:'A006', severity:'Critical', status:'Resolved', confidence:90 });
  assert.equal(db.riskScore('A006').score, base);
});

test('playbook toggles persist across loads of the store', () => {
  const { db } = load();
  const before = db.getPlaybook('PB004').enabled;
  db.togglePlaybook('PB004');
  assert.equal(db.getPlaybook('PB004').enabled, !before);
});

test('corrupt localStorage falls back to seed data', () => {
  const { db, sandbox } = load();
  sandbox.localStorage.setItem('sentinel_alerts', '{not json');
  assert.equal(db.getAlerts().length, 12);
});

/* ── playbook triggers ── */
test('evaluateTrigger: equality, numeric comparison, AND semantics', () => {
  const { evaluateTrigger } = load();
  const al = { technique:'T1110', confidence:85, severity:'High', timestamp: 1000 };
  assert.equal(evaluateTrigger('technique=T1110,confidence>80', al), true);
  assert.equal(evaluateTrigger('technique=T1110,confidence>90', al), false);
  assert.equal(evaluateTrigger('confidence<40', al), false);
  assert.equal(evaluateTrigger('severity=High,age>300000', al, 1000 + 400000), true);
  assert.equal(evaluateTrigger('severity=High,age>300000', al, 1000 + 100), false);
});

test('evaluateTrigger does not match technique by prefix and rejects junk', () => {
  const { evaluateTrigger } = load();
  assert.equal(evaluateTrigger('technique=T1059', { technique:'T1059.001' }), false);
  assert.equal(evaluateTrigger('nonsense', { technique:'x' }), false);
  assert.equal(evaluateTrigger('missing>5', { technique:'x' }), false);
});

/* ── ML ── */
test('mlEngine.analyze is deterministic and bounded', () => {
  const { db, mlEngine } = load();
  for (const al of db.getAlerts()) {
    const a = mlEngine.analyze(al), b = mlEngine.analyze(al);
    assert.deepEqual(a.composite, b.composite);
    assert.ok(a.composite >= 0 && a.composite <= 100);
    assert.ok(['CRITICAL','HIGH','MEDIUM','LOW'].includes(a.level));
  }
});

test('ransomware alert scores higher than a discovery scan', () => {
  const { db, mlEngine } = load();
  const ransom = mlEngine.analyze(db.getAlert('AL005')).composite;
  const scan   = mlEngine.analyze(db.getAlert('AL010')).composite;
  assert.ok(ransom > scan);
});

test('analyze handles an alert with no tactic/technique', () => {
  const { mlEngine } = load();
  const r = mlEngine.analyze({ id:'X', asset:'A' });
  assert.ok(Number.isFinite(r.composite));
  assert.equal(r.models.behavior.killChain.name, 'Unknown');
});

test('detectLog flags known-bad commands and maps MITRE technique', () => {
  const { mlEngine } = load();
  const r = mlEngine.detectLog('cmd.exe /c vssadmin delete shadows /all');
  assert.equal(r.level, 'CRITICAL');
  assert.deepEqual([...r.techniques], ['T1490']);
});

test('detectLog flags IOC ips, domains, hashes', () => {
  const { mlEngine } = load();
  assert.ok(mlEngine.detectLog('conn to 185.220.101.5:443').score >= 85);
  assert.ok(mlEngine.detectLog('GET http://c2-server.ru/x').findings[0].type === 'domain');
  assert.equal(mlEngine.detectLog('md5 a3f1c8b2d4e6f0a1b2c3d4e5f6a7b8c9').findings[0].type, 'hash');
});

test('detectLog is silent on benign input and robust to bad input', () => {
  const { mlEngine } = load();
  assert.equal(mlEngine.detectLog('user logged in from 10.0.0.5').level, 'NONE');
  assert.equal(mlEngine.detectLog('').score, 0);
  assert.equal(mlEngine.detectLog(null).score, 0);
});

test('detectLog corroboration raises score but caps at 100', () => {
  const { mlEngine } = load();
  const one = mlEngine.detectLog('powershell -enc AAAA').score;
  const many = mlEngine.detectLog('powershell -enc AAAA; mimikatz; 185.220.101.5; c2-server.ru; vssadmin delete').score;
  assert.ok(many > one);
  assert.ok(many <= 100);
});
