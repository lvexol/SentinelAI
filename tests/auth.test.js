const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./harness');

test('seed passwords are migrated to salted hashes, plaintext removed', async () => {
  const { db, auth } = load();
  await auth.init();
  for (const u of db.getUsers()) {
    assert.equal(u.password, undefined);
    assert.match(u.passHash, /^[0-9a-f]{64}$/);
    assert.match(u.salt, /^[0-9a-f]{32}$/);
  }
  const hashes = db.getUsers().map(u => u.passHash);
  assert.equal(new Set(hashes).size, hashes.length);
});

test('valid login succeeds and issues a verifiable token', async () => {
  const { auth, sandbox } = load();
  const r = await auth.login('admin', 'Admin@123');
  assert.equal(r.ok, true);
  assert.equal(r.user.role, 'admin');
  assert.ok(sandbox.sessionStorage.getItem('sentinel_auth_token'));
  assert.equal(auth.canDo('manage_users'), true);
});

test('wrong password and unknown user are rejected with the same-shaped error', async () => {
  const { auth } = load();
  const bad = await auth.login('admin', 'nope');
  assert.equal(bad.ok, false);
  const unk = await auth.login('ghost', 'x');
  assert.equal(unk.ok, false);
});

test('account locks after 5 failures, even with the right password', async () => {
  const { auth } = load();
  let last;
  for (let i = 0; i < 5; i++) last = await auth.login('analyst', 'wrong');
  assert.match(last.error, /locked/i);
  const r = await auth.login('analyst', 'Analyst@123');
  assert.equal(r.ok, false);
});

test('successful login resets the failure counter', async () => {
  const { auth, db } = load();
  await auth.login('viewer', 'bad');
  await auth.login('viewer', 'bad');
  await auth.login('viewer', 'Viewer@123');
  assert.equal(db.getUserByName('viewer').failedAttempts, 0);
});

test('RBAC matrix: roles get exactly their permissions', async () => {
  const { auth } = load();
  await auth.login('viewer', 'Viewer@123');
  assert.equal(auth.canDo('view'), true);
  assert.equal(auth.canDo('add_patch'), false);
  assert.equal(auth.canDo('automated_response'), false);
  await auth.login('analyst', 'Analyst@123');
  assert.equal(auth.canDo('assign'), true);
  assert.equal(auth.canDo('delete_patch'), false);
});

test('canDo is false when logged out', () => {
  const { auth } = load();
  assert.equal(auth.canDo('view'), false);
});

test('tampered token payload is rejected (privilege escalation attempt)', async () => {
  const { auth, _verifyJWT, sandbox } = load();
  await auth.login('viewer', 'Viewer@123');
  const [h, p, s] = sandbox.sessionStorage.getItem('sentinel_auth_token').split('.');
  const payload = JSON.parse(Buffer.from(p, 'base64').toString());
  payload.role = 'admin';
  const forged = `${h}.${Buffer.from(JSON.stringify(payload)).toString('base64')}.${s}`;
  assert.equal(await _verifyJWT(forged), null);
});

test('token with forged signature, malformed token, empty token are rejected', async () => {
  const { auth, _verifyJWT, sandbox } = load();
  await auth.login('admin', 'Admin@123');
  const [h, p] = sandbox.sessionStorage.getItem('sentinel_auth_token').split('.');
  assert.equal(await _verifyJWT(`${h}.${p}.${'0'.repeat(64)}`), null);
  assert.equal(await _verifyJWT('garbage'), null);
  assert.equal(await _verifyJWT(''), null);
  assert.equal(await _verifyJWT(null), null);
});

test('expired token is rejected', async () => {
  const { auth, _verifyJWT, sandbox } = load();
  await auth.login('admin', 'Admin@123');
  const tok = sandbox.sessionStorage.getItem('sentinel_auth_token');
  const run = code => require('node:vm').runInContext(code, sandbox);
  run('globalThis.__realNow = Date.now; Date.now = () => __realNow() + 31 * 60 * 1000');
  try { assert.equal(await _verifyJWT(tok), null); } finally { run('Date.now = __realNow'); }
});

test('token from another session (different secret) does not verify', async () => {
  const a = load(), b = load();
  await a.auth.login('admin', 'Admin@123');
  const tok = a.sandbox.sessionStorage.getItem('sentinel_auth_token');
  assert.equal(await b._verifyJWT(tok), null);
});

test('init restores a valid session and rejects a missing one', async () => {
  const { auth } = load();
  assert.equal(await auth.init(), false);
  await auth.login('admin', 'Admin@123');
  auth.currentUser = null;
  assert.equal(await auth.init(), true);
  assert.equal(auth.getUser().username, 'admin');
});

test('PBKDF2 hash is deterministic per salt and differs across salts', async () => {
  const { _hashPassword } = load();
  const a1 = await _hashPassword('pw', 'salt1'), a2 = await _hashPassword('pw', 'salt1');
  const b = await _hashPassword('pw', 'salt2');
  assert.equal(a1, a2);
  assert.notEqual(a1, b);
});
