const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = path.join(__dirname, '..');
for (const f of fs.readdirSync(root).filter(f => f.endsWith('.js'))) {
  test(`${f} parses`, () => {
    assert.doesNotThrow(() => new vm.Script(fs.readFileSync(path.join(root, f), 'utf8'), { filename: f }));
  });
}

test('index.html loads every script that exists, in dependency order', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const srcs = [...html.matchAll(/<script src="([^"]+)"/g)].map(m => m[1]);
  srcs.forEach(s => assert.ok(fs.existsSync(path.join(root, s)), `${s} missing`));
  assert.ok(srcs.indexOf('db.js') < srcs.indexOf('auth.js'));
  assert.ok(srcs.indexOf('auth.js') < srcs.indexOf('app.js'));
  assert.equal(srcs[srcs.length - 1], 'app.js');
});
