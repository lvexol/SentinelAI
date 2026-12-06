/* Loads the browser scripts into a vm sandbox with stubbed storage/DOM,
   so the real source files are tested without a browser. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');

class MemoryStorage {
  constructor() { this.m = new Map(); }
  getItem(k) { return this.m.has(k) ? this.m.get(k) : null; }
  setItem(k, v) { this.m.set(k, String(v)); }
  removeItem(k) { this.m.delete(k); }
  clear() { this.m.clear(); }
}

function load(files = ['db.js', 'auth.js', 'ml.js', 'copilot.js']) {
  const sandbox = {
    localStorage: new MemoryStorage(), sessionStorage: new MemoryStorage(),
    document: { getElementById: () => null, querySelectorAll: () => [], querySelector: () => null },
    window: {}, console, crypto: globalThis.crypto, TextEncoder, btoa, atob,
    setTimeout: (f, ms) => setTimeout(f, ms).unref(), clearTimeout,
    setInterval: (f, ms) => setInterval(f, ms).unref(), clearInterval, alert: () => {},
    toast: () => {}, showLoginScreen: () => {},
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  // Top-level const/let are not sandbox properties; export what tests need.
  const src = files.map(f => fs.readFileSync(path.join(__dirname, '..', f), 'utf8')).join('\n;\n')
    + '\n;globalThis.__x = { db, esc, evaluateTrigger, '
    + (files.includes('auth.js') ? 'auth, PERMISSIONS, _hashPassword, _createJWT, _verifyJWT, ' : '')
    + (files.includes('ml.js') ? 'mlEngine, IOC_DB, ' : '')
    + '};';
  vm.runInContext(src, sandbox);
  return { ...sandbox.__x, sandbox };
}

module.exports = { load };
