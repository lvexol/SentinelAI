/* Browser smoke test: loads tests/smoke.html in headless Chrome (no deps; uses
   Node's built-in WebSocket + the DevTools protocol). Run: npm run smoke */
const { spawn } = require('child_process');
const path = require('path');
const os = require('os');
const fs = require('fs');

const chromePath = process.env.CHROME || ['google-chrome', 'chromium', 'chromium-browser'][0];
const port = 9300 + Math.floor(Math.random() * 500);
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-smoke-'));
const url = 'file://' + path.join(__dirname, 'smoke.html');

const chrome = spawn(chromePath, ['--headless=new', '--no-sandbox', '--disable-gpu', '--allow-file-access-from-files',
  `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, url], { stdio: 'ignore' });

const sleep = ms => new Promise(r => setTimeout(r, ms));

(async () => {
  let target;
  for (let i = 0; i < 50 && !target; i++) {
    await sleep(200);
    try { target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(t => t.type === 'page'); } catch {}
  }
  if (!target) throw new Error('Could not reach Chrome');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise(r => (ws.onopen = r));
  let id = 0; const pending = new Map();
  ws.onmessage = m => { const d = JSON.parse(m.data); if (pending.has(d.id)) pending.get(d.id)(d); };
  const evalJs = expr => new Promise(r => { const i = ++id; pending.set(i, r);
    ws.send(JSON.stringify({ id:i, method:'Runtime.evaluate', params:{ expression:expr, returnByValue:true } })); });

  let text = '';
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    text = (await evalJs("document.getElementById('result').textContent")).result?.result?.value || '';
    if (text.startsWith('RESULT')) break;
  }
  console.log(text);
  const bad = !text.startsWith('RESULT') || /THROW|EMPTY|FATAL|VULNERABLE|login=false/.test(text) || !/errors=0/.test(text);
  ws.close(); chrome.kill(); try { fs.rmSync(profile, { recursive:true, force:true, maxRetries:5 }); } catch {}
  process.exit(bad ? 1 : 0);
})().catch(e => { console.error(e.message); chrome.kill(); process.exit(1); });
