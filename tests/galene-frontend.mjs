// Galène compatibility check: drives Galène's OWN web client, served by this server (galene) via -static,
// in headless Chromium: two publishers + an op, chat, recording, simulcast low layer, kick.
// Run:  galene -insecure -http 127.0.0.1:8444 -static <galene>/static -groups <dir with test.json> ... &
//       chromium --headless=new --use-fake-device-for-media-stream --use-fake-ui-for-media-stream \
//         --autoplay-policy=no-user-gesture-required --remote-debugging-port=9334 --user-data-dir=<tmp> &
//       BASE_URL=http://127.0.0.1:8444 node tests/galene-frontend.mjs
// test.json: {"public":true,"allow-recording":true,"users":{"boss":{"password":"secret","permissions":"op"}},
//             "wildcard-user":{"password":{"type":"wildcard"},"permissions":"present"}}
const CDP = 'http://127.0.0.1:9334';
const BASE = process.env.BASE_URL || 'http://127.0.0.1:8444';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function tab(name, path = '/group/test/') {
  const t = await (await fetch(`${CDP}/json/new?about:blank`, { method: 'PUT' })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise((r) => (ws.onopen = r));
  let id = 0;
  const pending = new Map();
  const logs = [];
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    if (m.method === 'Runtime.consoleAPICalled') logs.push(m.params.args.map((a) => a.value ?? a.description).join(' '));
    if (m.method === 'Runtime.exceptionThrown') logs.push('EXC ' + JSON.stringify(m.params.exceptionDetails.exception?.description));
  };
  const call = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const ev = async (expression, userGesture = true) => {
    const r = await call('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture });
    if (r.result?.exceptionDetails) throw new Error(`${name}: ${r.result.exceptionDetails.exception?.description}`);
    return r.result?.result?.value;
  };
  await call('Runtime.enable');
  await call('Page.enable');
  await call('Page.navigate', { url: BASE + path });
  await sleep(1500);
  return { name, call, ev, logs, close: () => fetch(`${CDP}/json/close/${t.id}`) };
}

const login = (t, user, pw = '', present = 'presentboth') => t.ev(`
  document.getElementById('username').value = ${JSON.stringify(user)};
  document.getElementById('password').value = ${JSON.stringify(pw)};
  document.getElementById(${JSON.stringify(present)}).checked = true;
  document.getElementById('loginform').requestSubmit(); 1`);

const snap = (t) => t.ev(`(async () => {
  const out = { connected: !!(serverConnection && serverConnection.socket), users: [...document.querySelectorAll('#users .user-p')].map(e => e.textContent),
    videos: [...document.querySelectorAll('#peers video')].map(v => v.id + ':' + v.videoWidth + 'x' + v.videoHeight),
    up: Object.keys(serverConnection?.up || {}).length, down: Object.keys(serverConnection?.down || {}).length,
    chat: [...document.querySelectorAll('#box .message-content')].map(e => e.textContent.trim()).slice(-5) };
  const inbound = [];
  for (const id in (serverConnection?.down || {})) {
    const s = serverConnection.down[id];
    (await s.pc.getStats()).forEach(x => { if (x.type === 'inbound-rtp') inbound.push(x.kind + ':' + x.bytesReceived + (x.kind === 'video' ? '/frames=' + x.framesDecoded : '')); });
  }
  out.inbound = inbound;
  return out;
})()`);

const show = async (label, tabs) => { console.log(`\n== ${label}`); for (const t of tabs) console.log(t.name, JSON.stringify(await snap(t))); };

const a = await tab('alice');
const b = await tab('bob');
await login(a, 'alice');
await sleep(1000);
await login(b, 'bob');
await sleep(8000);
await show('alice+bob after 8s', [a, b]);

// chat through galene.js's input box
await a.ev(`document.getElementById('input').value = 'hello from alice'; document.getElementById('inputform').requestSubmit(); 1`);
await sleep(1000);
await show('after chat', [a, b]);

// op joins with password and records
const c = await tab('boss');
await login(c, 'boss', 'secret', 'presentoff');
await sleep(4000);
await c.ev(`serverConnection.groupAction('record'); 1`);
await sleep(5000);
await c.ev(`serverConnection.groupAction('unrecord'); 1`);
await sleep(1500);
await show('boss joined, recorded 5s', [a, b, c]);

// kick bob
const bobId = await c.ev(`Object.keys(serverConnection.users).find(k => serverConnection.users[k].username === 'bob')`);
await c.ev(`serverConnection.userAction('kick', ${JSON.stringify(bobId)}, 'bye'); 1`);
await sleep(2000);
await show('bob kicked', [a, b, c]);

for (const t of [a, b, c]) { const errs = t.logs.filter(l => /EXC|rror/.test(l)); if (errs.length) console.log(t.name, 'console:', errs.slice(0, 8)); }
if (!process.env.KEEP) for (const t of [a, b, c]) await t.close();
