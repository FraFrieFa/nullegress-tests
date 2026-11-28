const [link, code] = process.argv.slice(2);
const PUBLIC = 'https://apps.test';
const SANDBOX = 'https://odoo.sandbox.test';

const page = (await (await fetch('http://127.0.0.1:9222/json/list')).json()).find(target => target.type === 'page');
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise(resolve => { ws.onopen = resolve; });

let nextId = 0;
const pending = new Map();
const contexts = [];
const requests = [];
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++nextId;
  pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params, ...(sessionId && { sessionId }) }));
});
const prepare = sessionId => Promise.all([
  send('Runtime.enable', {}, sessionId),
  send('Network.enable', {}, sessionId),
  send('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true }, sessionId),
]);
ws.onmessage = event => {
  const message = JSON.parse(event.data);
  if (message.id) {
    const call = pending.get(message.id);
    pending.delete(message.id);
    message.error ? call.reject(new Error(JSON.stringify(message.error))) : call.resolve(message.result);
  } else if (message.method === 'Runtime.executionContextCreated') {
    contexts.push({ ...message.params.context, sessionId: message.sessionId });
  } else if (message.method === 'Network.requestWillBeSent') {
    requests.push(message.params.request.url);
  } else if (message.method === 'Target.attachedToTarget') {
    prepare(message.params.sessionId).catch(() => {});
  }
};

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const evaluate = async (expression, context) => {
  const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, ...(context && { contextId: context.id }) }, context?.sessionId);
  if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? 'evaluation failed');
  return result.result.value;
};
const until = async (check, what, ms = 30000) => {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    try {
      const value = await check();
      if (value) return value;
    } catch {}
    await sleep(250);
  }
  throw new Error(`timed out waiting for ${what}`);
};
const click = async selector => {
  const box = await until(() => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el || el.hidden) return null; const r = el.getBoundingClientRect(); return r.width ? { x: r.x + r.width / 2, y: r.y + r.height / 2 } : null; })()`), selector);
  for (const type of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type, x: box.x, y: box.y, button: 'left', clickCount: 1 });
};
const check = (name, ok) => {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`);
  if (!ok) process.exitCode = 1;
};

await prepare();
await send('Page.enable');
await send('WebAuthn.enable');
await send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });

await send('Page.navigate', { url: link });
await until(() => evaluate(`!document.querySelector('#invite').hidden`), 'invite form');
await evaluate(`document.querySelector('#code').value = ${JSON.stringify(code)}; true`);
await click('#accept');
await until(() => evaluate(`!document.querySelector('#done').hidden`), 'registration');
check('device registered over https', true);

await send('Page.navigate', { url: `${PUBLIC}/s/odoo/` });
await until(() => evaluate(`location.pathname === '/login' && document.readyState === 'complete'`), 'login page');
await click('#login');
await until(() => evaluate(`location.pathname === '/s/odoo/' && !!document.querySelector('#app')`), 'shell after login');
check('signed in and shell served from the public origin', true);

const frameSrc = await evaluate(`document.querySelector('#app').src`);
check(`frame loads from the sandbox origin (${new URL(frameSrc).origin})`, new URL(frameSrc).origin === SANDBOX);

const frame = await until(async () => {
  for (const context of contexts.filter(context => context.sessionId && context.auxData?.isDefault).reverse()) {
    if ((await evaluate(`document.body?.innerText ?? ''`, context).catch(() => '')).includes('ODOO-SECRET-DATA')) return context;
  }
}, 'sandbox frame context');
check('frame document rendered the backend page', true);
check('frame has an opaque origin', (await evaluate(`self.origin`, frame)) === 'null');
check('NE.get reaches the backend through the gateway', (await evaluate(`NE.get('/index.html').then(reply => reply.status + ' ' + reply.text())`, frame)).includes('200 ODOO-SECRET-DATA'));
check('native fetch is blocked in the frame', await evaluate(`fetch('${PUBLIC}/').then(() => false, () => true)`, frame));

await sleep(1000);
const outside = requests.filter(url => !url.startsWith(`${PUBLIC}/`) && !url.startsWith(`${SANDBOX}/`) && !/^(data|blob|about):/.test(url));
check(`no request left the two NE origins (${outside.join(', ') || 'none'})`, outside.length === 0);
ws.close();
