import http from 'node:http';
import { chromium } from 'playwright';
import { exitCode, startGateway } from './support.mjs';

const seenUsers = [];
const machine = http.createServer((req, res) => {
  if (req.headers['x-gateway-user']) seenUsers.push(req.headers['x-gateway-user']);
  if (req.headers.cookie?.includes('gw_session')) seenUsers.push('LEAKED_SESSION');
  if (req.url.startsWith('/phish')) {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(`<!doctype html><html><head></head><body><script>
navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: 'localhost', userVerification: 'required' } })
  .then(() => console.log('PHISH_RESULT got-assertion'), error => console.log('PHISH_RESULT ' + error.name));
console.log('PHISH_COOKIE ' + (() => { try { return document.cookie; } catch (error) { return error.name; } })());
</script></body></html>`);
  }
  res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><html><head></head><body>machine-page</body></html>');
});
await new Promise(resolve => machine.listen(8390, '127.0.0.1', resolve));

const start = async (trustedPort, sandboxPorts, rateLimit) => {
  const gateway = await startGateway({
    trustedPort,
    services: { a: { target: 'http://127.0.0.1:8390', sandboxPort: sandboxPorts[0] }, b: { target: 'http://127.0.0.1:8390', sandboxPort: sandboxPorts[1] } },
    env: { GW_RATE_LIMIT: String(rateLimit) },
  });
  const admin = {
    invite: gateway.invite,
    revokeCredential: id => gateway.admin('revoke-credential', id),
    disableUser: name => gateway.admin('disable', name),
  };
  return { db: gateway.db, origin: gateway.origin, gateway, admin };
};

const virtual = await start(8310, [8311, 8312], 100000);
const results = [];
const test = async (name, work) => {
  try {
    await work();
    results.push(true);
    console.log(`PASS ${name}`);
  } catch (error) {
    results.push(false);
    console.error(`FAIL ${name}: ${String(error.message).slice(0, 300)}`);
  }
};
const assert = (condition, message) => { if (!condition) throw new Error(message); };

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, headless: true });
const newUser = async (options = {}) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, ...options } });
  return { context, page, cdp, authenticatorId };
};
const accept = async (page, invite, code = invite.code) => {
  await page.goto(invite.link);
  await page.locator('#code').fill(code);
  await page.locator('#accept').click();
  await page.waitForFunction(() => !document.getElementById('done').hidden || document.getElementById('status').textContent, null, { timeout: 10000 });
  return page.locator('#done').isVisible();
};
const signIn = async (page, origin, service = 'a') => {
  await page.goto(`${origin}/s/${service}/`);
  if (!page.url().includes('/login')) return;
  await page.locator('#login').click();
  await page.waitForFunction(() => !location.pathname.startsWith('/login') || document.getElementById('status').textContent, null, { timeout: 10000 });
};
const gwCall = (page, service) => page.evaluate(async name => {
  const response = await fetch(`/s/${name}/gw`, { method: 'POST', headers: { 'x-gw-request': btoa(JSON.stringify({ method: 'GET', path: '/x', headers: {} })) } });
  return response.status;
}, service);

const alice = await newUser();
const aliceInvite = virtual.admin.invite('alice', ['a']);

await test('anonymous users are sent to login', async () => {
  const response = await fetch(`${virtual.origin}/s/a/`, { redirect: 'manual' });
  assert(response.status === 302 && response.headers.get('location').startsWith('/login'), `status ${response.status}`);
});
await test('anonymous secure function call is refused', async () => {
  const response = await fetch(`${virtual.origin}/s/a/gw`, { method: 'POST', headers: { 'sec-fetch-site': 'same-origin', 'x-gw-request': 'e30=' } });
  assert(response.status === 401, `status ${response.status}`);
});
await test('sandbox refuses a page load without a ticket', async () => {
  const response = await fetch('http://127.0.0.1:8311/');
  assert(response.status === 403 && response.headers.get('connection-allowlist') === '()', `status ${response.status}`);
});
await test('wrong confirmation code is refused', async () => {
  assert(!await accept(alice.page, aliceInvite, 'WRONGCODE1'), 'registered with a wrong code');
});
await test('invite with correct code registers the device', async () => {
  assert(await accept(alice.page, aliceInvite), 'registration failed');
});
await test('invite cannot be used twice', async () => {
  const other = await newUser();
  await other.page.goto(aliceInvite.link);
  await other.page.locator('#status').filter({ hasText: 'not valid' }).waitFor({ timeout: 5000 });
  await other.context.close();
});
await test('invite is burned after too many wrong codes', async () => {
  const invite = virtual.admin.invite('mallory', ['a']);
  const user = await newUser();
  for (let attempt = 0; attempt < 5; attempt++) await accept(user.page, invite, 'WRONGCODE1');
  await user.page.goto('about:blank');
  await user.page.goto(invite.link);
  await user.page.locator('#status').filter({ hasText: 'not valid' }).waitFor({ timeout: 5000 });
  await user.context.close();
});
await test('expired invite is refused', async () => {
  const invite = virtual.admin.invite('late', ['a']);
  virtual.db.prepare('UPDATE invites SET expires = 1').run();
  const user = await newUser();
  await user.page.goto(invite.link);
  await user.page.locator('#status').filter({ hasText: 'not valid' }).waitFor({ timeout: 5000 });
  await user.context.close();
});
await test('invite token and code are not stored in plain text', async () => {
  const rows = virtual.db.prepare('SELECT token_hash, code_hash FROM invites').all();
  assert(rows.every(row => row.token_hash !== aliceInvite.token && row.code_hash !== aliceInvite.code), 'plain text stored');
  assert(rows.every(row => /^[a-f0-9]{64}$/.test(row.token_hash)), 'not hashed');
});
await test('login works and the session cookie is locked down', async () => {
  await signIn(alice.page, virtual.origin);
  assert(alice.page.url() === `${virtual.origin}/s/a/`, alice.page.url());
  const cookie = (await alice.context.cookies()).find(item => item.name === '__Host-gw_session');
  assert(cookie?.httpOnly && cookie.secure && cookie.sameSite === 'Strict', JSON.stringify(cookie));
  assert(!virtual.db.prepare('SELECT 1 FROM sessions WHERE hash = ?').get(cookie.value), 'session stored in plain text');
});
await test('the signed-in frame loads through its ticket and the machine sees the user', async () => {
  await alice.page.frameLocator('#app').locator('text=machine-page').waitFor({ timeout: 5000 });
  assert(seenUsers.includes('alice'), 'identity missing');
  assert(!seenUsers.includes('LEAKED_SESSION'), 'session cookie reached the machine');
});
await test('a frame ticket works only once', async () => {
  const src = await alice.page.locator('#app').getAttribute('src');
  const response = await fetch(src);
  assert(response.status === 403, `status ${response.status}`);
});
await test('a user cannot reach a service they lack', async () => {
  assert(await gwCall(alice.page, 'b') === 403, 'secure function allowed');
  const response = await alice.page.goto(`${virtual.origin}/s/b/`);
  assert(response.status() === 403, `status ${response.status()}`);
  await alice.page.goto(`${virtual.origin}/s/a/`);
});
await test('a cross-site secure function call is refused', async () => {
  const cookie = (await alice.context.cookies()).find(item => item.name === '__Host-gw_session');
  const response = await fetch(`${virtual.origin}/s/a/gw`, { method: 'POST', headers: { cookie: `__Host-gw_session=${cookie.value}`, 'sec-fetch-site': 'cross-site', 'x-gw-request': 'e30=' } });
  assert(response.status === 403, `status ${response.status}`);
});
await test('a malicious frontend cannot phish a login or read the session', async () => {
  const messages = [];
  const listener = message => messages.push(message.text());
  alice.page.on('console', listener);
  await alice.page.goto(`${virtual.origin}/s/a/?app=${encodeURIComponent('/phish')}`);
  await alice.page.waitForFunction(() => true);
  await alice.page.waitForTimeout(1500);
  alice.page.off('console', listener);
  const phish = messages.find(text => text.startsWith('PHISH_RESULT'));
  assert(phish && !phish.includes('got-assertion'), `result: ${phish}`);
  assert(!messages.some(text => text.startsWith('PHISH_COOKIE') && text.includes('gw_session')), 'cookie visible');
  console.log(`  ${phish}`);
});
await test('logout ends the session on the server', async () => {
  await alice.page.goto(`${virtual.origin}/s/a/`);
  const cookie = (await alice.context.cookies()).find(item => item.name === '__Host-gw_session');
  await alice.page.locator('#bar').hover();
  await alice.page.locator('#logout').click();
  await alice.page.waitForURL('**/login');
  const response = await fetch(`${virtual.origin}/s/a/gw`, { method: 'POST', headers: { cookie: `__Host-gw_session=${cookie.value}`, 'sec-fetch-site': 'same-origin', 'x-gw-request': 'e30=' } });
  assert(response.status === 401, `status ${response.status}`);
});
await test('an idle session expires', async () => {
  await signIn(alice.page, virtual.origin);
  virtual.db.prepare('UPDATE sessions SET last_seen = 1').run();
  await alice.page.goto(`${virtual.origin}/s/a/`);
  assert(alice.page.url().includes('/login'), alice.page.url());
});
await test('a synced passkey is refused at registration', async () => {
  const user = await newUser({ defaultBackupEligibility: true, defaultBackupState: true });
  assert(!await accept(user.page, virtual.admin.invite('synced', ['a'])), 'synced credential registered');
  const row = virtual.db.prepare("SELECT detail FROM audit WHERE event = 'register.rejected' AND detail LIKE 'synced%'").get();
  assert(row, 'not refused for being synced');
  await user.context.close();
});
await test('a credential that becomes synced cannot log in', async () => {
  const user = await newUser();
  assert(await accept(user.page, virtual.admin.invite('drifter', ['a'])), 'registration failed');
  const { credentials } = await user.cdp.send('WebAuthn.getCredentials', { authenticatorId: user.authenticatorId });
  await user.cdp.send('WebAuthn.setCredentialProperties', { authenticatorId: user.authenticatorId, credentialId: credentials[0].credentialId, backupEligibility: true, backupState: true });
  await signIn(user.page, virtual.origin);
  assert(user.page.url().includes('/login'), 'synced credential signed in');
  const why = virtual.db.prepare("SELECT detail FROM audit WHERE event = 'login.rejected' ORDER BY at DESC").get();
  assert(/synced|backup/.test(why?.detail), JSON.stringify(why));
  await user.context.close();
});
await test('an authenticator without user verification is refused', async () => {
  const user = await newUser({ hasUserVerification: false, isUserVerified: false });
  assert(!await accept(user.page, virtual.admin.invite('noverify', ['a'])), 'registered without verification');
  await user.context.close();
});
await test('a revoked credential cannot log in and loses its sessions', async () => {
  await signIn(alice.page, virtual.origin);
  const { id } = virtual.db.prepare("SELECT c.id FROM credentials c JOIN users u ON u.id = c.user_id WHERE u.name = 'alice'").get();
  virtual.admin.revokeCredential(id);
  await alice.page.goto(`${virtual.origin}/s/a/`);
  assert(alice.page.url().includes('/login'), 'session survived');
  await alice.page.locator('#login').click();
  await alice.page.locator('#status').filter({ hasText: 'Login failed' }).waitFor({ timeout: 5000 });
});
await test('a disabled user loses access', async () => {
  const user = await newUser();
  assert(await accept(user.page, virtual.admin.invite('bob', ['a'])), 'registration failed');
  await signIn(user.page, virtual.origin);
  virtual.admin.disableUser('bob');
  await user.page.goto(`${virtual.origin}/s/a/`);
  assert(user.page.url().includes('/login'), 'session survived');
  await user.context.close();
});
await test('events reach the audit log', async () => {
  const events = new Set(virtual.db.prepare('SELECT event FROM audit ORDER BY at DESC LIMIT 500').all().map(row => row.event));
  for (const event of ['invite.created', 'invite.bad_code', 'register.ok', 'register.rejected', 'login.ok', 'login.rejected', 'logout', 'credential.revoked', 'user.disabled']) assert(events.has(event), `missing ${event}`);
});

await test('login attempts are rate limited', async () => {
  const limited = await start(8330, [8331, 8332], 3);
  const statuses = [];
  for (let attempt = 0; attempt < 5; attempt++) {
    const response = await fetch(`${limited.origin}/auth/login/options`, { method: 'POST', headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin' }, body: '{}' });
    statuses.push(response.status);
  }
  await limited.gateway.close();
  assert(statuses.join() === '200,200,200,429,429', statuses.join());
});
await test('production refuses a non-https public origin', async () => {
  const code = await exitCode({ PUBLIC_ORIGIN: 'http://gateway.example', SERVICES: '{}' });
  assert(code !== 0, 'accepted plain http');
});

await browser.close();
await virtual.gateway.close();
machine.close();
const failed = results.filter(result => !result).length;
console.log(`\n${results.length} tests, ${failed} failed`);
process.exit(failed ? 1 : 0);
