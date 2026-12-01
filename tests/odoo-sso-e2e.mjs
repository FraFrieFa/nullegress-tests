import { chromium } from 'playwright';
import { startGateway } from './support.mjs';

const TARGET = process.env.TARGET ?? 'http://127.0.0.1:8079';
const TRUSTED = 8310, SANDBOX = 8311;
const ORIGIN = `http://localhost:${TRUSTED}`;
const services = { odoo: { target: TARGET, sandboxPort: SANDBOX, ssoSecretFile: process.env.NE_SSO_SECRET_FILE } };
const gateway = await startGateway({ services, trustedPort: TRUSTED, origin: ORIGIN });

const results = [];
const check = (name, ok, detail = '') => { results.push(ok); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`); };

const direct = async headers => {
  const response = await fetch(`${TARGET}/web/login`, { headers, redirect: 'manual' });
  return { status: response.status, location: response.headers.get('location') ?? '' };
};
const ts = Math.floor(Date.now() / 1000);
let r = await direct({ 'x-gateway-user': 'alice' });
check('forged x-gateway-user without assertion is refused', r.status === 403, `${r.status}`);
r = await direct({ 'x-gateway-user': 'alice', 'x-gateway-assertion': `v1.${ts}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA` });
check('forged assertion signature is refused', r.status === 403, `${r.status}`);
const passwordForm = await fetch(`${TARGET}/web/login?password_login=1`).then(async res => ({ status: res.status, body: await res.text() }));
check('no password form even with password_login=1', passwordForm.status === 403 && !passwordForm.body.includes('name="password"'), `${passwordForm.status}`);

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, headless: false });
const allowed = [`${ORIGIN}/`, `http://127.0.0.1:${SANDBOX}/`, `http://localhost:${SANDBOX}/`];
const outside = [];

const signIn = async name => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  page.on('request', req => {
    const u = req.url();
    if (!/^(data|blob|about):/.test(u) && !allowed.some(a => u.startsWith(a))) outside.push(u);
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
  const invite = gateway.invite(name, ['odoo']);
  await page.goto(invite.link);
  await page.locator('#code').pressSequentially(`${invite.code.slice(0, 5).toLowerCase()} ${invite.code.slice(5)}`);
  if (name === 'alice') {
    check('invite page shows the user and service', await page.locator('#name').textContent() === 'alice' && await page.locator('#services').textContent() === 'odoo');
    check('confirmation code is normalised while typing', await page.locator('#code').inputValue() === invite.code, await page.locator('#code').inputValue());
  }
  await page.locator('#code').press('Enter');
  await page.locator('#done').waitFor({ timeout: 15000 });
  if (name === 'alice') {
    check('after registering, Sign in leads to the service', (await page.locator('#continue').getAttribute('href')) === '/login?next=%2Fs%2Fodoo%2F');
  }
  await page.goto(`${ORIGIN}/login`);
  await page.locator('#login').click();
  await page.waitForURL(/\/s\/odoo\//, { timeout: 15000 });
  if (name === 'alice') check('signing in from the bare /login page lands in the service', true);
  return { page, frame: page.frameLocator('#app') };
};
const gatewayStatus = page => page.evaluate(() => fetch('/s/odoo/gw', { method: 'POST', headers: { 'x-gw-request': btoa(JSON.stringify({ method: 'GET', path: '/web/login', headers: {} })) } }).then(r => r.status));
const openUserMenu = async frame => {
  await frame.locator('.o_user_menu button, .o_user_menu .dropdown-toggle').first().click();
  await frame.locator('.dropdown-menu .dropdown-item').first().waitFor({ timeout: 10000 });
};
const backendUser = async frame => {
  await frame.locator('.o_main_navbar').first().waitFor({ timeout: 60000 });
  await frame.locator('.o_user_menu, .o_user_menu_avatar, .o_navbar_user_menu').first().waitFor({ timeout: 30000 });
  return frame.locator('.o_menu_systray').first();
};
const sessionUser = (page) => page.frames().find(f => f.url().includes(`:${SANDBOX}`))?.evaluate(() => NE.post('/web/session/get_session_info', { jsonrpc: '2.0', method: 'call', params: {} }).then(r => r.json().result.username));

let code = 0;
try {
  const alice = await signIn('alice');
  const picker = alice.frame.locator('form[action="/ne/login"] button');
  await picker.first().waitFor({ timeout: 45000 });
  check('alice sees the account picker with 2 accounts', await picker.count() === 2, `${await picker.count()}`);
  await alice.frame.locator('form[action="/ne/login"] button', { hasText: 'admin' }).first().click();
  await backendUser(alice.frame);
  check('alice signed in as admin without a password', await sessionUser(alice.page) === 'admin', await sessionUser(alice.page));

  await alice.frame.locator('.o_user_menu button, .o_user_menu .dropdown-toggle').first().click();
  const switchItem = alice.frame.getByText('Switch account');
  await switchItem.waitFor({ timeout: 10000 });
  check('Switch account is in the user menu', true);
  await switchItem.click();
  await picker.first().waitFor({ timeout: 45000 });
  await alice.frame.locator('form[action="/ne/login"] button', { hasText: 'demo' }).first().click();
  await backendUser(alice.frame);
  check('alice switched to demo', await sessionUser(alice.page) === 'demo', await sessionUser(alice.page));
  await alice.page.screenshot({ path: 'odoo-sso-alice.png' }).catch(() => {});

  await openUserMenu(alice.frame);
  await alice.frame.getByText('Log out', { exact: true }).click();
  await alice.page.waitForURL(/\/login$/, { timeout: 15000 });
  check('Odoo Log out signs out of NullEgress', await gatewayStatus(alice.page) === 401);

  await alice.page.goto(`${ORIGIN}/s/odoo/`);
  await alice.page.waitForURL(/\/login\?next=/, { timeout: 15000 });
  await alice.page.locator('#login').click();
  await alice.page.waitForURL(/\/s\/odoo\/$/, { timeout: 15000 });
  await picker.first().waitFor({ timeout: 45000 });
  check('a deep link survives sign-in and the new NE session starts a new Odoo sign-in', true);
  await alice.frame.locator('form[action="/ne/login"] button', { hasText: 'admin' }).first().click();
  await backendUser(alice.frame);

  await alice.page.locator('#bar').hover();
  await alice.page.locator('#logout').click();
  await alice.page.waitForURL(/\/login$/, { timeout: 15000 });
  check('the gateway Sign out button signs out', await gatewayStatus(alice.page) === 401);

  const bob = await signIn('bob');
  await backendUser(bob.frame);
  check('bob (single account) lands in the backend as demo directly', await sessionUser(bob.page) === 'demo', await sessionUser(bob.page));
  await openUserMenu(bob.frame);
  check('bob has no Switch account entry', await bob.frame.getByText('Switch account').count() === 0);

  const carol = await signIn('carol');
  await carol.frame.getByText('is not linked to an Odoo account').first().waitFor({ timeout: 45000 });
  check('carol (no mapping) is told her NullEgress user is not linked', await carol.frame.locator('input[name="password"]').count() === 0);
} catch (error) {
  console.error(String(error).slice(0, 800));
  code = 1;
}
check('zero requests outside the isolation', outside.length === 0, outside.slice(0, 3).join(' '));
await browser.close();
await gateway.close();
if (results.includes(false)) code = 1;
console.log(code ? 'FAIL' : 'PASS: NE single sign-on into Odoo');
process.exit(code);
