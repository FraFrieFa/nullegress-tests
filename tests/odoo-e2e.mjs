// Browser e2e: NullEgress isolating a REAL Odoo backend, driven under Xvfb.
// Signs in to the gateway with a virtual WebAuthn authenticator, loads Odoo in
// the sandbox, and asserts the isolation holds: Odoo's login UI renders inside
// the frame AND zero network requests escape the isolation. Logging in to Odoo
// itself is a best-effort bonus; the hard guarantee under test is "no egress".
//
// Requires a running Odoo at TARGET (see tests/odoo-up.sh). Run via:
//   ODOO_PKG=... bash tests/odoo-up.sh
//   xvfb-run -a node tests/odoo-e2e.mjs
import { chromium } from 'playwright';
import { createAdmin, createAuth, openDatabase } from 'nullegress/auth';
import { createGateway } from 'nullegress/gateway';

const TARGET = process.env.TARGET ?? 'http://127.0.0.1:8069';
const TRUSTED = 8300, SANDBOX = 8301;
const ORIGIN = `http://localhost:${TRUSTED}`;

const db = openDatabase(':memory:');
const invite = createAdmin(db, ORIGIN).invite('alice', ['odoo']);
const gateway = createGateway({
  services: { odoo: { target: TARGET, sandboxPort: SANDBOX } },
  trustedPort: TRUSTED,
  // Test hooks: accept Playwright's virtual authenticator; the pre-157 test
  // browser would otherwise be blocked by the version gate.
  auth: createAuth({ db, origin: ORIGIN, unsafeAcceptVirtualAuthenticator: true }),
});
await gateway.listen();

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, headless: false });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });

// Anything not data:/blob: and not one of the two gateway origins is an escape.
const allowed = [`${ORIGIN}/`, `http://127.0.0.1:${SANDBOX}/`, `http://localhost:${SANDBOX}/`];
const outside = [];
const errors = [];
page.on('pageerror', e => errors.push(`pageerror: ${e.message}`.slice(0, 200)));
if (process.env.NE_DEBUG) {
  page.on('console', m => console.log(`[console:${m.type()}] ${m.text()}`.slice(0, 300)));
  page.on('framenavigated', f => console.log(`[framenav] ${f.url()}`.slice(0, 200)));
}
page.on('request', req => {
  const u = req.url();
  if (u.startsWith('data:') || u.startsWith('blob:') || u.startsWith('about:')) return;
  if (!allowed.some(a => u.startsWith(a))) outside.push(u);
});

let code = 1;
try {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });

  await page.goto(invite.link);
  await page.locator('#code').fill(invite.code);
  await page.locator('#accept').click();
  await page.locator('#done').waitFor({ timeout: 15000 });
  // Point the frame straight at Odoo's login (Odoo's "/" 303-redirects, which a
  // proxied frame-load doesn't follow).
  await page.goto(`${ORIGIN}/s/odoo/?app=${encodeURIComponent('/web/login')}`);
  await page.locator('#login').click();
  await page.waitForURL(/\/s\/odoo\//, { timeout: 15000 });
  console.log('signed in to the gateway');

  // Odoo must render inside the isolated frame (proves the proxy + packPage +
  // frame-shim handle real Odoo assets).
  const frame = page.frameLocator('#app');
  await frame.locator('input[name="login"], #login').first().waitFor({ timeout: 45000 });
  console.log('Odoo login form rendered inside the sandbox');

  // Log in to Odoo through the ne_bridge adapter: the native <form method=post>
  // is blocked by the sandbox (no allow-forms), so ne_bridge intercepts the
  // submit and replays it through window.NE. On success the gateway follows
  // Odoo's redirect and the bridge rewrites the document to the backend page.
  await frame.locator('input[name="login"], #login').first().fill('admin');
  await frame.locator('input[name="password"], #password').first().fill('admin');
  await frame.locator('button[type="submit"], button:has-text("Log in")').first().click();

  // The real Odoo BACKEND must fully RENDER inside the isolation (proves
  // ne_bridge routes Odoo's rpc/XHR + fetch through NE end to end). Require the
  // navbar AND real app content to paint — not just the .o_web_client mount
  // root, which exists even when the webclient crashes on boot.
  await frame.locator('.o_main_navbar').first().waitFor({ timeout: 60000 });
  await frame.locator('.o_menu_systray').first().waitFor({ timeout: 30000 });
  // An actual action/view must be present (the default home action renders the
  // Apps kanban). This fails if the webclient mounted but rendered nothing.
  await frame.locator('.o_action_manager .o_action, .o_kanban_view, .o_list_view, .o_form_view').first().waitFor({ timeout: 30000 });
  await page.waitForTimeout(1500);
  console.log('Odoo BACKEND fully rendered inside the sandbox (navbar + action, logged in via ne_bridge, zero egress)');

  await page.screenshot({ path: process.env.SHOT ?? 'odoo-e2e.png' }).catch(() => {});
  // The isolation guarantee: nothing left the gateway origins.
  code = outside.length === 0 ? 0 : 1;
} catch (error) {
  console.error(String(error).slice(0, 800));
  await page.screenshot({ path: process.env.SHOT ?? 'odoo-e2e.png' }).catch(() => {});
}

console.log(`requests outside the isolation: ${outside.length}`);
for (const u of [...new Set(outside)].slice(0, 20)) console.log(`  LEAK ${u.slice(0, 160)}`);
console.log(`page errors: ${errors.length}`);
await browser.close();
gateway.close();
console.log(code === 0 ? 'PASS: Odoo rendered in isolation, zero egress' : 'FAIL');
process.exit(code);
