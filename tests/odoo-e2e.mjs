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

  // NOTE: Odoo's login is a native <form method=post>. NE's sandbox is
  // allow-scripts only (no allow-forms), so the isolation BLOCKS the form POST
  // by design. Odoo's post-login SPA uses XHR (which the frame-shim proxies), so
  // full use would need login via Odoo's JSON-RPC through the shim. We fill the
  // form to demonstrate it is interactive, but do not require the POST to land —
  // the guarantee under test is "Odoo renders in isolation with zero egress".
  try {
    await frame.locator('input[name="login"], #login').first().fill('admin');
    await frame.locator('input[name="password"], #password').first().fill('admin');
    console.log('Odoo login form is interactive (native POST is intentionally blocked by the sandbox)');
  } catch { /* form shape differs; not fatal */ }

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
