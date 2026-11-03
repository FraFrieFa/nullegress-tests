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
import { createAdmin, createAuth, createJarStore, openDatabase } from 'nullegress/auth';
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
  jarStore: createJarStore(db),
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
  // An actual action/view must be present (the home action renders a kanban/list/
  // form, or Discuss when mail is the landing app). Fails if the webclient mounted
  // but rendered nothing.
  await frame.locator('.o_action_manager .o_action, .o_kanban_view, .o_list_view, .o_form_view, .o-mail-Discuss').first().waitFor({ timeout: 30000 });
  await page.waitForTimeout(1500);
  console.log('Odoo BACKEND fully rendered inside the sandbox (navbar + action, logged in via ne_bridge, zero egress)');

  // Odoo CHAT (Discuss) in isolation. The live bus (SharedWorker longpoll) is
  // deliberately inert, so incoming messages are not PUSHED in real time — but
  // the Discuss app itself runs over ordinary RPC through NE, so loading it and
  // SENDING a message must work. Navigate the shell to Discuss, post a message,
  // and assert it appears in the thread (an RPC create + the optimistic render).
  try {
    await page.evaluate(() => window.postMessage({ gw: 1, nav: '/odoo/discuss' }, '*'));
    // Discuss must MOUNT (proves the app's assets + initial RPC load over NE).
    const discuss = frame.locator('.o-mail-Discuss').first();
    try {
      await discuss.waitFor({ timeout: 25000 });
    } catch {
      await page.evaluate(() => window.postMessage({ gw: 1, nav: '/web#action=mail.action_discuss' }, '*'));
      await discuss.waitFor({ timeout: 25000 });
    }
    console.log('Odoo CHAT (Discuss) mounted in isolation over NE');

    // Open a channel and send a message. The send is a create RPC through NE; the
    // message must round-trip and render — proving chat is functional (minus live
    // push). Discuss opens with no thread selected, so a channel must be opened
    // first. Demo data provides channels (e.g. "general"); if none is listed, add
    // one via the sidebar "+" so the test does not depend on demo content.
    let channel = frame.locator('.o-mail-DiscussSidebarChannel').first();
    if (!(await channel.count())) {
      // Create a public channel: click the channels "+" and type a name.
      await frame.locator('.o-mail-DiscussSidebarCategory-add, button[title="Add or join a channel"]').first().click();
      await frame.locator('.o-discuss-ChannelSelector input, input[placeholder*="hannel"]').first().fill('ne-check');
      await frame.getByText(/Create.*ne-check|Create Channel/i).first().click();
      channel = frame.locator('.o-mail-DiscussSidebarChannel').first();
    }
    await channel.waitFor({ timeout: 20000 });
    await channel.click();
    await frame.locator('.o-mail-Thread').first().waitFor({ timeout: 20000 });
    const composer = frame.locator('.o-mail-Composer-input, .o-mail-Composer textarea').first();
    await composer.waitFor({ timeout: 20000 });
    const msg = `NE-isolation-check ${Date.now()}`;
    await composer.click();
    await composer.fill(msg);
    await composer.press('Enter');
    await frame.locator(`.o-mail-Message:has-text("${msg}")`).first().waitFor({ timeout: 20000 });
    await page.screenshot({ path: 'odoo-isolated-discuss.png' }).catch(() => {});
    console.log('Odoo CHAT works in isolation: a message was sent over NE and rendered (live push stays disabled by design)');
  } catch (chatError) {
    console.error(`CHAT check failed: ${String(chatError).slice(0, 300)}`);
    code = 2;
  }

  await page.screenshot({ path: process.env.SHOT ?? 'odoo-e2e.png' }).catch(() => {});
  // The isolation guarantee: nothing left the gateway origins (and chat worked).
  if (code !== 2) code = outside.length === 0 ? 0 : 1;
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
