import { chromium } from 'playwright';
import { createAdmin, createAuth, openDatabase } from 'nullegress/auth';
import { createGateway } from 'nullegress/gateway';

const TARGET = process.env.TARGET ?? 'http://127.0.0.1:8080';
const db = openDatabase(':memory:');
const invite = createAdmin(db, 'http://localhost:8300').invite('alice', ['crm']);
const gateway = createGateway({
  services: { crm: { target: TARGET, sandboxPort: 8301 } },
  trustedPort: 8300,
  auth: createAuth({ db, origin: 'http://localhost:8300', unsafeAcceptVirtualAuthenticator: true }),
});
await gateway.listen();

const lastName = `Isolated${Date.now()}`;
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, headless: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
const errors = [];
const outside = [];
page.on('pageerror', error => errors.push(`pageerror: ${error.message}`.slice(0, 300)));
page.on('console', message => { if (message.type() === 'error') errors.push(`console: ${message.text()}`.slice(0, 300)); });
page.on('request', request => {
  const url = request.url();
  if (!url.startsWith('data:') && !url.startsWith('blob:') && !url.startsWith('http://localhost:8300/') && !url.startsWith('http://127.0.0.1:8301/')) outside.push(url);
});

let code = 1;
try {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
  await page.goto(invite.link);
  await page.locator('#code').fill(invite.code);
  await page.locator('#accept').click();
  await page.locator('#done').waitFor({ timeout: 10000 });
  await page.goto('http://localhost:8300/s/crm/');
  await page.locator('#login').click();
  await page.waitForURL('http://localhost:8300/s/crm/', { timeout: 10000 });
  console.log('registered and signed in to the gateway');
  const frame = page.frameLocator('#app');
  await frame.locator('#field-userName').fill('admin', { timeout: 30000 });
  await frame.locator('#field-password').fill('admin');
  await frame.locator('#btn-login').click();
  await frame.locator('text=My Activities').first().waitFor({ timeout: 30000 });
  await page.mouse.move(640, 2);
  await page.locator('#panel').waitFor({ state: 'visible', timeout: 2000 });
  await page.waitForTimeout(250);
  await page.screenshot({ path: process.env.SHOT_HOVER ?? 'gateway-e2e-hover.png' });
  await page.mouse.move(640, 400);
  await page.mouse.wheel(0, 800);
  await page.waitForTimeout(250);
  const outer = await page.evaluate(() => {
    window.scrollTo(0, 500);
    return { y: window.scrollY, scrollable: document.documentElement.scrollHeight > innerHeight || document.body.scrollHeight > innerHeight };
  });
  if (outer.y !== 0 || outer.scrollable) throw new Error(`gateway shell scrolled: ${JSON.stringify(outer)}`);
  console.log('logged in');

  const inner = page.frames().find(item => item.url().startsWith('http://127.0.0.1:8301/'));
  await inner.evaluate(() => { location.hash = '#Contact/create'; });
  await frame.locator('[data-name="lastName"] input, input[data-name="lastName"]').first().fill(lastName, { timeout: 30000 });
  await frame.locator('button[data-name="save"], button[data-action="save"]').first().click();
  await frame.locator(`text=${lastName}`).first().waitFor({ timeout: 30000 });
  await page.waitForTimeout(1000);

  const check = await fetch(`${TARGET}/api/v1/Contact?where[0][type]=equals&where[0][attribute]=lastName&where[0][value]=${lastName}`, {
    headers: { authorization: `Basic ${Buffer.from('admin:admin').toString('base64')}` },
  }).then(response => response.json());
  console.log(`contact saved on the machine: ${check.total === 1}`);
  await page.screenshot({ path: process.env.SHOT ?? 'gateway-e2e.png' });
  code = check.total === 1 ? 0 : 1;
} catch (error) {
  console.error(String(error).slice(0, 800));
  await page.screenshot({ path: process.env.SHOT ?? 'gateway-e2e.png' }).catch(() => {});
}
console.log(`requests outside the gateway: ${outside.length}`);
for (const url of [...new Set(outside)].slice(0, 15)) console.log(`  ${url.slice(0, 160)}`);
console.log(`errors: ${errors.length}`);
for (const error of [...new Set(errors)].slice(0, 15)) console.log(`  ${error}`);
await browser.close();
gateway.close();
process.exit(code);
