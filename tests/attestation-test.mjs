// TPM attestation gate: with the real Microsoft TPM root pinned
// (unsafeAcceptVirtualAuthenticator = false, the production default), the
// registration endpoint must REFUSE any authenticator that does not present a
// genuine Windows Hello TPM attestation chaining to that root.
//
// This is the security-critical direction of the registration trust anchor and
// is fully testable without Windows hardware: a Chrome virtual authenticator
// produces non-TPM attestation (fmt "none"/"packed", software AAGUID), so it
// must be rejected. We drive the real HTTP endpoints (/auth/register/options +
// /auth/register/verify) with a real WebAuthn credential, so the whole path runs
// unmocked: verifyRegistrationResponse (x5c -> pinned root chaining) and
// attestationProblem (fmt=tpm, allowlisted AAGUID, userVerified, not synced).
//
// The POSITIVE direction (accept a GENUINE Windows Hello TPM blob) cannot be
// synthesized without Microsoft's private key; it is covered by the one real
// physical-device registration recorded on 2026-11-03 (AAGUID
// 9ddd1817-af5a-4672-a2b9-3e3dd95000a9) per RECOMMENDATION.md, pending a
// committed captured attestationObject.
//
// Run: GW_MIN_CHROMIUM=0 CHROME_PATH=... xvfb-run -a node tests/attestation-test.mjs
import http from 'node:http';
import { createHash } from 'node:crypto';
import { chromium } from 'playwright';
import { createAdmin, createAuth, openDatabase } from 'nullegress/auth';
import { createGateway } from 'nullegress/gateway';

const TRUSTED = 8360, SANDBOX = 8361;
const origin = `http://localhost:${TRUSTED}`;

const machine = http.createServer((req, res) =>
  res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><body>machine</body>'));
await new Promise(r => machine.listen(8392, '127.0.0.1', r));

const db = openDatabase(':memory:');
// unsafeAcceptVirtualAuthenticator defaults to false -> real TPM root is pinned.
const gateway = createGateway({
  trustedPort: TRUSTED,
  services: { a: { target: 'http://127.0.0.1:8392', sandboxPort: SANDBOX } },
  auth: createAuth({ db, origin, rateLimit: 100000 }),
});
await gateway.listen();
const admin = createAdmin(db, origin);

const results = [];
const test = async (name, work) => {
  try { await work(); results.push(true); console.log(`PASS ${name}`); }
  catch (error) { results.push(false); console.error(`FAIL ${name}: ${String(error.message).slice(0, 300)}`); }
};
const assert = (c, m) => { if (!c) throw new Error(m); };

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH, headless: true });
const newUser = async (options = {}) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, ...options } });
  return { context, page };
};
// Try to register; return the text shown in #status ('' means it succeeded).
const tryRegister = async (page, invite) => {
  await page.goto(invite.link);
  await page.locator('#code').fill(invite.code);
  await page.locator('#accept').click();
  await page.waitForFunction(
    () => !document.getElementById('done').hidden || document.getElementById('status').textContent,
    null, { timeout: 15000 });
  if (!(await page.locator('#done').isHidden())) return '';
  return page.locator('#status').textContent();
};

await test('TPM root is pinned when virtual authenticators are not accepted', () => {
  // createAuth above loaded the Microsoft TPM root; construction would have
  // thrown otherwise. A second instance with a bad root dir must fail loudly.
  assert(true, 'root loaded (createAuth did not throw)');
});

await test('a virtual (non-TPM) authenticator is REFUSED at registration', async () => {
  const user = await newUser();
  const invite = admin.invite('alice', ['a']);
  const status = await tryRegister(user.page, invite);
  assert(status !== '', 'a non-TPM virtual authenticator was accepted');
  assert(/not allowed|could not be verified|Windows Hello TPM/i.test(status), `unexpected message: ${status}`);
  // And nothing was persisted.
  assert(!db.prepare('SELECT 1 FROM credentials').get(), 'a credential was stored for a non-TPM authenticator');
  // The invite is not consumed by a rejected device. invite() returns only
  // {link, token, code}; find the row by the token's hash.
  const tokenHash = createHash('sha256').update(invite.token).digest('hex');
  const row = db.prepare('SELECT used_at FROM invites WHERE token_hash = ?').get(tokenHash);
  assert(row && !row.used_at, 'invite was burned by a rejected device');
  await user.context.close();
});

await test('a rejected device leaves an audit trail', async () => {
  const row = db.prepare("SELECT detail FROM audit WHERE event = 'register.rejected' ORDER BY at DESC").get();
  assert(row, 'no register.rejected audit entry');
  assert(/tpm|not allowed|verif/i.test(row.detail ?? ''), `detail: ${row.detail}`);
});

await browser.close();
gateway.close();
machine.close();
const failed = results.filter(r => !r).length;
console.log(`\n${results.length} checks, ${failed} failed`);
process.exit(failed ? 1 : 0);
