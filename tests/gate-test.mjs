// Asserts the browser-version gate: NullEgress fails closed (HTTP 403, no app
// frame, no ticket) unless Sec-CH-UA reports Chromium >= GW_MIN_CHROMIUM.
// Isolation depends on the Chromium 157 fix for the preconnect-during-nav leak
// (156 leaks, 157 does not); the gate fails closed below 157.
import assert from 'node:assert/strict';
import { openAccess, startGateway } from './support.mjs';

const MIN = 157; // gate runs at its default here (this script does NOT set GW_MIN_CHROMIUM)
const gw = await startGateway({
  trustedPort: 39500,
  services: { demo: { target: 'http://127.0.0.1:1', sandboxPort: 39501 } },
  env: { GW_MIN_CHROMIUM: String(MIN) },
});
const { cookie } = openAccess(gw);

const fetchShell = secChUa => fetch('http://127.0.0.1:39500/s/demo/', {
  headers: secChUa ? { cookie, 'sec-ch-ua': secChUa } : { cookie },
});

const cases = [
  ['Chromium 156 (unpatched)', '"Chromium";v="156", "Not=A?Brand";v="24"', 403],
  ['Chrome 157 (patched)', '"Chromium";v="157", "Google Chrome";v="157"', 200],
  ['Edge 158 (patched)', '"Microsoft Edge";v="158", "Chromium";v="158"', 200],
  ['Chrome 200 (future)', '"Chromium";v="200", "Google Chrome";v="200"', 200],
  ['no Sec-CH-UA (non-Chromium)', null, 403],
  ['GREASE only', '"Not.A/Brand";v="99"', 403],
];

let failed = 0;
for (const [label, ua, expect] of cases) {
  const res = await fetchShell(ua);
  const body = await res.text();
  const servesApp = body.includes('id="app"');
  const blocked = res.status === 403 && body.includes('Isolation unavailable');
  const ok = res.status === expect
    && (expect === 403 ? (blocked && !servesApp) : (servesApp && !body.includes('{{')));
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}: status ${res.status} (want ${expect})`);
  if (!ok) failed++;
}

await gw.close();
console.log(`\n${cases.length} checks, ${failed} failed (gate min = ${MIN})`);
process.exit(failed ? 1 : 0);
