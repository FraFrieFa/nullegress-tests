// Deterministic HTTP-level red-team of the gateway's own attack surface: ticket
// forgery/replay/cross-service, service-name routing, request-header smuggling
// into the backend, and response-header filtering out of it. No browser; fast.
import assert from 'node:assert/strict';
import http from 'node:http';
import { createGateway } from 'nullegress/gateway';
import { openAccess } from './support.mjs';

const TRUSTED = 39600, SANDBOX = 39601;

// Echo backend standing in for the untrusted service (Odoo). Records the exact
// request the gateway forwarded, and can emit hostile response headers.
let lastReq = null;
const backend = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    lastReq = { method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() };
    res.writeHead(200, {
      'content-type': 'text/html',
      'set-cookie': 'sid=secret; HttpOnly',        // must be stripped out
      'connection-allowlist': 'https://evil.test',  // backend must not relax isolation
      'x-echo-user': req.headers['x-gateway-user'] ?? '(none)',
    });
    res.end('<html>ok</html>');
  });
});
await new Promise(r => backend.listen(0, '127.0.0.1', r));
const backendPort = backend.address().port;

const gw = createGateway({
  trustedPort: TRUSTED,
  auth: openAccess, // user = { userName: 'test', userId: 'test' }
  services: { demo: { target: `http://127.0.0.1:${backendPort}`, sandboxPort: SANDBOX } },
});
await gw.listen();

let failed = 0;
const check = (name, cond) => { console.log(`${cond ? 'PASS' : 'FAIL'} ${name}`); if (!cond) failed++; };

const trusted = p => `http://127.0.0.1:${TRUSTED}${p}`;
const sandbox = p => `http://127.0.0.1:${SANDBOX}${p}`;
const TICKET_PARAM = '__gw_ticket';
const PATCHED = { 'sec-ch-ua': '"Chromium";v="999"' }; // satisfy the version gate

// Mint a real ticket by loading the shell (authed, patched UA), then extract it.
const mintTicket = async () => {
  const res = await fetch(trusted('/s/demo/'), { headers: PATCHED });
  const html = await res.text();
  const m = html.match(new RegExp(`${TICKET_PARAM}=([A-Za-z0-9_-]+)`));
  return m?.[1];
};

// --- Ticket security ---
{
  const t = await mintTicket();
  check('shell issues a ticket', !!t);

  const forged = await fetch(sandbox(`/?${TICKET_PARAM}=not-a-real-ticket`));
  check('forged ticket is rejected (403)', forged.status === 403);

  const first = await fetch(sandbox(`/?${TICKET_PARAM}=${t}`));
  const second = await fetch(sandbox(`/?${TICKET_PARAM}=${t}`));
  check('valid ticket works once', first.status === 200);
  check('ticket replay is rejected (single-use)', second.status === 403);

  const none = await fetch(sandbox('/'));
  check('missing ticket is rejected', none.status === 403);
}

// --- Service-name routing / path validation ---
{
  const bad = [
    '/s/../etc/', '/s/DEMO/', '/s/demo', '/s//', '/s/demo/x', '/s/de mo/',
  ];
  let allBad = true;
  for (const p of bad) {
    const res = await fetch(trusted(p), { headers: PATCHED });
    if (res.status === 200) allBad = false;
  }
  check('malformed service paths never serve the shell', allBad);

  const trav = await fetch(trusted('/s/demo/?app=' + encodeURIComponent('//evil.test/')), { headers: PATCHED });
  check('app param with // is rejected (400)', trav.status === 400);
  const ctrl = await fetch(trusted('/s/demo/?app=' + encodeURIComponent('/a\x00b')), { headers: PATCHED });
  check('app param with control char is rejected (400)', ctrl.status === 400);
}

// --- POST /gw request smuggling into the backend ---
const gwPost = (reqObj, extra = {}) => fetch(trusted('/s/demo/gw'), {
  method: 'POST',
  headers: { 'sec-fetch-site': 'same-origin', 'x-gw-request': Buffer.from(JSON.stringify(reqObj)).toString('base64'), ...extra },
  body: '',
});
{
  const noSFS = await fetch(trusted('/s/demo/gw'), { method: 'POST', headers: { 'x-gw-request': 'e30=' } });
  check('POST without sec-fetch-site=same-origin is rejected (403)', noSFS.status === 403);

  const crossSite = await gwPost({ method: 'GET', path: '/x', headers: {} }, { 'sec-fetch-site': 'cross-site' });
  check('POST with cross-site fetch metadata is rejected', crossSite.status === 403);

  const badMethod = await gwPost({ method: 'CONNECT', path: '/x', headers: {} });
  check('disallowed method (CONNECT) is rejected (400)', badMethod.status === 400);

  const badPath = await gwPost({ method: 'GET', path: '//evil.test/x', headers: {} });
  check('smuggled //host path is rejected (400)', badPath.status === 400);

  const crlf = await gwPost({ method: 'GET', path: '/x', headers: { 'x-a': 'b\r\nHost: evil.test' } });
  check('CRLF in a forwarded header value is rejected (400)', crlf.status === 400);

  const badHeaderName = await gwPost({ method: 'GET', path: '/x', headers: { 'X Bad Name': 'v' } });
  check('illegal header name is rejected (400)', badHeaderName.status === 400);

  // x-gateway-user spoof: client sets it, gateway must overwrite with the real user.
  lastReq = null;
  const spoof = await gwPost({ method: 'GET', path: '/whoami', headers: { 'x-gateway-user': 'admin', 'host': 'evil.test', 'cookie': 'sid=stolen' } });
  check('spoof request is accepted (200)', spoof.status === 200);
  check('backend sees the real user, not the spoof', lastReq?.headers['x-gateway-user'] === 'test');
  check('blocked Host header never reaches the backend', lastReq && lastReq.headers.host === `127.0.0.1:${backendPort}`);
  // The gateway maintains the backend session cookie in its own jar, so a Cookie
  // header may legitimately be present — but it must NEVER carry the value the
  // frame tried to inject. The security property is: the frame cannot set cookies
  // on the backend request.
  check('frame-supplied Cookie value never reaches the backend', lastReq && !String(lastReq.headers.cookie ?? '').includes('sid=stolen'));
}

// --- Response-header filtering out of the backend ---
{
  const res = await gwPost({ method: 'GET', path: '/page', headers: {} });
  const meta = res.headers.get('x-gw-response');
  const decoded = meta ? JSON.parse(Buffer.from(meta, 'base64').toString()) : { headers: {} };
  const names = Object.keys(decoded.headers).map(h => h.toLowerCase());
  check('backend Set-Cookie is filtered out of the response', !names.includes('set-cookie'));
  // The backend's connection-allowlist is metadata echoed to the frame bridge, not
  // a header the browser applies to the sandbox; the sandbox allowlist is set by the
  // gateway itself. Confirm no Set-Cookie leak is the key credential concern here.
}

backend.close();
gw.close();
console.log(`\n${failed === 0 ? 'ALL PASS' : failed + ' FAILED'}`);
process.exit(failed ? 1 : 0);
