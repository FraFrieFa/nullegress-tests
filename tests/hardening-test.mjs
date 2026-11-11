import http from 'node:http';
import { openAccess, startGateway } from './support.mjs';

const TRUSTED = 8380, SANDBOX = 8381;
const backend = http.createServer((req, res) => {
  const cookie = req.headers.cookie ?? '';
  if (req.url === '/set') return res.writeHead(200, { 'set-cookie': ['a=1; Path=/', 'scoped=2; Path=/admin', 'gone=3; Path=/'] }).end();
  if (req.url === '/expire') return res.writeHead(200, { 'set-cookie': ['gone=; Max-Age=0; Path=/', 'a=old; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/'] }).end();
  if (req.url === '/doc.json') return res.writeHead(404, { 'content-type': 'application/json' }).end('{"missing":true}');
  if (req.url === '/bare') return res.writeHead(200, { 'content-type': 'text/html' }).end('<!doctype html><p>bare</p>');
  res.writeHead(200, { 'content-type': 'text/plain' }).end(cookie);
});
await new Promise(r => backend.listen(0, '127.0.0.1', r));
const gw = await startGateway({ trustedPort: TRUSTED, services: { demo: { target: `http://127.0.0.1:${backend.address().port}`, sandboxPort: SANDBOX }, down: { target: 'http://127.0.0.1:1', sandboxPort: SANDBOX + 1 } }, env: { GW_RATE_LIMIT: '3' } });
const session = openAccess(gw);

let failed = 0, count = 0;
const check = (name, cond) => { count++; console.log(`${cond ? 'PASS' : 'FAIL'} ${name}`); if (!cond) failed++; };
const call = (path, service = 'demo') => fetch(`http://127.0.0.1:${TRUSTED}/s/${service}/gw`, {
  method: 'POST',
  headers: { cookie: session.cookie, 'sec-fetch-site': 'same-origin', 'x-gw-request': Buffer.from(JSON.stringify({ method: 'GET', path, headers: {} })).toString('base64') },
});
const text = async path => (await call(path)).text();
const ticket = async () => (await (await fetch(`http://127.0.0.1:${TRUSTED}/s/demo/?app=${encodeURIComponent('/bare')}`, { headers: { cookie: session.cookie, 'sec-ch-ua': '"Chromium";v="999"' } })).text()).match(/__gw_ticket=([\w-]+)/)[1];
const frame = async path => fetch(`http://127.0.0.1:${SANDBOX}${path}${path.includes('?') ? '&' : '?'}__gw_ticket=${await ticket()}`);

await call('/set');
check('cookies are sent on matching paths', (await text('/check')) === 'a=1; gone=3');
check('path-scoped cookies are sent only under their path', (await text('/admin/x')).startsWith('scoped=2'));
await call('/expire');
check('Max-Age=0 and past Expires delete cookies', (await text('/check')) === '' && (await text('/admin/x')) === 'scoped=2');

check('an unreachable backend answers 502', (await call('/', 'down')).status === 502);

const json = await frame('/doc.json');
check('the frame keeps the backend status and content type', json.status === 404 && json.headers.get('content-type') === 'application/json' && (await json.text()) === '{"missing":true}');
const bare = await (await frame('/bare')).text();
check('the shim goes after the doctype when there is no <head>', bare.startsWith('<!doctype html><script>'));

const forwarded = ip => fetch(`http://127.0.0.1:${TRUSTED}/auth/login/options`, { method: 'POST', headers: { 'content-type': 'application/json', 'sec-fetch-site': 'same-origin', 'x-forwarded-for': `203.0.113.9, ${ip}` }, body: '{}' }).then(r => r.status);
const flood = [];
for (let i = 0; i < 4; i++) flood.push(await forwarded('198.51.100.1'));
check('rate limiting is per forwarded client', flood.at(-1) === 429 && (await forwarded('198.51.100.2')) === 200);

const stale = await ticket();
gw.db.prepare('DELETE FROM sessions WHERE hash = ?').run(session.sessionId);
check('a ticket is useless once its session ends', (await fetch(`http://127.0.0.1:${SANDBOX}/bare?__gw_ticket=${stale}`)).status === 403);

let refused = false;
try { gw.admin('grant', 'test', 'typo'); } catch { refused = true; }
check('admin refuses unknown service names', refused);

await gw.close();
backend.close();
console.log(`\n${count} checks, ${failed} failed`);
process.exit(failed ? 1 : 0);
