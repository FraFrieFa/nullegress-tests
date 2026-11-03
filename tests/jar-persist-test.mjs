// Cookie-jar persistence: a backend login must survive a gateway process
// restart. The gateway keeps each backend's session cookies in a per-(session,
// service) jar; with a jarStore backed by the auth DB, that jar is durable and
// cascade-deleted with its session. No browser needed — drives the /gw channel
// directly with a forged-but-valid session row.
import fs from 'node:fs';
import http from 'node:http';
import { openDatabase, createJarStore } from 'nullegress/auth';
import { createGateway } from 'nullegress/gateway';

const TRUSTED = 8370, SANDBOX = 8371;

// Backend that sets a session cookie on /login and echoes whether the request
// arrived carrying it.
const backend = http.createServer((req, res) => {
  if (req.url === '/login') {
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': 'bsid=backend-secret; HttpOnly; Path=/' });
    return res.end('logged in');
  }
  res.writeHead(200, { 'content-type': 'text/plain' })
    .end(req.headers.cookie?.includes('bsid=backend-secret') ? 'HAS_SESSION' : 'NO_SESSION');
});
await new Promise(r => backend.listen(0, '127.0.0.1', r));
const target = `http://127.0.0.1:${backend.address().port}`;

// One DB file shared across both gateway "boots". A real session row is needed
// so the FK-backed jar persists (sessionId = the session hash).
const dbPath = `/tmp/ne-jar-${process.pid}.db`;
fs.rmSync(dbPath, { force: true });
const db = openDatabase(dbPath);
const SID = 'test'; // openAccessForTests uses sessionId 'test'
db.prepare('INSERT OR IGNORE INTO users (id, name, created) VALUES (?, ?, ?)').run('u', 'test', Date.now());
db.prepare('INSERT OR REPLACE INTO sessions (hash, user_id, created, last_seen) VALUES (?, ?, ?, ?)').run(SID, 'u', Date.now(), Date.now());

const { openAccessForTests } = await import('nullegress/gateway');

const boot = () => {
  const gw = createGateway({
    trustedPort: TRUSTED,
    services: { demo: { target, sandboxPort: SANDBOX } },
    auth: openAccessForTests,
    jarStore: createJarStore(db),
  });
  return gw;
};
const call = path => fetch(`http://127.0.0.1:${TRUSTED}/s/demo/gw`, {
  method: 'POST',
  // Connection: close so undici does not keep-alive a socket across the gateway
  // restart (closeAllConnections would otherwise leave a dead cached socket).
  headers: { 'sec-fetch-site': 'same-origin', connection: 'close', 'x-gw-request': Buffer.from(JSON.stringify({ method: 'GET', path, headers: {} })).toString('base64') },
}).then(r => r.text());

let failed = 0;
const check = (name, cond) => { console.log(`${cond ? 'PASS' : 'FAIL'} ${name}`); if (!cond) failed++; };

// Boot 1: log in to the backend (sets the cookie into the persisted jar).
let gw = boot();
await gw.listen();
await call('/login');
const before = await call('/check');
check('backend session present within the same process', before === 'HAS_SESSION');
await gw.close();

// Boot 2: brand-new gateway object, same DB. The jar must rehydrate.
gw = boot();
await gw.listen();
const after = await call('/check');
check('backend session SURVIVES a gateway restart (jar rehydrated)', after === 'HAS_SESSION');
await gw.close();

// Cascade: deleting the session drops the jar.
db.prepare('DELETE FROM sessions WHERE hash = ?').run(SID);
const leftover = db.prepare('SELECT 1 FROM cookie_jars WHERE session_hash = ?').get(SID);
check('deleting the session cascade-deletes its jar', !leftover);

backend.close();
db.close();
fs.rmSync(dbPath, { force: true });
console.log(`\n3 checks, ${failed} failed`);
process.exit(failed ? 1 : 0);
