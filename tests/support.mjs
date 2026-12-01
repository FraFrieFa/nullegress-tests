import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const SOURCE = process.env.NULLEGRESS_SOURCE;
export const BIN = process.env.NULLEGRESS_BIN;
if (!SOURCE || !BIN) {
  throw new Error('NULLEGRESS_SOURCE and NULLEGRESS_BIN are required; run the suite with nix develop --command npm run <suite>');
}
if (!fs.existsSync(BIN) || !fs.existsSync(path.join(SOURCE, 'src/frame-shim.js'))) {
  throw new Error('The gateway binary or source is missing from the Nix shell');
}

const children = new Set();
process.on('exit', () => children.forEach(child => child.kill()));
const tempDb = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'nullegress-')), 'auth.db');

export const startGateway = async ({ trustedPort, services, origin = `http://localhost:${trustedPort}`, dbPath = tempDb(), env = {} }) => {
  const fullEnv = { ...process.env, PUBLIC_ORIGIN: origin, TRUSTED_PORT: String(trustedPort), SERVICES: JSON.stringify(services), AUTH_DB: dbPath, ...env };
  const child = spawn(BIN, [], { env: fullEnv, stdio: ['ignore', 'pipe', 'inherit'] });
  children.add(child);
  const exited = new Promise(resolve => child.once('exit', code => { children.delete(child); resolve(code); }));
  await new Promise((resolve, reject) => {
    child.stdout.on('data', data => String(data).includes('Gateway:') && resolve());
    exited.then(code => reject(new Error(`gateway exited with ${code}`)));
  });
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000');
  const admin = (...args) => execFileSync(BIN, ['admin', ...args], { env: fullEnv, encoding: 'utf8' });
  return {
    db, dbPath, origin, admin, services,
    invite: (name, list) => {
      const out = admin('invite', name, list.join(','));
      const link = out.match(/one channel: (\S+)/)[1];
      return { link, token: link.split('#')[1], code: out.match(/another:\s+(\S+)/)[1] };
    },
    close: () => { child.kill(); return exited; },
  };
};

export const exitCode = env => new Promise(resolve => {
  spawn(BIN, [], { env: { ...process.env, AUTH_DB: tempDb(), ...env }, stdio: 'ignore' }).once('exit', resolve);
});

export const openAccess = gateway => {
  const now = Date.now();
  gateway.db.prepare('INSERT OR IGNORE INTO users (id, name, created) VALUES (?, ?, ?)').run(crypto.randomUUID(), 'test', now);
  const { id } = gateway.db.prepare("SELECT id FROM users WHERE name = 'test'").get();
  for (const service of Object.keys(gateway.services)) gateway.db.prepare('INSERT OR IGNORE INTO access (user_id, service) VALUES (?, ?)').run(id, service);
  const token = crypto.randomBytes(32).toString('base64url');
  const sessionId = crypto.createHash('sha256').update(token).digest('hex');
  gateway.db.prepare('INSERT INTO sessions (hash, user_id, created, last_seen) VALUES (?, ?, ?, ?)').run(sessionId, id, now, now);
  return { token, sessionId, cookie: `__Host-gw_session=${token}` };
};

const shim = fs.readFileSync(path.join(SOURCE, 'src/frame-shim.js'), 'utf8');
const injectedShim = `<script>${shim.replace(/<\/script/gi, '<\\/script')}</script>`;

export const weakenedSandbox = ({ listenPort, sandboxPort, stripHeaders = false, stripShim = false }) => http.createServer((req, res) => {
  const upstream = http.request({ host: '127.0.0.1', port: sandboxPort, method: req.method, path: req.url, headers: req.headers }, response => {
    const chunks = [];
    response.on('data', chunk => chunks.push(chunk));
    response.on('end', () => {
      const headers = { ...response.headers };
      delete headers['content-length'];
      if (stripHeaders) {
        delete headers['content-security-policy'];
        delete headers['connection-allowlist'];
      }
      let body = Buffer.concat(chunks).toString('utf8');
      if (stripShim) body = body.replace(injectedShim, '');
      res.writeHead(response.statusCode, headers).end(body);
    });
  });
  upstream.on('error', () => res.writeHead(502).end());
  req.pipe(upstream);
}).listen(listenPort, '127.0.0.1');
