import fs from 'node:fs';
import http from 'node:http';

export const openAccess = {
  handle: async () => false,
  check: () => ({ userId: 'test', userName: 'test', sessionId: 'test' }),
  allows: () => true,
};

const shim = fs.readFileSync(new URL('frame-shim.js', import.meta.resolve('nullegress/gateway')), 'utf8');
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
