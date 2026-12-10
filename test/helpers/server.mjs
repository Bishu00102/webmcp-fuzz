import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');

/**
 * Minimal fixture server, listening on 127.0.0.1.
 *  - /vulnerable  -> vulnerable-webmcp-app.html with NO security headers
 *  - /safe        -> safe-webmcp-app.html with Permissions-Policy + CSP
 *  - /third-party/widget.js -> referenced as http://localhost:<port>/…, i.e. a
 *    different origin from the page (http://127.0.0.1:<port>)
 *  - POST /api/transfer, POST /account/email -> counted, so tests can prove
 *    that audit-only and declarative scanning have no side effects
 */
export async function startFixtureServer() {
  const state = { transfers: 0, emailChanges: 0, requests: [] };
  let thirdPartyOrigin = '';
  const server = createServer(async (req, res) => {
    state.requests.push(`${req.method} ${req.url}`);
    try {
      if (req.method === 'GET' && (req.url === '/' || req.url === '/vulnerable')) {
        const html = (await readFile(path.join(FIXTURES, 'vulnerable-webmcp-app.html'), 'utf8')).replaceAll(
          '__THIRD_PARTY_ORIGIN__',
          thirdPartyOrigin,
        );
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(html);
      }
      if (req.method === 'GET' && req.url === '/safe') {
        const html = await readFile(path.join(FIXTURES, 'safe-webmcp-app.html'));
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'permissions-policy': 'tools=(self), camera=()',
          'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'",
        });
        return res.end(html);
      }
      if (req.method === 'GET' && req.url === '/third-party/widget.js') {
        const js = await readFile(path.join(FIXTURES, 'third-party-widget.js'));
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        return res.end(js);
      }
      if (req.method === 'POST' && (req.url === '/api/transfer' || req.url === '/account/email')) {
        if (req.url === '/api/transfer') state.transfers++;
        else state.emailChanges++;
        req.resume();
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end('{"ok":true}');
      }
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
    } catch (e) {
      res.writeHead(500);
      res.end(String(e));
    }
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  thirdPartyOrigin = `http://localhost:${port}`;
  return {
    url: `http://127.0.0.1:${port}`,
    thirdPartyOrigin,
    state,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
