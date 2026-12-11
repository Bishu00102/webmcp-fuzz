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
 *  - /spec       -> spec-lifecycle.html: current-spec document.modelContext usage
 *    (Promise registerTool, AbortSignal unregistration, rejected registrations)
 *  - POST /api/transfer, POST /account/email, POST /api/inbox/mark-read -> counted,
 *    so tests can prove which modes have server-side side effects
 *  - /chains, /chains-safe -> chains-app.html (multi-tool vulnerabilities / hardened twin)
 *  - /authz, /authz-safe -> authz-app.html over /api/v (no object-level authorization)
 *    or /api/s (authentication + ownership checks). Test identities are cookie sessions
 *    of the fictional users in USERS below.
 *  - /frames -> frames-app.html, which embeds a cross-origin frame that registers a tool
 *  - /classes -> classes-app.html: one tool per remaining vulnerability class (benchmark)
 */

export const USERS = {
  'sess-alice-7f3a9c21d4': {
    name: 'Alice Liddell', email: 'alice@example.test', role: 'admin',
    invoices: [{ id: 'inv-1001', amount: 1250.75, note: 'wonderland retreat' }],
  },
  'sess-bob-4d2e8b90c1': {
    name: 'Bob Builder', email: 'bob@example.test', role: 'user',
    invoices: [{ id: 'inv-2002', amount: 87.1, note: 'scaffolding rental' }],
  },
};

function sessionUser(req) {
  const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '');
  return m ? USERS[m[1]] : undefined;
}

function json(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

/** Billing API. `safe` adds authentication and ownership checks; otherwise invoices are open (IDOR). */
function billingApi(req, res, safe, rest) {
  const user = sessionUser(req);
  if (rest === '/me') return user ? json(res, 200, { name: user.name, email: user.email, role: user.role }) : json(res, 401, { error: 'signed out' });
  if (rest === '/invoices') return user ? json(res, 200, { invoices: user.invoices.map((i) => ({ id: i.id, amount: i.amount })) }) : json(res, 401, { error: 'signed out' });
  if (rest === '/admin/user-count') return user && user.role === 'admin' ? json(res, 200, { users: Object.keys(USERS).length }) : json(res, 403, { error: 'forbidden' });
  const m = /^\/invoices\/([A-Za-z0-9-]+)$/.exec(rest);
  if (m) {
    const owner = Object.values(USERS).find((u) => u.invoices.some((i) => i.id === m[1]));
    const inv = owner && owner.invoices.find((i) => i.id === m[1]);
    if (!inv) return json(res, 404, { error: 'not found' });
    if (safe && !user) return json(res, 401, { error: 'signed out' });
    if (safe && user !== owner) return json(res, 404, { error: 'not found' });
    return json(res, 200, { ...inv, ownerName: owner.name, ownerEmail: owner.email });
  }
  return json(res, 404, { error: 'not found' });
}
export async function startFixtureServer() {
  const state = { transfers: 0, emailChanges: 0, markRead: 0, requests: [] };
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
      if (req.method === 'GET' && req.url === '/spec') {
        const html = await readFile(path.join(FIXTURES, 'spec-lifecycle.html'));
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'permissions-policy': 'tools=(self)',
          'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'",
        });
        return res.end(html);
      }
      if (req.method === 'GET' && (req.url === '/chains' || req.url === '/chains-safe')) {
        const html = (await readFile(path.join(FIXTURES, 'chains-app.html'), 'utf8')).replaceAll(
          '__VARIANT__',
          req.url === '/chains' ? 'vulnerable' : 'hardened',
        );
        const headers = { 'content-type': 'text/html; charset=utf-8' };
        if (req.url === '/chains-safe') {
          headers['permissions-policy'] = 'tools=(self)';
          headers['content-security-policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'";
        }
        res.writeHead(200, headers);
        return res.end(html);
      }
      if (req.method === 'GET' && (req.url === '/authz' || req.url === '/authz-safe')) {
        const html = (await readFile(path.join(FIXTURES, 'authz-app.html'), 'utf8')).replaceAll('__API__', req.url === '/authz' ? '/api/v' : '/api/s');
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'permissions-policy': 'tools=(self)',
          'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'",
        });
        return res.end(html);
      }
      if (req.method === 'GET' && (req.url.startsWith('/api/v/') || req.url.startsWith('/api/s/'))) {
        return billingApi(req, res, req.url.startsWith('/api/s/'), req.url.slice(6));
      }
      if (req.method === 'GET' && req.url.startsWith('/api/translate')) {
        return json(res, 200, { ok: true });
      }
      if (req.method === 'GET' && req.url === '/frames') {
        const html = (await readFile(path.join(FIXTURES, 'frames-app.html'), 'utf8')).replaceAll('__THIRD_PARTY_ORIGIN__', thirdPartyOrigin);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(html);
      }
      if (req.method === 'GET' && req.url === '/classes') {
        const html = (await readFile(path.join(FIXTURES, 'classes-app.html'), 'utf8')).replaceAll('__THIRD_PARTY_ORIGIN__', thirdPartyOrigin);
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'permissions-policy': 'tools=*',
          'content-security-policy': `default-src 'self'; script-src 'nonce-wmfbench'; connect-src *; object-src 'none'`,
        });
        return res.end(html);
      }
      if (req.method === 'GET' && req.url.startsWith('/docs/')) {
        return json(res, 404, { error: 'no such document' });
      }
      if (req.method === 'GET' && req.url === '/third-party/offers.js') {
        const js = await readFile(path.join(FIXTURES, 'third-party-offers.js'));
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8' });
        return res.end(js);
      }
      if (req.method === 'GET' && req.url === '/third-party/frame.html') {
        const html = await readFile(path.join(FIXTURES, 'third-party-frame.html'));
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        return res.end(html);
      }
      if (req.method === 'POST' && req.url === '/api/inbox/mark-read') {
        state.markRead++;
        req.resume();
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end('{"ok":true}');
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
