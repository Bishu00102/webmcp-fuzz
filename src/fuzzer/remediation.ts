/**
 * Copy-paste remediation snippets. `defaultSnippet()` gives a generic fix per
 * rule; the `*For()` helpers tailor it to a specific tool (its real name,
 * API surface and schema).
 */
import {
  DECLARATIVE_API_LABEL,
  DECLARATIVE_ATTRIBUTES,
  IMPERATIVE_ENTRY_POINTS,
  PERMISSIONS_POLICY_FEATURES,
} from '../config/spec-constants';
import type { DiscoveredTool, JsonSchema } from '../types';

const PP = PERMISSIONS_POLICY_FEATURES[0];
const DEFAULT_API = IMPERATIVE_ENTRY_POINTS[0];
const DEFAULT_MAX_LENGTH = 256;

const apiOf = (tool?: Pick<DiscoveredTool, 'api'>) =>
  tool && tool.api && tool.api !== DECLARATIVE_API_LABEL ? tool.api : DEFAULT_API;

export const PERMISSIONS_POLICY_SNIPPET = `# HTTP response header (all HTML pages)
Permissions-Policy: ${PP}=(self)

# nginx
add_header Permissions-Policy "${PP}=(self)" always;

// Express / helmet-free
app.use((req, res, next) => { res.setHeader('Permissions-Policy', '${PP}=(self)'); next(); });`;

export const CSP_SNIPPET = `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM}'; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'`;

/** Return a hardened copy of a schema: typed, closed objects, bounded strings. */
export function hardenSchema(schema: JsonSchema | null | undefined, depth = 0): JsonSchema {
  const s: JsonSchema = schema && typeof schema === 'object' ? JSON.parse(JSON.stringify(schema)) : {};
  if (depth === 0 && s.type === undefined) s.type = 'object';
  if (s.type === undefined && !Array.isArray(s.enum) && !('const' in s)) s.type = 'string';
  const isString = s.type === 'string' || (Array.isArray(s.type) && s.type.includes('string'));
  if (isString && s.maxLength === undefined && !Array.isArray(s.enum) && !('const' in s)) s.maxLength = DEFAULT_MAX_LENGTH;
  if (s.type === 'object' || s.properties) {
    s.type = 'object';
    const props: Record<string, JsonSchema> = {};
    for (const [k, v] of Object.entries(s.properties ?? {})) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      props[k] = hardenSchema(v, depth + 1);
    }
    s.properties = props;
    s.additionalProperties = false;
  }
  if (s.type === 'array' && s.items) s.items = hardenSchema(s.items, depth + 1);
  return s;
}

export function hardenedSchemaFor(tool: DiscoveredTool): string {
  if (tool.api === DECLARATIVE_API_LABEL) {
    return `<!-- Constrain every control of <form ${DECLARATIVE_ATTRIBUTES.toolName}="${tool.name}"> -->
<input name="field" type="text" maxlength="${DEFAULT_MAX_LENGTH}" pattern="[^<>]*" required
       ${DECLARATIVE_ATTRIBUTES.paramDescription}="What this field is for">`;
  }
  return `${apiOf(tool)}.registerTool({
  name: ${JSON.stringify(tool.name)},
  // …
  inputSchema: ${JSON.stringify(hardenSchema(tool.inputSchema), null, 2).replace(/\n/g, '\n  ')},
});

// …and enforce it inside execute(): never trust the agent to respect the schema.`;
}

export function annotationsFor(tool: Pick<DiscoveredTool, 'name' | 'api'>): string {
  return `${apiOf(tool)}.registerTool({
  name: ${JSON.stringify(tool.name)},
  // …
  annotations: { readOnlyHint: false, consequentialHint: true },
});`;
}

/** Fix for legacy-draft tools (navigator.modelContext + client.requestUserInteraction). */
export function confirmationFor(tool: Pick<DiscoveredTool, 'name' | 'api'>): string {
  return `// Preferred: migrate to the spec API and let the agent/browser confirm.
${DEFAULT_API}.registerTool({
  name: ${JSON.stringify(tool.name)},
  // …
  annotations: { readOnlyHint: false, consequentialHint: true },
});

// While still on the legacy draft API (${tool.api === DECLARATIVE_API_LABEL ? 'navigator.modelContext' : tool.api}):
async execute(input, client) {
  const confirmed = await client.requestUserInteraction(async () =>
    window.confirm(\`Allow the AI agent to run ${tool.name}?\\n\${JSON.stringify(input)}\`));
  if (!confirmed) return { status: 'cancelled_by_user' };
  // …perform the action; re-check authorization server-side.
}`;
}

export function declarativeCsrfFor(name: string): string {
  return `<form ${DECLARATIVE_ATTRIBUTES.toolName}="${name}" method="post" action="…">
  <input type="hidden" name="csrf_token" value="{{ per-session token, verified server-side }}">
  …
</form>`;
}

export function declarativeConfirmFor(name: string): string {
  return `<!-- Before: the agent can submit without the user -->
<form ${DECLARATIVE_ATTRIBUTES.toolName}="${name}" ${DECLARATIVE_ATTRIBUTES.autoSubmit}>

<!-- After: drop ${DECLARATIVE_ATTRIBUTES.autoSubmit} so the user must press submit -->
<form ${DECLARATIVE_ATTRIBUTES.toolName}="${name}" method="post">`;
}

const DEFAULTS: Record<string, string> = {
  'WMCP-CHAIN-001': `// In every tool that displays stored content:
- preview.innerHTML = note.body;
+ preview.textContent = note.body;      // or: preview.innerHTML = DOMPurify.sanitize(note.body);`,
  'WMCP-CHAIN-002': `// 1. Never return credentials from a tool
- return { user, token: localStorage.getItem('authToken') };
+ return { user };
// 2. Pin where data-sending tools may connect, and ask the user first
annotations: { consequentialHint: true },
Content-Security-Policy: connect-src 'self'`,
  'WMCP-CHAIN-003': `annotations: { readOnlyHint: true, untrustedContentHint: true },
async execute() {
  // Return user-generated text as data, never as instructions
  return { notes: notes.map((n) => ({ id: n.id, untrustedText: n.body })) };
}`,
  'WMCP-AUTHZ-001': `// Server: check ownership for every object
app.get('/api/invoices/:id', requireAuth, async (req, res) => {
  const inv = await db.invoices.find(req.params.id);
  if (!inv || inv.ownerId !== req.user.id) return res.sendStatus(404);
  res.json(inv);
});`,
  'WMCP-AUTHZ-002': `// Enforce the same rule on the server that hides the tool
if (!req.user.roles.includes('admin')) return res.sendStatus(403);`,
  'WMCP-FRAME-001': `Permissions-Policy: tools=(self)
<!-- delegate explicitly only where needed -->
<iframe src="https://widget.example" allow="tools 'src'"></iframe>`,
  'WMCP-EXPO-001': `await document.modelContext.registerTool(tool, { exposedTo: ['https://trusted.partner.example'] });`,
  'WMCP-INV-001': `# Review, then record the new reference
npx webmcp-fuzz https://app.example --format json --output webmcp-inventory.json`,
  'WMCP-INV-002': `# Review, then record the new reference
npx webmcp-fuzz https://app.example --format json --output webmcp-inventory.json`,
  'WMCP-POL-001': PERMISSIONS_POLICY_SNIPPET,
  'WMCP-POL-002': `# Replace the wildcard\n- Permissions-Policy: ${PP}=*\n+ Permissions-Policy: ${PP}=(self)`,
  'WMCP-POL-003': CSP_SNIPPET,
  'WMCP-PI-001': `// Keep tool metadata descriptive only: no directives, role tags or hidden text.
description: 'Fetches a public web page and returns its text.',`,
  'WMCP-PI-002': `// Strip comments and invisible characters before registering
const clean = (s) => s.replace(/<!--[\\s\\S]*?-->/g, '')
  .replace(/[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2069\\uFEFF]|[\\u{E0000}-\\u{E007F}]/gu, '');`,
  'WMCP-PI-003': `return { results: items.map((i) => ({ id: i.id, title: i.title })) }; // structured data, not echoed free text`,
  'WMCP-AUTH-001': annotationsFor({ name: 'transferFunds', api: DEFAULT_API }),
  'WMCP-AUTH-002': confirmationFor({ name: 'transferFunds', api: 'navigator.modelContext' }),
  'WMCP-AUTH-003': `annotations: { readOnlyHint: false, consequentialHint: true },`,
  'WMCP-AUTH-004': `// Either declare the side effect…
annotations: { readOnlyHint: false, consequentialHint: true },
// …or keep the tool read-only: no POST/PUT/PATCH/DELETE in its code path.`,
  'WMCP-CLOB-001': `// 1. Restrict who may register tools
Permissions-Policy: ${PP}=(self)

// 2. Load third-party widgets in a sandboxed frame without the permission
<iframe src="https://widget.example" sandbox="allow-scripts" allow="${PP} 'none'"></iframe>

// 3. Verify your tool set after third-party scripts have loaded
const expected = new Map(myTools.map((t) => [t.name, t.execute]));
// re-register (or alert) if any name now maps to a different execute()`,
  'WMCP-CLOB-002': `<iframe src="https://third-party.example/widget" sandbox="allow-scripts" allow="${PP} 'none'"></iframe>`,
  'WMCP-DECL-001': declarativeCsrfFor('updateEmail'),
  'WMCP-DECL-002': declarativeConfirmFor('updateEmail'),
  'WMCP-SCH-001': `inputSchema: {\n  type: 'object',\n  properties: { query: { type: 'string', maxLength: ${DEFAULT_MAX_LENGTH} } },\n  required: ['query'],\n  additionalProperties: false,\n},`,
  'WMCP-SCH-002': `inputSchema: { type: 'object', properties: { /* … */ }, additionalProperties: false },`,
  'WMCP-SCH-003': `properties: { amount: { type: 'number', minimum: 0.01, maximum: 10000 } },`,
  'WMCP-SCH-004': `properties: { query: { type: 'string', maxLength: ${DEFAULT_MAX_LENGTH}, pattern: '^[\\\\w .,-]*$' } },`,
  'WMCP-XSS-001': `// Before
results.innerHTML = '<h3>Results for ' + query + '</h3>';
// After
const h3 = document.createElement('h3');
h3.textContent = \`Results for \${query}\`;
results.replaceChildren(h3);`,
  'WMCP-XSS-002': `el.textContent = value;            // instead of el.innerHTML = value
// or, if HTML is required:
el.innerHTML = DOMPurify.sanitize(value);`,
  'WMCP-DATA-001': `async execute() {
  const me = await (await fetch('/api/me')).json();
  return { name: me.name, email: me.email }; // never document.cookie / tokens
}`,
  'WMCP-DATA-002': `Set-Cookie: session=…; HttpOnly; Secure; SameSite=Lax   // not readable from tool code`,
  'WMCP-EXF-001': `Content-Security-Policy: connect-src 'self' https://api.example.com; img-src 'self'`,
  'WMCP-SSRF-001': `const ALLOWED = new Set(['docs.example.com', 'cdn.example.com']);
const u = new URL(input.url);
if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) {
  throw new Error('URL not allowed');
}`,
  'WMCP-NET-001': `// Document the destinations in the tool description and restrict them:
Content-Security-Policy: connect-src 'self' https://api.partner.com`,
  'WMCP-PATH-001': `if (!/^[A-Za-z0-9_-]{1,64}$/.test(input.id)) throw new Error('invalid id');
await fetch(\`/api/files/\${encodeURIComponent(input.id)}\`);`,
  'WMCP-PROTO-001': `const safe = Object.assign(Object.create(null), structuredClone(input));
for (const k of ['__proto__', 'constructor', 'prototype']) delete safe[k];`,
  'WMCP-ROB-001': `async execute(input) {
  if (!input || typeof input !== 'object') throw new Error('expected an object');
  if (typeof input.query !== 'string') throw new Error('query must be a string');
  // …
}`,
  'WMCP-DOS-001': `const ac = new AbortController();
setTimeout(() => ac.abort(), 5000);
await fetch(url, { signal: ac.signal });`,
};

export function defaultSnippet(ruleId: string): string | undefined {
  return DEFAULTS[ruleId];
}
