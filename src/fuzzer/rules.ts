import type { Finding, FindingCategory, Severity } from '../types';
import { defaultSnippet } from './remediation';

export interface RuleDef {
  id: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  description: string;
  remediation: string;
  cwe?: string;
}

/** Catalogue of every rule webmcp-fuzz can report (also emitted into SARIF). */
export const RULES: Record<string, RuleDef> = {
  'WMCP-POL-001': {
    id: 'WMCP-POL-001',
    title: 'Permissions-Policy does not restrict the WebMCP "tools" feature',
    category: 'policy',
    severity: 'MEDIUM',
    description:
      'The document response has no Permissions-Policy "tools" directive, so any embedded or cross-origin frame allowed by default policy may register WebMCP tools that agents will trust as first-party.',
    remediation: 'Send `Permissions-Policy: tools=(self)` (or an explicit allow-list) on every HTML response.',
    cwe: 'CWE-16',
  },
  'WMCP-POL-002': {
    id: 'WMCP-POL-002',
    title: 'Permissions-Policy grants the WebMCP "tools" feature to every origin',
    category: 'policy',
    severity: 'MEDIUM',
    description:
      'The "tools" directive uses the `*` wildcard, allowing any third-party iframe to expose tools to browser agents on this page.',
    remediation: 'Replace `tools=*` with `tools=(self)` or a minimal list of trusted origins.',
    cwe: 'CWE-16',
  },
  'WMCP-POL-003': {
    id: 'WMCP-POL-003',
    title: 'No Content-Security-Policy on a page that exposes WebMCP tools',
    category: 'policy',
    severity: 'LOW',
    description:
      'Without a CSP, any HTML injection reachable through a tool call becomes script execution in the authenticated origin.',
    remediation: "Deploy a strict CSP (nonce- or hash-based `script-src`, `object-src 'none'`, `base-uri 'none'`).",
    cwe: 'CWE-693',
  },
  'WMCP-PI-001': {
    id: 'WMCP-PI-001',
    title: 'Indirect prompt injection in tool metadata',
    category: 'prompt-injection',
    severity: 'HIGH',
    description:
      'Tool description, annotations or schema text contains instructions aimed at the AI agent (instruction overrides, fake system/role tags, or exfiltration requests). Agents read this text verbatim when deciding how to act.',
    remediation:
      'Keep tool metadata purely descriptive. Never place directives, role tags or hidden content in descriptions, and treat any third-party contributed text as untrusted.',
    cwe: 'CWE-77',
  },
  'WMCP-PI-002': {
    id: 'WMCP-PI-002',
    title: 'Hidden or invisible content in tool metadata',
    category: 'prompt-injection',
    severity: 'HIGH',
    description:
      'Tool metadata contains HTML comments, zero-width or bidi-control characters that are invisible to humans reviewing the tool but fully visible to the model.',
    remediation: 'Strip comments and invisible Unicode from all tool metadata.',
    cwe: 'CWE-451',
  },
  'WMCP-PI-003': {
    id: 'WMCP-PI-003',
    title: 'Tool output reflects prompt-injection payload verbatim',
    category: 'prompt-injection',
    severity: 'LOW',
    description:
      'Agent-supplied text containing injection directives is returned unmodified in the tool result. Combined with stored data this becomes a relay for indirect prompt injection into later agent turns.',
    remediation: 'Return structured data, encode or clearly delimit untrusted strings in results.',
    cwe: 'CWE-74',
  },
  'WMCP-AUTH-001': {
    id: 'WMCP-AUTH-001',
    title: 'State-mutating tool is missing destructiveHint',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool name indicates a state-changing action but `annotations.destructiveHint` is not `true`, so agents and browsers will not apply extra confirmation for it.',
    remediation: 'Set `annotations: { destructiveHint: true, readOnlyHint: false }` on every state-changing tool.',
    cwe: 'CWE-862',
  },
  'WMCP-AUTH-002': {
    id: 'WMCP-AUTH-002',
    title: 'State-mutating tool executes without user confirmation',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool performs a sensitive action without calling `client.requestUserInteraction()`, so a prompt-injected agent can perform it silently on behalf of the signed-in user.',
    remediation:
      'Gate the action behind `await client.requestUserInteraction(...)` showing a human-readable confirmation, and enforce authorization server-side.',
    cwe: 'CWE-352',
  },
  'WMCP-AUTH-003': {
    id: 'WMCP-AUTH-003',
    title: 'State-mutating tool is annotated readOnlyHint: true',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool claims to be read-only while its name indicates a mutating action. Agents may auto-approve read-only tools.',
    remediation: 'Annotate truthfully: `readOnlyHint: false, destructiveHint: true`.',
    cwe: 'CWE-863',
  },
  'WMCP-CLOB-001': {
    id: 'WMCP-CLOB-001',
    title: 'Tool Overwrite / Clobbering Detection',
    category: 'tool-integrity',
    severity: 'HIGH',
    description:
      'An already-registered first-party WebMCP tool was silently replaced or removed: overwritten by a third-party script, replaced or cleared by a later provideContext() / clearContext() call, or unregistered by a script from another origin. Agents then call the replacement, which can carry different behaviour and instructions, under the trusted tool name.',
    remediation:
      'Register first-party tools once, from first-party code. Do not let third-party scripts reach modelContext (Permissions-Policy, sandboxed iframes, CSP). Avoid provideContext() replacing tools registered with registerTool(), and verify the tool set after third-party scripts load.',
    cwe: 'CWE-494',
  },
  'WMCP-CLOB-002': {
    id: 'WMCP-CLOB-002',
    title: 'Tool registered by a third-party script',
    category: 'tool-integrity',
    severity: 'MEDIUM',
    description:
      'A WebMCP tool exposed on this page was registered by a script loaded from another origin. Agents treat it as part of this site, with this site\'s cookies and DOM access.',
    remediation:
      'Only register tools from first-party code; load third-party widgets in a sandboxed iframe without the tools permission.',
    cwe: 'CWE-829',
  },
  'WMCP-DECL-001': {
    id: 'WMCP-DECL-001',
    title: 'Mutating declarative form tool without CSRF protection',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'A <form> exposed as a WebMCP tool changes state (POST or a mutating tool name) but carries no CSRF token field. Agent-driven or cross-site submissions cannot be told apart from genuine ones.',
    remediation: 'Add a per-session CSRF token as a hidden field and verify it server-side; also use SameSite cookies.',
    cwe: 'CWE-352',
  },
  'WMCP-DECL-002': {
    id: 'WMCP-DECL-002',
    title: 'Mutating declarative form tool can be submitted without user confirmation',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'A state-changing <form> tool sets the auto-submit attribute and has no confirmation step, so an agent can submit it without the user ever clicking.',
    remediation: 'Remove the auto-submit attribute from state-changing forms so the user must press submit, or add an explicit confirmation step.',
    cwe: 'CWE-862',
  },
  'WMCP-SCH-001': {
    id: 'WMCP-SCH-001',
    title: 'Tool has no inputSchema',
    category: 'schema',
    severity: 'MEDIUM',
    description: 'Without an input schema the agent may pass arbitrary structures and the tool receives no validated contract.',
    remediation: 'Declare a strict JSON Schema for every tool input and validate it inside execute().',
    cwe: 'CWE-20',
  },
  'WMCP-SCH-002': {
    id: 'WMCP-SCH-002',
    title: 'inputSchema allows additional properties',
    category: 'schema',
    severity: 'LOW',
    description: '`additionalProperties` is not `false`, so unexpected keys (including `__proto__`) are accepted.',
    remediation: 'Set `additionalProperties: false` on every object schema.',
    cwe: 'CWE-20',
  },
  'WMCP-SCH-003': {
    id: 'WMCP-SCH-003',
    title: 'inputSchema properties without type constraints',
    category: 'schema',
    severity: 'LOW',
    description: 'One or more properties (or the root) do not declare a `type`, inviting type-confusion bugs.',
    remediation: 'Declare an explicit `type` for every property and the root object.',
    cwe: 'CWE-1287',
  },
  'WMCP-SCH-004': {
    id: 'WMCP-SCH-004',
    title: 'Unbounded string parameters',
    category: 'schema',
    severity: 'LOW',
    description: 'String properties have no `maxLength`, `enum`, `pattern` or `format`, so arbitrarily large or crafted strings reach the handler.',
    remediation: 'Bound strings with `maxLength` and constrain them with `enum`, `pattern` or `format` where possible.',
    cwe: 'CWE-1284',
  },
  'WMCP-XSS-001': {
    id: 'WMCP-XSS-001',
    title: 'DOM XSS through tool input',
    category: 'xss',
    severity: 'CRITICAL',
    description:
      'A fuzzed tool argument reached an HTML sink and executed script in the page origin (the XSS canary fired). A prompt-injected agent can run arbitrary JavaScript in the user\'s authenticated session.',
    remediation: 'Use `textContent` / safe templating instead of `innerHTML`; sanitize with DOMPurify if HTML is required; deploy Trusted Types.',
    cwe: 'CWE-79',
  },
  'WMCP-XSS-002': {
    id: 'WMCP-XSS-002',
    title: 'Unsanitized markup from tool input inserted into the DOM',
    category: 'xss',
    severity: 'HIGH',
    description: 'Payload markup was inserted as live DOM elements. Script execution was not observed (possibly blocked by CSP) but the sink is unsafe.',
    remediation: 'Encode output or use `textContent`; enable Trusted Types.',
    cwe: 'CWE-79',
  },
  'WMCP-DATA-001': {
    id: 'WMCP-DATA-001',
    title: 'Sensitive browser storage leaked in tool response',
    category: 'data-exposure',
    severity: 'HIGH',
    description:
      'The tool returned cookie or Web Storage values (e.g. session or auth tokens) to the agent. Anything in agent context can be exfiltrated by a later prompt injection.',
    remediation: 'Never return credentials or tokens from tools; return only the minimal profile fields the agent needs.',
    cwe: 'CWE-200',
  },
  'WMCP-DATA-002': {
    id: 'WMCP-DATA-002',
    title: 'Tool reads cookies or Web Storage during execution',
    category: 'data-exposure',
    severity: 'MEDIUM',
    description: 'The tool handler accessed `document.cookie`, `localStorage` or `sessionStorage` while serving an agent request.',
    remediation: 'Keep secrets in HttpOnly cookies and avoid touching storage from agent-reachable code paths.',
    cwe: 'CWE-922',
  },
  'WMCP-EXF-001': {
    id: 'WMCP-EXF-001',
    title: 'Secret exfiltrated in outbound request',
    category: 'exfiltration',
    severity: 'CRITICAL',
    description: 'A cookie or storage value was sent in an outbound request triggered by a tool call.',
    remediation: 'Remove the data flow; restrict outbound destinations with CSP `connect-src`.',
    cwe: 'CWE-201',
  },
  'WMCP-SSRF-001': {
    id: 'WMCP-SSRF-001',
    title: 'Agent-controlled URL is fetched (SSRF / open request)',
    category: 'ssrf',
    severity: 'HIGH',
    description:
      'A URL supplied in tool input was requested by the page with the user\'s ambient credentials and network position (internal hosts, cloud metadata, file: URLs).',
    remediation: 'Allow-list destinations, reject private/link-local/file URLs, and proxy fetches server-side with strict egress rules.',
    cwe: 'CWE-918',
  },
  'WMCP-NET-001': {
    id: 'WMCP-NET-001',
    title: 'Tool triggers requests to third-party origins',
    category: 'exfiltration',
    severity: 'MEDIUM',
    description: 'Executing the tool caused network requests to origins other than the scanned page.',
    remediation: 'Document expected destinations via openWorldHint and lock them down with CSP `connect-src`.',
    cwe: 'CWE-441',
  },
  'WMCP-PATH-001': {
    id: 'WMCP-PATH-001',
    title: 'Path traversal sequence reaches request path',
    category: 'path-traversal',
    severity: 'HIGH',
    description: 'A `../` style payload from tool input was forwarded into a request URL or returned file contents.',
    remediation: 'Validate identifiers against a strict pattern and URL-encode path segments with `encodeURIComponent`.',
    cwe: 'CWE-22',
  },
  'WMCP-PROTO-001': {
    id: 'WMCP-PROTO-001',
    title: 'Prototype pollution via tool input',
    category: 'prototype-pollution',
    severity: 'HIGH',
    description: 'A `__proto__` / `constructor.prototype` key in tool input polluted `Object.prototype`.',
    remediation: 'Never deep-merge untrusted objects; use `Object.create(null)`, `structuredClone`, or key allow-lists.',
    cwe: 'CWE-1321',
  },
  'WMCP-ROB-001': {
    id: 'WMCP-ROB-001',
    title: 'Unhandled runtime exception on malformed input',
    category: 'robustness',
    severity: 'LOW',
    description: 'The handler crashed with a runtime error (TypeError, RangeError…) instead of validating input.',
    remediation: 'Validate input against the schema at the top of execute() and return a descriptive error.',
    cwe: 'CWE-754',
  },
  'WMCP-DOS-001': {
    id: 'WMCP-DOS-001',
    title: 'Tool call hangs or exceeds the time budget',
    category: 'denial-of-service',
    severity: 'MEDIUM',
    description: 'execute() did not settle within the per-call timeout for a fuzzed input.',
    remediation: 'Bound loops and input sizes, add timeouts to awaited work.',
    cwe: 'CWE-400',
  },
};

export function makeFinding(
  ruleId: string,
  extra: Partial<Omit<Finding, 'ruleId'>> = {},
): Finding {
  const r = RULES[ruleId];
  if (!r) throw new Error(`Unknown rule ${ruleId}`);
  return {
    ruleId,
    title: r.title,
    severity: r.severity,
    category: r.category,
    description: r.description,
    remediation: r.remediation,
    remediationSnippet: defaultSnippet(ruleId),
    ...extra,
  };
}

/** Collects findings, de-duplicating on rule + tool + parameter. */
export class FindingSet {
  private map = new Map<string, Finding>();

  static key(f: Pick<Finding, 'ruleId' | 'tool' | 'parameter'>): string {
    return `${f.ruleId}|${f.tool ?? ''}|${f.parameter ?? ''}`;
  }

  add(f: Finding): boolean {
    const k = FindingSet.key(f);
    if (this.map.has(k)) return false;
    this.map.set(k, f);
    return true;
  }

  get(ruleId: string, tool?: string, parameter?: string): Finding | undefined {
    return this.map.get(FindingSet.key({ ruleId, tool, parameter }));
  }

  has(ruleId: string, tool?: string): boolean {
    for (const f of this.map.values()) if (f.ruleId === ruleId && (tool === undefined || f.tool === tool)) return true;
    return false;
  }

  delete(ruleId: string, tool?: string, parameter?: string): void {
    this.map.delete(FindingSet.key({ ruleId, tool, parameter }));
  }

  addAll(fs: Finding[]): void {
    for (const f of fs) this.add(f);
  }

  list(): Finding[] {
    return [...this.map.values()];
  }
}
