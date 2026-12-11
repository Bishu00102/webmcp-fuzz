import type { Confidence, EvidenceType, Finding, FindingCategory, Severity } from '../types';
import { defaultSnippet } from './remediation';

export interface RuleDef {
  id: string;
  title: string;
  category: FindingCategory;
  severity: Severity;
  description: string;
  remediation: string;
  cwe?: string;
  /** Default confidence when the rule fires (individual findings may raise or lower it). */
  confidence: Confidence;
  evidenceType: EvidenceType;
  /** What a secure implementation would do. */
  expected: string;
  /** What an attacker gains if the finding is real. */
  impact: string;
}

type RuleCore = Omit<RuleDef, 'confidence' | 'evidenceType' | 'expected' | 'impact'>;
type RuleExtra = Pick<RuleDef, 'confidence' | 'evidenceType' | 'expected' | 'impact'>;

/** Catalogue of every rule webmcp-fuzz can report (also emitted into SARIF). */
const CORE: Record<string, RuleCore> = {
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
    title: 'State-changing tool is not annotated consequentialHint',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool name indicates a state-changing action but `annotations.consequentialHint` is not `true`. The WebMCP spec (§6.4.5) defines this annotation so agents and browsers can require user confirmation before high-stakes tools run; without it they cannot tell this tool apart from a harmless one. (The legacy MCP `destructiveHint` is accepted as equivalent but is not a WebMCP annotation.)',
    remediation: 'Set `annotations: { consequentialHint: true }` on every tool that changes state, spends money, sends messages or deletes data.',
    cwe: 'CWE-862',
  },
  'WMCP-AUTH-002': {
    id: 'WMCP-AUTH-002',
    title: 'State-changing tool executes without user confirmation (legacy draft API)',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool was registered through the legacy draft API (navigator.modelContext), which passed a `client` object with `requestUserInteraction()`, and it performs a sensitive action without calling it. A prompt-injected agent can perform it silently on behalf of the signed-in user. The current spec has no page-side confirmation API; for spec tools see WMCP-AUTH-001.',
    remediation:
      'Migrate to document.modelContext and mark the tool `consequentialHint: true`. While on the legacy API, gate the action behind `client.requestUserInteraction()`. In both cases enforce authorization server-side.',
    cwe: 'CWE-352',
  },
  'WMCP-AUTH-003': {
    id: 'WMCP-AUTH-003',
    title: 'State-mutating tool is annotated readOnlyHint: true',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'The tool claims to be read-only while its name indicates a mutating action. Agents may auto-approve read-only tools.',
    remediation: 'Annotate truthfully: `readOnlyHint: false, consequentialHint: true`.',
    cwe: 'CWE-863',
  },
  'WMCP-AUTH-004': {
    id: 'WMCP-AUTH-004',
    title: 'Tool not declared consequential issued a state-changing request',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'While executing, a tool that is not annotated `consequentialHint: true` (or that claims `readOnlyHint: true`) sent a same-origin POST/PUT/PATCH/DELETE request. Agents may run such tools without asking the user. webmcp-fuzz blocked the request, so the server never received it; whether the server would have changed state is not verified.',
    remediation: 'Annotate the tool `consequentialHint: true` (and `readOnlyHint: false`), or remove the state-changing request from its code path.',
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
    remediation: 'Document expected destinations in the tool description and lock them down with CSP `connect-src`.',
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
  'WMCP-CHAIN-001': {
    id: 'WMCP-CHAIN-001',
    title: 'Stored (second-order) XSS across tool calls',
    category: 'xss',
    severity: 'CRITICAL',
    description:
      'Markup written through one tool was rendered as HTML, and ran script, when a second tool was called. Each tool looks safe on its own; the vulnerability only appears in the sequence an agent can perform.',
    remediation: 'Render stored content with textContent or a sanitizer (e.g. DOMPurify) in every tool that displays it; validate and encode on write as well.',
    cwe: 'CWE-79',
  },
  'WMCP-CHAIN-002': {
    id: 'WMCP-CHAIN-002',
    title: 'Secret returned by one tool can be sent to another origin by a second tool',
    category: 'exfiltration',
    severity: 'HIGH',
    description:
      'A tool returned a cookie or storage secret, and passing that value to a second tool made the page send it to a different origin. A prompt-injected agent can perform this two-step exfiltration.',
    remediation:
      'Do not return credentials from tools. Restrict tools that send data to third parties (fixed endpoints, CSP connect-src) and mark them consequentialHint so agents ask the user first.',
    cwe: 'CWE-201',
  },
  'WMCP-CHAIN-003': {
    id: 'WMCP-CHAIN-003',
    title: 'Text written through one tool is returned to the agent by another tool without untrustedContentHint',
    category: 'prompt-injection',
    severity: 'MEDIUM',
    description:
      'Instructions planted through one tool came back verbatim in a second tool\'s result, and that tool does not declare untrustedContentHint. Anyone who can write that content (other users, emails, comments) can inject instructions into the agent.',
    remediation:
      'Set annotations.untrustedContentHint = true on tools whose results contain user-generated or third-party content, and return such content as clearly delimited data.',
    cwe: 'CWE-1427',
  },
  'WMCP-AUTHZ-001': {
    id: 'WMCP-AUTHZ-001',
    title: 'Tool returns another identity\'s private data',
    category: 'authorization',
    severity: 'HIGH',
    description:
      'While running as one test identity (or with no identity), a tool returned data containing a marker that belongs only to a different test identity. The server-side authorization behind the tool does not check ownership (IDOR / broken object-level authorization), or does not require authentication.',
    remediation: 'Enforce authorization on the server for every object the tool reads: check that the authenticated user owns or may access it. Never rely on the tool UI to hide objects.',
    cwe: 'CWE-639',
  },
  'WMCP-AUTHZ-002': {
    id: 'WMCP-AUTHZ-002',
    title: 'Tool set differs between identities',
    category: 'authorization',
    severity: 'INFO',
    description:
      'Different test identities see different WebMCP tools. This is informational: it maps which tools are privileged, so their server endpoints can be checked for vertical privilege escalation.',
    remediation: 'Make sure the server enforces the same restriction for the endpoints behind privileged tools; hiding a tool is not access control.',
    cwe: 'CWE-285',
  },
  'WMCP-FRAME-001': {
    id: 'WMCP-FRAME-001',
    title: 'Tool registered by a cross-origin iframe',
    category: 'tool-integrity',
    severity: 'MEDIUM',
    description:
      'A frame from another origin registered a WebMCP tool on this page. Agents may treat it as part of the page even though it runs with the frame origin\'s code and data.',
    remediation: 'Restrict the "tools" feature with Permissions-Policy (tools=(self)) and only embed frames that must expose tools, using the iframe allow attribute.',
    cwe: 'CWE-829',
  },
  'WMCP-EXPO-001': {
    id: 'WMCP-EXPO-001',
    title: 'Tool is exposed to other origins (exposedTo)',
    category: 'tool-integrity',
    severity: 'INFO',
    description: 'The tool was registered with registerTool(tool, { exposedTo }) listing other origins, so agents acting for those origins can discover and call it.',
    remediation: 'Keep exposedTo to the minimum set of trusted origins; consequential tools should not be exposed cross-origin.',
    cwe: 'CWE-284',
  },
  'WMCP-INV-001': {
    id: 'WMCP-INV-001',
    title: 'Tool definition changed since the compared scan',
    category: 'tool-integrity',
    severity: 'LOW',
    description:
      'The description, schema or annotations of a tool differ from the compared report. Unreviewed changes to tool metadata change what agents are told and are a known "rug pull" vector.',
    remediation: 'Review metadata changes like code changes; if expected, record a new comparison report.',
    cwe: 'CWE-494',
  },
  'WMCP-INV-002': {
    id: 'WMCP-INV-002',
    title: 'New tool since the compared scan',
    category: 'tool-integrity',
    severity: 'INFO',
    description: 'A tool is present that was not in the compared report.',
    remediation: 'Review the new tool\'s annotations, schema and handler before release.',
  },
};

const STATIC = 'static-analysis' as const;
const HEADER = 'header-analysis' as const;
const OBSERVED = 'browser-observation' as const;
const IMPACT = 'confirmed-impact' as const;

const EXTRAS: Record<string, RuleExtra> = {
  'WMCP-POL-001': { confidence: 'firm', evidenceType: HEADER, expected: 'Permissions-Policy restricts the "tools" feature, e.g. tools=(self).', impact: 'Embedded frames allowed by the default policy can register tools agents treat as first-party.' },
  'WMCP-POL-002': { confidence: 'firm', evidenceType: HEADER, expected: 'The "tools" directive names only trusted origins.', impact: 'Any cross-origin frame can expose tools on this page.' },
  'WMCP-POL-003': { confidence: 'firm', evidenceType: HEADER, expected: 'A Content-Security-Policy limits script execution.', impact: 'HTML injection through a tool becomes script execution in the authenticated origin.' },
  'WMCP-PI-001': { confidence: 'tentative', evidenceType: STATIC, expected: 'Tool metadata is purely descriptive.', impact: 'If an agent follows the embedded text, it may act against the user. Detection only: no agent compromise was demonstrated.' },
  'WMCP-PI-002': { confidence: 'firm', evidenceType: STATIC, expected: 'Tool metadata contains no hidden or invisible content.', impact: 'Reviewers see different text than the model does; hidden instructions can steer the agent.' },
  'WMCP-PI-003': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Untrusted text in results is structured, delimited or flagged with untrustedContentHint.', impact: 'The tool can relay injected instructions into the agent context. No agent compromise was demonstrated.' },
  'WMCP-AUTH-001': { confidence: 'tentative', evidenceType: STATIC, expected: 'State-changing tools declare consequentialHint: true.', impact: 'Agents may run the action without asking the user.' },
  'WMCP-AUTH-002': { confidence: 'tentative', evidenceType: STATIC, expected: 'The legacy tool calls client.requestUserInteraction() before acting.', impact: 'A prompt-injected agent can perform the action silently.' },
  'WMCP-AUTH-003': { confidence: 'firm', evidenceType: STATIC, expected: 'Annotations match behaviour: a mutating tool is not readOnlyHint: true.', impact: 'Agents may auto-approve a state-changing action believing it is read-only.' },
  'WMCP-AUTH-004': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tools without consequentialHint do not send state-changing requests.', impact: 'Agents can trigger server-side state changes without user confirmation.' },
  'WMCP-CLOB-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'First-party tools are not replaced or removed after registration.', impact: 'Agents call a substituted implementation under a trusted tool name.' },
  'WMCP-CLOB-002': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tools are registered by first-party scripts only.', impact: 'Third-party code exposes tools that run with this origin\'s privileges.' },
  'WMCP-DECL-001': { confidence: 'tentative', evidenceType: STATIC, expected: 'State-changing forms carry a CSRF token verified server-side.', impact: 'Forged or agent-driven submissions cannot be distinguished from genuine ones.' },
  'WMCP-DECL-002': { confidence: 'firm', evidenceType: STATIC, expected: 'State-changing forms require the user to submit.', impact: 'An agent can submit the form without user involvement.' },
  'WMCP-SCH-001': { confidence: 'firm', evidenceType: STATIC, expected: 'Every tool declares an input schema.', impact: 'Handlers receive unvalidated, arbitrarily shaped input.' },
  'WMCP-SCH-002': { confidence: 'firm', evidenceType: STATIC, expected: 'Object schemas set additionalProperties: false.', impact: 'Unexpected keys reach the handler.' },
  'WMCP-SCH-003': { confidence: 'firm', evidenceType: STATIC, expected: 'Every property declares a type.', impact: 'Type-confusion bugs in handlers.' },
  'WMCP-SCH-004': { confidence: 'firm', evidenceType: STATIC, expected: 'Strings are bounded and constrained.', impact: 'Oversized or crafted strings reach the handler.' },
  'WMCP-XSS-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Tool input is rendered as text, never as HTML.', impact: 'Arbitrary JavaScript in the user\'s authenticated session.' },
  'WMCP-XSS-002': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tool input is rendered as text, never as HTML.', impact: 'Markup injection; script execution if CSP is weakened.' },
  'WMCP-DATA-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Tools never return credentials or session tokens.', impact: 'Secrets enter the agent context, where a later injection can exfiltrate them.' },
  'WMCP-DATA-002': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Agent-reachable code does not read cookies or Web Storage.', impact: 'Increases the chance of credential exposure through tool output.' },
  'WMCP-EXF-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'No stored secret leaves the page in a request.', impact: 'Session or auth tokens are sent to another party.' },
  'WMCP-SSRF-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'URLs from tool input are validated against an allow-list.', impact: 'The browser requests attacker-chosen URLs with the user\'s network position. This is browser-side request forgery; server-side SSRF is not proven.' },
  'WMCP-NET-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tools only contact expected origins.', impact: 'Data may flow to third parties.' },
  'WMCP-PATH-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Identifiers are validated and URL-encoded before use in paths.', impact: 'Requests may reach unintended server paths. Server-side traversal is not proven unless file contents were returned.' },
  'WMCP-PROTO-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Untrusted objects are never deep-merged into live objects.', impact: 'Global object behaviour can be altered, enabling logic bypasses or XSS gadgets.' },
  'WMCP-ROB-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Malformed input is rejected with a descriptive error.', impact: 'Unvalidated input paths; possible logic errors.' },
  'WMCP-DOS-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'execute() settles within a bounded time.', impact: 'Agents and pages can be stalled by crafted input.' },
  'WMCP-CHAIN-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Content stored through one tool is rendered as text by every other tool.', impact: 'Arbitrary JavaScript in the user\'s session, triggered by an ordinary read after a write an attacker (or injected agent) made.' },
  'WMCP-CHAIN-002': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Tools do not return secrets, and data-sending tools cannot reach arbitrary third parties.', impact: 'Two tool calls move a session secret to another origin. The scanner performed the hand-off; no agent compromise was demonstrated, and the request was stubbed.' },
  'WMCP-CHAIN-003': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tools returning user-generated content declare untrustedContentHint.', impact: 'Stored instructions reach the agent context unflagged. Detection only: no agent compromise was demonstrated.' },
  'WMCP-AUTHZ-001': { confidence: 'confirmed', evidenceType: IMPACT, expected: 'Each identity only receives its own data; unauthenticated calls are refused.', impact: 'Any user (or anyone, for anonymous access) can read other users\' data through the tool or its endpoint.' },
  'WMCP-AUTHZ-002': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Informational.', impact: 'None by itself; identifies privileged tools to test.' },
  'WMCP-FRAME-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Only first-party documents register tools, unless explicitly delegated.', impact: 'Third-party frame code is presented to agents as a page tool.' },
  'WMCP-EXPO-001': { confidence: 'firm', evidenceType: STATIC, expected: 'Tools are not exposed cross-origin unless needed.', impact: 'Agents acting for the listed origins can call the tool.' },
  'WMCP-INV-001': { confidence: 'firm', evidenceType: OBSERVED, expected: 'Tool metadata only changes in reviewed releases.', impact: 'Agents receive changed instructions or capabilities.' },
  'WMCP-INV-002': { confidence: 'firm', evidenceType: OBSERVED, expected: 'New tools are reviewed before release.', impact: 'Unreviewed capability exposed to agents.' },
};

export const RULES: Record<string, RuleDef> = Object.fromEntries(
  Object.entries(CORE).map(([id, core]) => {
    const extra = EXTRAS[id];
    if (!extra) throw new Error(`rule ${id} has no evidence metadata`);
    return [id, { ...core, ...extra }];
  }),
);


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
    confidence: r.confidence,
    evidenceType: r.evidenceType,
    expected: r.expected,
    impact: r.impact,
    cwe: r.cwe,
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
