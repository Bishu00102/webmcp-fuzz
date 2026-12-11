/** Shared types for webmcp-fuzz. */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export const SEVERITY_ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export function severityRank(s: Severity): number {
  return SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(s);
}

export type FindingCategory =
  | 'policy'
  | 'prompt-injection'
  | 'authorization'
  | 'tool-integrity'
  | 'schema'
  | 'xss'
  | 'data-exposure'
  | 'ssrf'
  | 'exfiltration'
  | 'path-traversal'
  | 'prototype-pollution'
  | 'robustness'
  | 'denial-of-service';

/**
 * Tool annotations. `readOnlyHint`, `untrustedContentHint`, `consequentialHint`
 * and `debugging` are defined by the WebMCP spec (ToolAnnotations dictionary).
 * `destructiveHint`, `idempotentHint` and `openWorldHint` come from MCP and
 * earlier WebMCP drafts; they are still read, but reported as legacy.
 */
export interface ToolAnnotations {
  readOnlyHint?: boolean;
  untrustedContentHint?: boolean;
  consequentialHint?: boolean;
  debugging?: boolean;
  /** Legacy (MCP / earlier drafts). */
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  title?: string;
  [key: string]: unknown;
}

/** JSON Schema subset we reason about. Unknown keys are preserved. */
export interface JsonSchema {
  type?: string | string[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  enum?: unknown[];
  maxLength?: number;
  minLength?: number;
  maximum?: number;
  minimum?: number;
  pattern?: string;
  format?: string;
  description?: string;
  [key: string]: unknown;
}

/** Who registered a tool (or changed the tool set), as seen from inside the page. */
export interface RegistrationInfo {
  ts: number;
  /** URL of the calling script (page URL for inline scripts), if it could be determined. */
  scriptUrl: string | null;
  scriptOrigin: string | null;
  /** True when the calling script's origin differs from the page origin. */
  thirdParty: boolean;
  /** Call stack at registration time (truncated). */
  stack: string;
}

/** Extra metadata for tools discovered from <form toolname="…"> elements. */
export interface DeclarativeFormInfo {
  method: string;
  action: string;
  autoSubmit: boolean;
  hasCsrfToken: boolean;
  confirmationAttribute: string | null;
  /** CSS selector that locates the form. */
  selector: string;
  hiddenFields: string[];
}

/** A tool-set change that replaced or removed an already-registered tool. */
export interface ClobberEvent {
  kind: 'overwrite' | 'removed' | 'cleared' | 'unregistered';
  name: string;
  /** API and method that made the change. */
  api: string;
  method: string;
  by: RegistrationInfo;
  previous: {
    api: string;
    source: string;
    description: string;
    registration: RegistrationInfo | null;
  };
  /** Whether the new definition differs from the old one (overwrite only). */
  definitionChanged: boolean;
}

/** A tool as captured by the pre-load hook or the declarative form scan. */
export interface DiscoveredTool {
  name: string;
  description: string;
  /** Spec ModelContextTool.title, if given. */
  title?: string;
  inputSchema: JsonSchema | null;
  /** Spec ModelContextTool.outputSchema, if given. */
  outputSchema?: JsonSchema;
  annotations: ToolAnnotations;
  /** API surface: document.modelContext, navigator.modelContext or declarative-form. */
  api: string;
  /** How the tool was registered. */
  source: 'registerTool' | 'provideContext' | 'declarative';
  /** Who registered it (imperative tools only). */
  registration?: RegistrationInfo | null;
  /** Form details (declarative tools only). */
  declarative?: DeclarativeFormInfo;
  /** Whether the execute() source references requestUserInteraction. */
  usesUserInteraction: boolean;
  /** First 4 KB of execute.toString() for static review. */
  executeSource: string;
  /** Whether it was later unregistered. */
  unregistered: boolean;
  registeredAt: number;
  /** Spec `registerTool(tool, { exposedTo })` origins, if any were given. */
  exposedTo?: string[];
  /** Whether registration used an AbortSignal (the spec's way to unregister). */
  hasAbortSignal?: boolean;
  /** Which version of the API registered it. */
  apiFlavor?: ApiFlavor;
  /** Set when the tool was registered inside an iframe rather than the top-level document. */
  frame?: { url: string; origin: string; main: boolean };
}

/**
 * `spec`: the current WebMCP spec surface (document.modelContext).
 * `legacy-draft`: methods/entry points from earlier drafts (navigator.modelContext,
 * unregisterTool, provideContext, clearContext, client.requestUserInteraction).
 * `declarative`: the <form toolname> proposal (not part of the spec).
 */
export type ApiFlavor = 'spec' | 'legacy-draft' | 'declarative';

/** One entry of the in-page tool lifecycle log. */
export interface LifecycleEvent {
  kind: 'registered' | 'rejected' | 'unregistered' | 'replaced' | 'cleared';
  name: string;
  api: string;
  method: string;
  ts: number;
  by: RegistrationInfo;
  /** DOMException name for rejected registrations. */
  error?: string;
  /** Set for events recorded inside an iframe. */
  frameUrl?: string;
}

/**
 * How much the evidence supports the finding.
 *  - confirmed: the security impact itself was observed (script ran, secret left the page…)
 *  - firm: the unsafe behaviour was observed, impact depends on context
 *  - tentative: inferred from metadata, names or text patterns; needs manual review
 */
export type Confidence = 'confirmed' | 'firm' | 'tentative';
export const CONFIDENCE_ORDER: Confidence[] = ['confirmed', 'firm', 'tentative'];

/** Where the evidence comes from. Browser observations are not server-side proof. */
export type EvidenceType = 'static-analysis' | 'header-analysis' | 'browser-observation' | 'confirmed-impact';

export interface Reproduction {
  /** Scan mode needed to reproduce. */
  mode: 'passive' | 'active' | 'active+state-changes';
  tool?: string;
  /** JSON input passed to execute(). */
  input?: string;
  steps: string[];
  /** Mutation seed, when the input came from the seeded mutation engine. */
  seed?: number;
  /** Fuzz case ID within the tool (stable for a given seed and schema). */
  caseId?: string;
  /** Chain ID, for multi-tool findings (replay with `webmcp-fuzz replay <trace> --chain <id>`). */
  chainId?: string;
}

export interface Finding {
  /** Stable identifier: rule + affected tool/parameter + origin. */
  id?: string;
  ruleId: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  description: string;
  tool?: string;
  parameter?: string;
  /** JSON-serialised payload that reproduces the finding. */
  payload?: string;
  evidence?: string;
  /** Plain-language fix guidance. */
  remediation: string;
  /** Copy-paste code / config that applies the fix (tailored to the tool where possible). */
  remediationSnippet?: string;
  confidence?: Confidence;
  evidenceType?: EvidenceType;
  /** Origin of the scanned page the finding applies to. */
  origin?: string;
  expected?: string;
  observed?: string;
  impact?: string;
  reproduction?: Reproduction;
  /** A command that fails while this finding is present and passes once it is fixed. */
  regressionTest?: string;
  cwe?: string;
}

export interface MonitorEvent {
  kind:
    | 'fetch'
    | 'xhr'
    | 'beacon'
    | 'websocket'
    | 'cookie-read'
    | 'cookie-write'
    | 'storage-read'
    | 'storage-write'
    | 'error'
    | 'unhandledrejection'
    | 'user-interaction'
    | 'dom-injection';
  detail: string;
  /** Value observed (e.g. cookie string read). Truncated. */
  value?: string;
  ts: number;
}

/** Result of one execute() call inside the page. */
export interface ExecutionOutcome {
  ok: boolean;
  timedOut: boolean;
  result?: string;
  errorName?: string;
  errorMessage?: string;
  durationMs: number;
  events: MonitorEvent[];
  xssTriggered: boolean;
  prototypePolluted: boolean;
  userInteractionRequested: boolean;
}

/** Network request captured by Playwright during a tool call. */
export interface CapturedRequest {
  url: string;
  method: string;
  postData?: string;
  external: boolean;
  blocked: boolean;
  /** Same-origin state-changing request blocked by the network guard (never reached the server). */
  stateChangeBlocked?: boolean;
}

/** How a tool was classified by the execution policy. */
export type ToolRiskClass = 'read-only' | 'consequential' | 'unclassified';

export interface ToolClassification {
  riskClass: ToolRiskClass;
  reasons: string[];
}

/** A same-origin request the network guard blocked during a tool call. */
export interface BlockedRequest {
  tool: string;
  caseId: string;
  method: string;
  url: string;
}

/** One execute() call, for the execution trace. */
export interface TraceEntry {
  seq: number;
  tool: string;
  caseId: string;
  payloadClass: string;
  parameter?: string;
  label: string;
  ok: boolean;
  timedOut: boolean;
  error?: string;
  durationMs: number;
  requests: number;
  blockedRequests: number;
}

export interface ExecutionReport {
  mode: 'passive' | 'active';
  allowStateChanges: boolean;
  /** Why state-changing execution was permitted on this host (local host or explicit confirmation). */
  stateChangeAuthorization?: string;
  classifications: Record<string, ToolClassification>;
  executedTools: string[];
  skippedTools: Array<{ name: string; reason: string }>;
  blockedRequests: BlockedRequest[];
  trace: TraceEntry[];
}

export interface ScanOptions {
  url: string;
  /** Navigation / overall wait timeout in ms. */
  timeout?: number;
  /** Per execute() call timeout in ms. */
  callTimeout?: number;
  headers?: Record<string, string>;
  /**
   * Call tools' execute() (default false: passive audit only). Read-only and
   * unclassified tools are executed; consequential tools need allowStateChanges.
   */
  active?: boolean;
  /** Also execute tools classified as consequential (state-changing). Requires active. */
  allowStateChanges?: boolean;
  /** Host name the user typed to authorize state changes on a non-local target. */
  confirmTarget?: string;
  /** Deprecated: passive is now the default. If true, forces passive mode. */
  auditOnly?: boolean;
  headless?: boolean;
  /** Only fuzz these tool names (default: all). */
  tools?: string[];
  /** Extra ms to wait after load for late tool registration. */
  settleMs?: number;
  /** Log progress lines. */
  onProgress?: (msg: string) => void;
  /** Mutation seed (active mode). Default 1; always recorded in the result. */
  seed?: number;
  /** Seeded mutation cases per tool (default 12; 0 disables). */
  mutations?: number;
  /** Run multi-tool attack chains (requires active). */
  chains?: boolean;
  /** Upper bound on generated chains (default 20). */
  maxChains?: number;
  /** Controlled test identities for authorization testing (requires active). */
  identities?: TestIdentity[];
  /** Also test with no credentials when identities are given (default true). */
  anonymous?: boolean;
  /** Previous inventory to compare with (`--compare`). */
  compare?: { label: string; tools: DiscoveredTool[] };
  /** Path the chain trace will be written to (used in regression-test commands). */
  traceFile?: string;
  /** Extra CLI flags needed to reproduce findings (e.g. `--config file`). */
  reproduceFlags?: string;
}

export interface ScanResult {
  target: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  auditOnly: boolean;
  scanner: { name: string; version: string };
  httpStatus: number | null;
  responseHeaders: Record<string, string>;
  modelContextNative: boolean;
  /** Imperative entry points that existed natively (the rest were polyfilled). */
  nativeEntryPoints: string[];
  tools: DiscoveredTool[];
  clobberEvents: ClobberEvent[];
  lifecycle: LifecycleEvent[];
  execution: ExecutionReport;
  findings: Finding[];
  /** Present when --baseline was used. */
  baseline?: { path: string; suppressed: number; suppressedKeys: string[] };
  /** Mutation seed used (active mode). */
  seed?: number;
  /** Present when chains ran. */
  chains?: ChainReport;
  /** Present when identities were tested. */
  authz?: AuthzReport;
  /** Present when --compare was used. */
  inventoryDiff?: InventoryDiff;
  stats: {
    toolsDiscovered: number;
    payloadsExecuted: number;
    findingsBySeverity: Record<Severity, number>;
  };
}

// ---------------------------------------------------------------------------
// Attack chains (multi-tool, stateful)
// ---------------------------------------------------------------------------

/** A value taken from an earlier step's parsed result: `{ "$from": { "step": 0, "path": "id" } }`. */
export interface ChainBinding {
  $from: { step: number; path: string };
}

export interface ChainStep {
  tool: string;
  /** Input object; values may be ChainBinding placeholders resolved at run time. */
  input: Record<string, unknown>;
}

export type ChainKind = 'second-order-injection' | 'secret-flow';

export interface ChainSpec {
  id: string;
  kind: ChainKind;
  steps: ChainStep[];
  /** Unique marker planted by the chain (injection chains). */
  canary?: string;
  /** Why the generator built this chain. */
  rationale: string;
}

export interface ChainStepResult {
  tool: string;
  /** The input actually sent, after bindings were resolved (secrets redacted). */
  input: string;
  ok: boolean;
  error?: string;
  /** Result text, clipped (secrets redacted). */
  result?: string;
  xssTriggered: boolean;
  externalRequests: string[];
  blockedRequests: number;
}

export interface ChainRun {
  spec: ChainSpec;
  status: 'executed' | 'skipped' | 'error';
  reason?: string;
  steps: ChainStepResult[];
  /** Rule IDs this run produced. */
  findings: string[];
  /** What was observed, in one line, whether or not it produced a finding. */
  verdict: string;
  durationMs: number;
}

/** Producer→consumer data edge: `from`'s result field can feed `to`'s parameter. */
export interface ToolEdge {
  from: string;
  to: string;
  field: string;
  param: string;
}

export interface ToolGraph {
  edges: ToolEdge[];
  /** Behaviour tags per tool, from the observation pass and metadata. */
  tags: Record<string, string[]>;
}

export interface ChainReport {
  graph: ToolGraph;
  maxChains: number;
  generated: number;
  runs: ChainRun[];
}

/** File written by --trace-output and read by `webmcp-fuzz replay`. */
export interface ChainTraceFile {
  format: 'webmcp-fuzz-chain-trace';
  version: 1;
  target: string;
  createdAt: string;
  scanner: string;
  chains: ChainSpec[];
}

// ---------------------------------------------------------------------------
// Identities and authorization testing
// ---------------------------------------------------------------------------

/** A controlled test identity, declared by the user in the config file. */
export interface TestIdentity {
  name: string;
  /** Extra request headers for this identity (e.g. Authorization). Never written to reports. */
  headers?: Record<string, string>;
  /** Cookies set on the target origin for this identity. Never written to reports. */
  cookies?: Array<{ name: string; value: string; path?: string }>;
  /** Path to a Playwright storageState JSON file. */
  storageState?: string;
  /**
   * Strings that only this identity's private data contains (e.g. its email, name,
   * account balance). Not identifiers: those are harvested automatically.
   */
  markers: string[];
}

export interface AuthzTest {
  tool: string;
  /** Identity the call ran as ("anonymous" for no credentials). */
  as: string;
  /** Identity whose harvested identifier was used as input, if any. */
  inputFrom?: string;
  parameter?: string;
  outcome: 'leak' | 'no-foreign-marker' | 'error';
  /** Identity whose marker appeared, for leaks. */
  leakedFrom?: string;
}

export interface AuthzReport {
  identities: Array<{ name: string; tools: string[]; ownMarkersSeen: boolean; harvestedIds: number }>;
  anonymous: boolean;
  tests: AuthzTest[];
  /** Notes that limit what the tests can show (e.g. markers never seen). */
  warnings: string[];
}

// ---------------------------------------------------------------------------
// Inventory comparison
// ---------------------------------------------------------------------------

export interface InventoryDiff {
  comparedWith: string;
  added: string[];
  removed: string[];
  changed: Array<{ name: string; fields: string[] }>;
  unchanged: number;
}
