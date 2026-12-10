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

export interface ToolAnnotations {
  readOnlyHint?: boolean;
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
  inputSchema: JsonSchema | null;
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
}

export interface Finding {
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
}

export interface ScanOptions {
  url: string;
  /** Navigation / overall wait timeout in ms. */
  timeout?: number;
  /** Per execute() call timeout in ms. */
  callTimeout?: number;
  headers?: Record<string, string>;
  auditOnly?: boolean;
  headless?: boolean;
  /** Only fuzz these tool names (default: all). */
  tools?: string[];
  /** Extra ms to wait after load for late tool registration. */
  settleMs?: number;
  /** Log progress lines. */
  onProgress?: (msg: string) => void;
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
  findings: Finding[];
  /** Present when --baseline was used. */
  baseline?: { path: string; suppressed: number; suppressedKeys: string[] };
  stats: {
    toolsDiscovered: number;
    payloadsExecuted: number;
    findingsBySeverity: Record<Severity, number>;
  };
}
