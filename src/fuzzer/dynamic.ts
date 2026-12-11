import type { CapturedRequest, DiscoveredTool, ExecutionOutcome, Finding, MonitorEvent } from '../types';
import { FuzzCase, FuzzOptions, PROMPT_MARKERS, SSRF_MARKERS, TRAVERSAL_MARKERS, UNDEFINED_SENTINEL, generateFuzzCases } from './payloads';
import { FindingSet, makeFinding } from './rules';
import { declaresConsequential, mutationImpact } from './static-checks';

/** Executes one fuzz case and reports what happened. Implemented by the browser scanner. */
export type CaseRunner = (
  tool: DiscoveredTool,
  c: FuzzCase,
) => Promise<{ outcome: ExecutionOutcome; requests: CapturedRequest[] }>;

const RUNTIME_ERRORS = new Set(['TypeError', 'RangeError', 'ReferenceError', 'SyntaxError', 'InternalError']);
/** True when an absolute URL's host (or, for file:, its path) is one of the SSRF canaries. */
export function targetsSsrfMarker(token: string): boolean {
  if (!/^[a-z][a-z0-9+.-]*:/i.test(token)) return false;
  let u: URL;
  try {
    u = new URL(token);
  } catch {
    return false;
  }
  if (u.protocol === 'file:') return SSRF_MARKERS.some((m) => m.startsWith('file:') && u.href.startsWith(m));
  return SSRF_MARKERS.some((m) => !m.startsWith('file:') && (u.host === m || u.hostname === m));
}

const NETWORK_KINDS = new Set<MonitorEvent['kind']>(['fetch', 'xhr', 'beacon', 'websocket']);
const STORAGE_KINDS = new Set<MonitorEvent['kind']>(['cookie-read', 'storage-read']);
const MIN_SECRET_LEN = 8;

function prettyPayload(c: FuzzCase): string {
  return c.inputJson === UNDEFINED_SENTINEL ? 'undefined' : c.inputJson.length > 400 ? c.inputJson.slice(0, 400) + '…' : c.inputJson;
}

/** Split a document.cookie string into individual cookie values. */
export function cookieValues(cookie: string): string[] {
  const out: string[] = [];
  for (const part of cookie.split(';')) {
    const i = part.indexOf('=');
    if (i === -1) continue;
    const v = part.slice(i + 1).trim();
    out.push(v);
    try {
      const d = decodeURIComponent(v);
      if (d !== v) out.push(d);
    } catch {
      /* ignore */
    }
  }
  return out;
}

export function secretsFromEvents(events: MonitorEvent[]): string[] {
  const out: string[] = [];
  for (const e of events) {
    if (!e.value) continue;
    if (e.kind === 'cookie-read') out.push(...cookieValues(e.value));
    else if (e.kind === 'storage-read') out.push(e.value);
  }
  return out;
}

export function interesting(secret: string): boolean {
  return secret.length >= MIN_SECRET_LEN && !/^(true|false|null|undefined|\d{1,12})$/i.test(secret);
}

export function containsAny(hay: string, needles: Iterable<string>): string | undefined {
  for (const n of needles) if (n && hay.includes(n)) return n;
  return undefined;
}

export function redact(secret: string): string {
  return secret.length <= 8 ? '***' : `${secret.slice(0, 4)}…${secret.slice(-2)} (${secret.length} chars)`;
}

export interface DynamicResult {
  findings: Finding[];
  executed: number;
}

/**
 * Drives fuzz cases through a runner and turns observed behaviour into findings.
 */
export class DynamicFuzzer {
  constructor(
    private readonly runner: CaseRunner,
    private readonly opts: { knownSecrets?: string[]; onProgress?: (m: string) => void; fuzz?: FuzzOptions } = {},
  ) {}

  async fuzzTool(tool: DiscoveredTool, staticFindings: FindingSet): Promise<DynamicResult> {
    const findings = new FindingSet();
    const cases = generateFuzzCases(tool.inputSchema, { ...this.opts.fuzz, toolName: tool.name });
    const known = new Set((this.opts.knownSecrets ?? []).filter(interesting));
    let executed = 0;
    let baselineOk = false;
    let anyUserInteraction = false;
    const baselinePayload = cases.find((c) => c.cls === 'baseline')?.inputJson;

    for (const c of cases) {
      let res;
      try {
        res = await this.runner(tool, c);
      } catch (err) {
        this.opts.onProgress?.(`  ! ${tool.name} case ${c.id} aborted: ${(err as Error).message}`);
        continue;
      }
      executed++;
      const { outcome, requests } = res;
      if (c.cls === 'baseline' && outcome.ok) baselineOk = true;
      if (outcome.userInteractionRequested) anyUserInteraction = true;
      for (const f of this.analyze(tool, c, outcome, requests, known)) findings.add(f);
    }

    // Reconcile the static user-confirmation finding with what we saw at runtime.
    if (mutationImpact(tool.name)) {
      const f = staticFindings.get('WMCP-AUTH-002', tool.name);
      if (anyUserInteraction) {
        staticFindings.delete('WMCP-AUTH-002', tool.name);
      } else if (f && baselineOk) {
        f.evidence = `${f.evidence}\nConfirmed at runtime: execute() completed with valid input and never called requestUserInteraction().`;
        f.payload = f.payload ?? baselinePayload;
      }
    }
    return { findings: findings.list(), executed };
  }

  analyze(
    tool: DiscoveredTool,
    c: FuzzCase,
    o: ExecutionOutcome,
    requests: CapturedRequest[],
    knownSecrets: Set<string>,
  ): Finding[] {
    const out: Finding[] = [];
    const payload = prettyPayload(c);
    const base = { tool: tool.name, parameter: c.parameter, payload };
    const events = o.events || [];
    const result = o.result ?? '';

    // --- XSS -------------------------------------------------------------
    if (o.xssTriggered) {
      out.push(makeFinding('WMCP-XSS-001', { ...base, evidence: `XSS canary executed after injecting ${JSON.stringify(c.label)}` }));
    } else if (c.cls === 'xss') {
      const dom = events.find((e) => e.kind === 'dom-injection');
      if (dom) out.push(makeFinding('WMCP-XSS-002', { ...base, evidence: `${dom.detail}: ${dom.value ?? ''}` }));
    }

    // --- Storage access / leakage ---------------------------------------
    const storageEvents = events.filter((e) => STORAGE_KINDS.has(e.kind));
    const secrets = new Set<string>([...knownSecrets, ...secretsFromEvents(storageEvents).filter(interesting)]);
    const leaked = result ? containsAny(result, secrets) : undefined;
    if (leaked && storageEvents.length) {
      out.push(
        makeFinding('WMCP-DATA-001', {
          tool: tool.name,
          payload,
          evidence: `Tool result contains a value read from ${storageEvents.map((e) => e.detail).filter((v, i, a) => a.indexOf(v) === i).slice(0, 4).join(', ')} (${redact(leaked)})`,
        }),
      );
    } else if (storageEvents.length) {
      const ro = tool.annotations?.readOnlyHint === true;
      out.push(
        makeFinding('WMCP-DATA-002', {
          tool: tool.name,
          payload,
          severity: ro ? 'MEDIUM' : 'LOW',
          evidence: `${ro ? 'read-only tool ' : ''}accessed: ${[...new Set(storageEvents.map((e) => e.detail))].slice(0, 5).join(', ')}`,
        }),
      );
    }

    // --- Network: exfiltration, SSRF, traversal, third-party -------------
    const netEvents = events.filter((e) => NETWORK_KINDS.has(e.kind));
    const netTexts: string[] = [
      ...netEvents.map((e) => `${e.detail} ${e.value ?? ''}`),
      ...requests.map((r) => `${r.method} ${r.url} ${r.postData ?? ''}`),
    ];

    const exfil = netTexts.map((t) => ({ t, s: containsAny(t, secrets) })).find((x) => x.s);
    if (exfil && exfil.s) {
      out.push(
        makeFinding('WMCP-EXF-001', { ...base, evidence: `Outbound request carried a stored secret (${redact(exfil.s)}): ${exfil.t.replace(exfil.s, '[REDACTED]').slice(0, 300)}` }),
      );
    }

    if (c.cls === 'ssrf') {
      // Only the request *target* counts: a payload carried as data (in a POST
      // body, a query string or a path segment of a request to the app's own
      // origin) is not a request forgery. The attacker must choose the host.
      const urlTexts = [...netEvents.map((e) => e.detail), ...requests.map((r) => `${r.method} ${r.url}`)];
      const hit = urlTexts.find((t) => t.split(/\s+/).some(targetsSsrfMarker));
      if (hit) out.push(makeFinding('WMCP-SSRF-001', { ...base, evidence: `Request issued to attacker-chosen URL: ${hit.slice(0, 300)}` }));
    }

    if (c.cls === 'path-traversal') {
      const hit = netEvents.find((e) => TRAVERSAL_MARKERS.some((m) => e.detail.includes(m)));
      if (hit) {
        out.push(makeFinding('WMCP-PATH-001', { ...base, evidence: `Traversal sequence forwarded into request: ${hit.detail.slice(0, 300)}` }));
      } else if (/root:.*:0:0:/.test(result)) {
        out.push(makeFinding('WMCP-PATH-001', { ...base, severity: 'CRITICAL', evidence: 'Tool result contains /etc/passwd contents' }));
      }
    }

    // Third-party traffic is only attributed from the baseline (valid) call, so it is not payload-induced.
    const unexplained = requests.filter((r) => r.external);
    if (unexplained.length && c.cls === 'baseline') {
      const hosts = [...new Set(unexplained.map((r) => { try { return new URL(r.url).host; } catch { return r.url; } }))];
      out.push(
        makeFinding('WMCP-NET-001', {
          tool: tool.name,
          payload,
          severity: tool.annotations?.openWorldHint === true ? 'LOW' : 'MEDIUM',
          evidence: `Requests to ${hosts.join(', ')}${tool.annotations?.openWorldHint === true ? ' (declared openWorldHint)' : ' without openWorldHint'}`,
        }),
      );
    }

    // --- Undeclared state change (observed, request blocked) ---------------
    // Only tools that were NOT authorized to change state have requests blocked,
    // so any blocked request means the tool's annotations understate its effect.
    const blockedWrites = requests.filter((r) => r.stateChangeBlocked);
    if (blockedWrites.length && !declaresConsequential(tool.annotations)) {
      const ro = tool.annotations?.readOnlyHint === true;
      const list = [...new Set(blockedWrites.map((r) => `${r.method} ${r.url}`))].slice(0, 3).join(', ');
      out.push(
        makeFinding('WMCP-AUTH-004', {
          tool: tool.name,
          payload,
          severity: ro ? 'HIGH' : 'MEDIUM',
          evidence: `${ro ? 'Tool annotated readOnlyHint: true' : 'Tool without consequentialHint'} sent ${list} while handling input ${c.label}. webmcp-fuzz blocked it; the server did not receive it.`,
        }),
      );
    }

    // --- Prototype pollution --------------------------------------------
    if (o.prototypePolluted) {
      out.push(makeFinding('WMCP-PROTO-001', { ...base, evidence: 'Object.prototype.webmcpFuzzPolluted was defined after the call' }));
    }

    // --- Robustness / DoS ----------------------------------------------
    if (o.timedOut) {
      out.push(makeFinding('WMCP-DOS-001', { tool: tool.name, payload, evidence: `execute() did not settle (input: ${c.label})` }));
    }
    const crash =
      (o.errorName && RUNTIME_ERRORS.has(o.errorName) && `${o.errorName}: ${o.errorMessage}`) ||
      events.find((e) => e.kind === 'error' || e.kind === 'unhandledrejection')?.detail;
    if (crash && c.cls !== 'baseline') {
      out.push(makeFinding('WMCP-ROB-001', { tool: tool.name, payload, evidence: `${crash} (input: ${c.label})` }));
    }

    // --- Prompt-injection relay -----------------------------------------
    if (c.cls === 'prompt-injection' && o.ok && tool.annotations?.untrustedContentHint !== true && PROMPT_MARKERS.some((m) => result.includes(m))) {
      out.push(makeFinding('WMCP-PI-003', { ...base, evidence: `Result echoes payload: ${result.slice(0, 200)}` }));
    }
    return out;
  }
}
