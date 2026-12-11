import * as fs from 'node:fs';
import * as path from 'node:path';
import { countBySeverity } from './baseline';
import { runAuthz } from './authz/identities';
import { runChainAnalysis } from './chains/engine';
import { finalizeFinding } from './evidence';
import { DynamicFuzzer } from './fuzzer/dynamic';
import { DEFAULT_MUTATIONS, DEFAULT_SEED, FuzzCase } from './fuzzer/payloads';
import { FindingSet, makeFinding } from './fuzzer/rules';
import { checkClobbering, checkHeaders, runStaticChecks } from './fuzzer/static-checks';
import { diffInventory } from './inventory';
import { classifyTool, executionDecision, ExecutionPolicyError, resolveExecutionPolicy } from './safety/policy';
import { GuardedSession, launchBrowser, originOf } from './session';
import type {
  AuthzReport,
  BlockedRequest,
  ChainReport,
  DiscoveredTool,
  ExecutionReport,
  Finding,
  InventoryDiff,
  ScanOptions,
  ScanResult,
  ToolClassification,
  TraceEntry,
} from './types';
import { severityRank } from './types';

export { BrowserNotInstalledError } from './session';

export function scannerVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    return String(pkg.version || '0.0.0');
  } catch {
    return '0.0.0';
  }
}

const DEFAULTS = { timeout: 15000, callTimeout: 4000, settleMs: 800, callSettleMs: 150, maxChains: 20 };

/** Checks on where tools come from: cross-origin frames and spec exposedTo. */
function checkProvenance(tools: DiscoveredTool[], targetOrigin: string): Finding[] {
  const out: Finding[] = [];
  for (const t of tools) {
    if (t.frame && !t.frame.main && t.frame.origin !== targetOrigin) {
      out.push(makeFinding('WMCP-FRAME-001', { tool: t.name, evidence: `Registered inside a frame from ${t.frame.origin} (${t.frame.url}).` }));
    }
    if (t.exposedTo?.length) {
      out.push(makeFinding('WMCP-EXPO-001', { tool: t.name, evidence: `registerTool(…, { exposedTo: ${JSON.stringify(t.exposedTo)} })` }));
    }
  }
  return out;
}

/**
 * Run a WebMCP scan. Passive by default: discover tools and audit metadata,
 * headers, lifecycle and provenance. With `active`, also fuzz execute()
 * handlers, and optionally run attack chains and identity-based authorization
 * tests, all under the execution policy (src/safety/policy.ts).
 */
export async function scan(options: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const progress = options.onProgress ?? (() => undefined);
  const target = new URL(options.url).href;
  const targetOrigin = originOf(target);
  // Resolve (and validate) the execution policy before touching the browser.
  const policy = resolveExecutionPolicy({ ...options, url: target });
  if (options.chains && policy.mode !== 'active') throw new ExecutionPolicyError('--chains requires --active (chains execute tools).');
  if (options.identities?.length && policy.mode !== 'active') {
    throw new ExecutionPolicyError('identity-based authorization tests require --active (they execute tools).');
  }
  const seed = options.seed ?? DEFAULT_SEED;
  const mutations = options.mutations ?? DEFAULT_MUTATIONS;
  const sessionOpts = {
    target,
    timeout: options.timeout ?? DEFAULTS.timeout,
    callTimeout: options.callTimeout ?? DEFAULTS.callTimeout,
    settleMs: options.settleMs ?? DEFAULTS.settleMs,
    callSettleMs: DEFAULTS.callSettleMs,
    onProgress: progress,
  };

  const browser = await launchBrowser(options.headless !== false);
  let session: GuardedSession | undefined;
  try {
    session = await GuardedSession.open(browser, { ...sessionOpts, headers: options.headers });
    const loaded = await session.load();
    const inv = await session.inventory();
    const { tools, nativeEntryPoints, clobberEvents, lifecycle } = inv;
    const frameTools = tools.filter((t) => t.frame && !t.frame.main).length;
    progress(
      `Discovered ${tools.length} WebMCP tool(s): ${inv.imperativeCount} imperative${frameTools ? ` (${frameTools} in iframes)` : ''}, ${inv.declarativeCount} declarative ` +
        `(native entry points: ${nativeEntryPoints.length ? nativeEntryPoints.join(', ') : 'none, polyfilled'})`,
    );
    if (clobberEvents.length) progress(`Observed ${clobberEvents.length} tool overwrite/removal event(s)`);

    const findings = new FindingSet();
    findings.addAll(checkHeaders(loaded.headers, tools.length));
    for (const t of tools) findings.addAll(runStaticChecks(t));
    findings.addAll(checkClobbering(clobberEvents, tools));
    findings.addAll(checkProvenance(tools, targetOrigin));

    let inventoryDiff: InventoryDiff | undefined;
    if (options.compare) {
      const d = diffInventory(options.compare.tools, tools, options.compare.label);
      inventoryDiff = d.diff;
      findings.addAll(d.findings);
      progress(`Compared with ${options.compare.label}: ${d.diff.added.length} added, ${d.diff.removed.length} removed, ${d.diff.changed.length} changed`);
    }

    const classifications: Record<string, ToolClassification> = {};
    for (const t of tools) classifications[t.name] = classifyTool(t);
    const selected: DiscoveredTool[] = [];
    const skipped: ExecutionReport['skippedTools'] = [];
    for (const t of tools) {
      if (options.tools && options.tools.length && !options.tools.includes(t.name)) {
        skipped.push({ name: t.name, reason: 'not in --tools' });
        continue;
      }
      const d = executionDecision(t, classifications[t.name], policy);
      if (d.execute) selected.push(t);
      else skipped.push({ name: t.name, reason: d.reason });
    }
    progress(
      policy.mode === 'passive'
        ? 'Passive mode: no tool will be executed (use --active to fuzz execute() handlers)'
        : `Active mode (seed ${seed}): executing ${selected.length} tool(s)${policy.allowStateChanges ? ` incl. consequential (${policy.stateChangeAuthorization})` : '; consequential tools skipped'}`,
    );
    for (const s of skipped) if (policy.mode === 'active') progress(`  skip ${s.name}: ${s.reason}`);

    const trace: TraceEntry[] = [];
    const blockedRequests: BlockedRequest[] = [];
    let executed = 0;
    if (policy.mode === 'active' && selected.length) {
      const knownSecrets = await session.knownSecrets();
      const s = session;
      const runner = async (tool: DiscoveredTool, c: FuzzCase) => {
        const entry: TraceEntry = {
          seq: trace.length + 1,
          tool: tool.name,
          caseId: c.id,
          payloadClass: c.cls,
          parameter: c.parameter,
          label: c.label.length > 120 ? c.label.slice(0, 120) + '…' : c.label,
          ok: false,
          timedOut: false,
          durationMs: 0,
          requests: 0,
          blockedRequests: 0,
        };
        trace.push(entry);
        try {
          const r = await s.run(tool.name, c.inputJson, policy.allowStateChanges && classifications[tool.name]?.riskClass === 'consequential');
          entry.ok = r.outcome.ok;
          entry.timedOut = r.outcome.timedOut;
          entry.durationMs = r.outcome.durationMs;
          if (r.outcome.errorName) entry.error = `${r.outcome.errorName}: ${r.outcome.errorMessage ?? ''}`.slice(0, 200);
          entry.requests = r.requests.length;
          const blocked = r.requests.filter((q) => q.stateChangeBlocked);
          entry.blockedRequests = blocked.length;
          for (const q of blocked) blockedRequests.push({ tool: tool.name, caseId: c.id, method: q.method, url: q.url });
          return r;
        } catch (err) {
          // A payload navigated or crashed the page: reload and continue.
          const msg = (err as Error).message || String(err);
          entry.error = `page state lost: ${msg.split('\n')[0]}`.slice(0, 200);
          progress(`  ! page state lost while fuzzing ${tool.name} (${msg.split('\n')[0]}); reloading`);
          await s.load().then(() => s.inventory()).catch(() => undefined);
          throw err;
        }
      };

      const fuzzer = new DynamicFuzzer(runner, { knownSecrets, onProgress: progress, fuzz: { seed, mutations } });
      for (const t of selected) {
        progress(`Fuzzing ${t.name}…`);
        const r = await fuzzer.fuzzTool(t, findings);
        executed += r.executed;
        findings.addAll(r.findings);
      }
    }

    let chains: ChainReport | undefined;
    if (options.chains && policy.mode === 'active') {
      const r = await runChainAnalysis(
        { browser, session: { ...sessionOpts, headers: options.headers }, policy, onProgress: progress },
        { maxChains: options.maxChains ?? DEFAULTS.maxChains, only: options.tools },
      );
      chains = r.report;
      findings.addAll(r.findings);
      executed += r.report.runs.reduce((n, x) => n + x.steps.length, 0);
    }

    let authz: AuthzReport | undefined;
    if (options.identities?.length && policy.mode === 'active') {
      const r = await runAuthz(
        { browser, session: sessionOpts, policy, onProgress: progress },
        options.identities,
        { anonymous: options.anonymous !== false, only: options.tools },
      );
      authz = r.report;
      findings.addAll(r.findings);
      executed += r.report.tests.length;
    }

    const riskClasses = Object.fromEntries(Object.entries(classifications).map(([k, v]) => [k, v.riskClass]));
    const sorted = findings
      .list()
      .map((f) => finalizeFinding(f, { target, riskClasses, seed: policy.mode === 'active' ? seed : undefined, traceFile: options.traceFile, extraFlags: options.reproduceFlags }))
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.tool ?? '').localeCompare(b.tool ?? '') || a.ruleId.localeCompare(b.ruleId));
    const bySev = countBySeverity(sorted);

    const finished = Date.now();
    return {
      target,
      startedAt: new Date(started).toISOString(),
      finishedAt: new Date(finished).toISOString(),
      durationMs: finished - started,
      auditOnly: policy.mode === 'passive',
      scanner: { name: 'webmcp-fuzz', version: scannerVersion() },
      httpStatus: loaded.status,
      responseHeaders: loaded.headers,
      modelContextNative: nativeEntryPoints.length > 0,
      nativeEntryPoints,
      tools,
      clobberEvents,
      lifecycle,
      execution: {
        mode: policy.mode,
        allowStateChanges: policy.allowStateChanges,
        stateChangeAuthorization: policy.stateChangeAuthorization,
        classifications,
        executedTools: policy.mode === 'active' ? selected.map((t) => t.name) : [],
        skippedTools: skipped,
        blockedRequests,
        trace,
      },
      seed: policy.mode === 'active' ? seed : undefined,
      chains,
      authz,
      inventoryDiff,
      findings: sorted,
      stats: { toolsDiscovered: tools.length, payloadsExecuted: executed, findingsBySeverity: bySev },
    };
  } finally {
    await session?.close();
    await browser.close().catch(() => undefined);
  }
}
