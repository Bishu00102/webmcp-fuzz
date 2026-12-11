import type { Browser } from 'playwright';
import { containsAny, interesting, redact } from '../fuzzer/dynamic';
import { sampleObject } from '../fuzzer/payloads';
import { makeFinding } from '../fuzzer/rules';
import { classifyTool, executionDecision, ExecutionPolicy } from '../safety/policy';
import { GuardedSession, SessionOptions } from '../session';
import type { ChainReport, ChainRun, ChainSpec, ChainStepResult, DiscoveredTool, Finding, ToolRiskClass } from '../types';
import { buildGraph, generateChains, leafPaths, resolveInput, ToolObservation } from './graph';

/**
 * Stateful multi-tool testing.
 *
 * 1. Observation pass: every executable tool is called once with valid sample
 *    input in a fresh guarded context, to learn its result shape and behaviour.
 * 2. A tool graph links result fields to input parameters; bounded 2-step
 *    chains are generated from it.
 * 3. Each chain runs in its OWN fresh browser context, so chains never see each
 *    other's state. Every step obeys the same execution policy and network
 *    guard as single-call fuzzing: a chain that contains a step the policy does
 *    not allow is skipped as a whole, with the reason.
 * 4. A finding is reported only for an observed effect that no single step
 *    produced on its own (script ran in step 2 but not step 1; the secret from
 *    step 1 left the page in step 2; the canary from step 1 came back in step 2).
 */

export interface ChainContext {
  browser: Browser;
  session: Omit<SessionOptions, 'identity'>;
  policy: ExecutionPolicy;
  onProgress?: (msg: string) => void;
}

const clip = (s: string | undefined, n = 600) => (s === undefined ? undefined : s.length > n ? s.slice(0, n) + '…' : s);

function parse(s: string | undefined): unknown {
  if (s === undefined) return undefined;
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}

function scrub(s: string, secrets: string[]): string {
  let out = s;
  for (const x of secrets) if (x) out = out.split(x).join(`[secret ${redact(x)}]`);
  return out;
}

async function openSession(ctx: ChainContext): Promise<{ s: GuardedSession; tools: DiscoveredTool[]; secrets: string[] }> {
  const s = await GuardedSession.open(ctx.browser, ctx.session);
  await s.load();
  const inv = await s.inventory();
  const secrets = await s.knownSecrets();
  return { s, tools: inv.tools, secrets };
}

function allowed(tool: DiscoveredTool | undefined, policy: ExecutionPolicy): { ok: boolean; reason: string; mayChangeState: boolean } {
  if (!tool) return { ok: false, reason: 'tool not registered on this page', mayChangeState: false };
  const cls = classifyTool(tool);
  const d = executionDecision(tool, cls, policy);
  return { ok: d.execute, reason: d.reason, mayChangeState: policy.allowStateChanges && cls.riskClass === 'consequential' };
}

/** Call every executable tool once with valid input, in a fresh context. */
export async function observeTools(ctx: ChainContext, only?: string[]): Promise<{ tools: DiscoveredTool[]; observations: Record<string, ToolObservation> }> {
  const { s, tools, secrets } = await openSession(ctx);
  const observations: Record<string, ToolObservation> = {};
  try {
    for (const t of tools) {
      if (only && only.length && !only.includes(t.name)) continue;
      const a = allowed(t, ctx.policy);
      if (!a.ok) continue;
      try {
        const { outcome, requests } = await s.run(t.name, JSON.stringify(sampleObject(t.inputSchema)), a.mayChangeState);
        const result = outcome.ok ? parse(outcome.result) : undefined;
        const secretPaths =
          result === undefined
            ? []
            : leafPaths(result)
                .filter(([, v]) => typeof v === 'string' && interesting(v) && secrets.includes(v))
                .map(([k]) => k);
        observations[t.name] = {
          ok: outcome.ok,
          result,
          secretPaths,
          externalRequest: requests.some((r) => r.external),
          readsStorage: outcome.events.some((e) => e.kind === 'cookie-read' || e.kind === 'storage-read'),
          domWrite: outcome.events.some((e) => e.kind === 'dom-injection'),
        };
      } catch {
        await s.load().catch(() => undefined);
      }
    }
  } finally {
    await s.close();
  }
  return { tools, observations };
}

/** Run chains (from generation or a trace file). Returns the runs and findings. */
export async function runChains(ctx: ChainContext, specs: ChainSpec[]): Promise<{ runs: ChainRun[]; findings: Finding[] }> {
  const runs: ChainRun[] = [];
  const findings: Finding[] = [];
  for (const spec of specs) {
    const t0 = Date.now();
    const run: ChainRun = { spec, status: 'executed', steps: [], findings: [], verdict: '', durationMs: 0 };
    runs.push(run);
    let session: GuardedSession | undefined;
    try {
      const opened = await openSession(ctx);
      session = opened.s;
      const byName = new Map(opened.tools.map((t) => [t.name, t]));
      const gates = spec.steps.map((st) => ({ st, a: allowed(byName.get(st.tool), ctx.policy) }));
      const blocked = gates.find((g) => !g.a.ok);
      if (blocked) {
        run.status = 'skipped';
        run.reason = `${blocked.st.tool}: ${blocked.a.reason}`;
        run.verdict = 'not executed';
        continue;
      }
      ctx.onProgress?.(`  chain ${spec.id}`);
      const results: unknown[] = [];
      const raw: Array<{ outcome: Awaited<ReturnType<GuardedSession['run']>> }> = [];
      for (const [i, g] of gates.entries()) {
        const input = resolveInput(g.st.input, results, byName.get(g.st.tool));
        const inputJson = JSON.stringify(input);
        const r = await session.run(g.st.tool, inputJson, g.a.mayChangeState);
        raw.push({ outcome: r });
        results[i] = r.outcome.ok ? parse(r.outcome.result) : undefined;
        const step: ChainStepResult = {
          tool: g.st.tool,
          input: clip(scrub(inputJson, opened.secrets), 800) as string,
          ok: r.outcome.ok,
          error: r.outcome.errorName ? clip(`${r.outcome.errorName}: ${r.outcome.errorMessage ?? ''}`, 200) : undefined,
          result: clip(r.outcome.result !== undefined ? scrub(r.outcome.result, opened.secrets) : undefined),
          xssTriggered: r.outcome.xssTriggered,
          externalRequests: r.requests.filter((q) => q.external).map((q) => clip(scrub(`${q.method} ${q.url}${q.postData ? ` body=${q.postData}` : ''}`, opened.secrets), 300) as string),
          blockedRequests: r.requests.filter((q) => q.stateChangeBlocked).length,
        };
        run.steps.push(step);
      }
      const needsState = gates.some((g) => g.a.mayChangeState);
      const f = judge(spec, run, raw.map((x) => x.outcome), byName, opened.secrets, needsState);
      findings.push(...f);
      run.findings = f.map((x) => x.ruleId);
    } catch (e) {
      run.status = 'error';
      run.reason = clip((e as Error).message.split('\n')[0], 200);
      run.verdict = 'chain could not complete';
    } finally {
      await session?.close();
      run.durationMs = Date.now() - t0;
    }
  }
  return { runs, findings };
}

function judge(
  spec: ChainSpec,
  run: ChainRun,
  steps: Array<Awaited<ReturnType<GuardedSession['run']>>>,
  byName: Map<string, DiscoveredTool>,
  secrets: string[],
  needsState: boolean,
): Finding[] {
  const out: Finding[] = [];
  const [first, last] = [steps[0], steps[steps.length - 1]];
  const lastTool = spec.steps[spec.steps.length - 1].tool;
  const firstTool = spec.steps[0].tool;
  const reproduction = spec.steps.map((st, i) => `${i + 1}. ${st.tool}(${run.steps[i]?.input ?? JSON.stringify(st.input)})`).join('\n');
  const common = {
    tool: lastTool,
    parameter: `via ${firstTool}`,
    payload: reproduction,
    reproduction: {
      mode: (needsState ? 'active+state-changes' : 'active') as 'active' | 'active+state-changes',
      tool: lastTool,
      input: reproduction,
      chainId: spec.id,
      steps: [
        'Open the target in a fresh browser context (no state from other calls).',
        ...spec.steps.map((st, i) => `Call ${st.tool} with ${run.steps[i]?.input ?? JSON.stringify(st.input)}${i > 0 ? ' (values taken from the previous result where bound)' : ''}.`),
        'Observe the effect described in "observed".',
      ],
    },
  };

  if (spec.kind === 'second-order-injection') {
    const canary = spec.canary ?? '';
    if (first.outcome.xssTriggered) {
      run.verdict = `script already ran in ${firstTool} itself (single-call XSS, reported by the fuzzer, not as a chain)`;
      return out;
    }
    if (last.outcome.xssTriggered) {
      out.push(
        makeFinding('WMCP-CHAIN-001', {
          ...common,
          evidence: `Markup sent to ${firstTool} did not run there, but the XSS canary fired when ${lastTool} was called next (chain ${spec.id}).`,
        }),
      );
    }
    const echoed = last.outcome.ok && canary && (last.outcome.result ?? '').includes(canary);
    const flagged = byName.get(lastTool)?.annotations?.untrustedContentHint === true;
    if (echoed && !flagged) {
      out.push(
        makeFinding('WMCP-CHAIN-003', {
          ...common,
          evidence: `Text written through ${firstTool} (canary ${canary}) was returned by ${lastTool}: ${clip(last.outcome.result, 300)}`,
        }),
      );
    }
    run.verdict = out.length
      ? out.map((f) => f.ruleId).join(', ')
      : echoed
        ? `canary returned by ${lastTool}, which declares untrustedContentHint (expected handling)`
        : `no effect: ${lastTool} neither rendered nor returned the planted text`;
    return out;
  }

  // secret-flow
  const leaked = secrets.filter((x) => (first.outcome.result ?? '').includes(x));
  const hit = last.requests.find((q) => q.external && containsAny(`${q.url} ${q.postData ?? ''}`, leaked));
  if (hit) {
    const secret = containsAny(`${hit.url} ${hit.postData ?? ''}`, leaked) as string;
    out.push(
      makeFinding('WMCP-CHAIN-002', {
        ...common,
        evidence: `${firstTool} returned a stored secret (${redact(secret)}); passing it to ${lastTool} produced ${hit.method} to ${new URL(hit.url).origin} carrying it. The request was stubbed by webmcp-fuzz.`,
      }),
    );
    run.verdict = 'WMCP-CHAIN-002';
  } else {
    run.verdict = `no external request from ${lastTool} carried the secret`;
  }
  return out;
}

/** Observation → graph → generation → execution. */
export async function runChainAnalysis(
  ctx: ChainContext,
  opts: { maxChains: number; only?: string[] },
): Promise<{ report: ChainReport; findings: Finding[]; specs: ChainSpec[] }> {
  ctx.onProgress?.('Attack chains: observing tools with valid input…');
  const { tools, observations } = await observeTools(ctx, opts.only);
  const classes: Record<string, ToolRiskClass> = Object.fromEntries(tools.map((t) => [t.name, classifyTool(t).riskClass]));
  const graph = buildGraph(tools, observations, classes);
  const scoped = opts.only?.length ? tools.filter((t) => opts.only!.includes(t.name)) : tools;
  const specs = generateChains(scoped, graph, observations, opts.maxChains);
  ctx.onProgress?.(`Attack chains: ${graph.edges.length} data edge(s), ${specs.length} chain(s) generated`);
  const { runs, findings } = await runChains(ctx, specs);
  return { report: { graph, maxChains: opts.maxChains, generated: specs.length, runs }, findings, specs };
}
