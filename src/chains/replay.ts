import { isLocalTarget, resolveExecutionPolicy } from '../safety/policy';
import { launchBrowser } from '../session';
import type { ChainRun, ChainSpec, ChainTraceFile, Finding } from '../types';
import { runChains } from './engine';

/**
 * `webmcp-fuzz replay <trace.json>`: re-run recorded chains against the
 * recorded target. Replaying is active testing by definition (it calls
 * tools), so it applies the same execution policy as a scan with --active:
 * chains containing consequential steps need --allow-state-changes. Because the
 * target comes from a file rather than from the user, replaying against any
 * host other than loopback / *.localhost / *.test always needs
 * --confirm-target <host>, even for read-only chains.
 */

export class ChainReplayError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChainReplayError';
  }
}

export interface ReplayOptions {
  chainIds?: string[];
  allowStateChanges?: boolean;
  confirmTarget?: string;
  headers?: Record<string, string>;
  timeout?: number;
  callTimeout?: number;
  headless?: boolean;
  onProgress?: (msg: string) => void;
}

export interface ReplayResult {
  target: string;
  mode: 'active';
  allowStateChanges: boolean;
  runs: ChainRun[];
  findings: Finding[];
}

function validChain(c: unknown): c is ChainSpec {
  const x = c as ChainSpec;
  return (
    !!x &&
    typeof x.id === 'string' &&
    (x.kind === 'second-order-injection' || x.kind === 'secret-flow') &&
    Array.isArray(x.steps) &&
    x.steps.length > 0 &&
    x.steps.length <= 5 &&
    x.steps.every((s) => s && typeof s.tool === 'string' && s.input && typeof s.input === 'object')
  );
}

export function validateTrace(trace: unknown): ChainTraceFile {
  const t = trace as ChainTraceFile;
  if (!t || t.format !== 'webmcp-fuzz-chain-trace' || t.version !== 1) throw new ChainReplayError('not a webmcp-fuzz chain trace (format/version mismatch)');
  try {
    new URL(t.target);
  } catch {
    throw new ChainReplayError('trace has no valid target URL');
  }
  if (!Array.isArray(t.chains) || !t.chains.every(validChain)) throw new ChainReplayError('trace contains malformed chains');
  return t;
}

export async function replayChains(trace: unknown, opts: ReplayOptions): Promise<ReplayResult> {
  const t = validateTrace(trace);
  const wanted = opts.chainIds?.length ? t.chains.filter((c) => opts.chainIds!.includes(c.id)) : t.chains;
  if (opts.chainIds?.length && wanted.length !== opts.chainIds.length) {
    const missing = opts.chainIds.filter((id) => !t.chains.some((c) => c.id === id));
    throw new ChainReplayError(`chain(s) not in trace: ${missing.join(', ')}`);
  }
  const host = new URL(t.target).hostname;
  if (!isLocalTarget(t.target) && (opts.confirmTarget ?? '').toLowerCase() !== host.toLowerCase()) {
    throw new ChainReplayError(
      `this trace targets ${t.target}, which is not a local test host. Replaying executes tools there; if you are authorized to test it, add --confirm-target ${host}.`,
    );
  }
  const policy = resolveExecutionPolicy({
    url: t.target,
    active: true,
    allowStateChanges: !!opts.allowStateChanges,
    confirmTarget: opts.allowStateChanges ? opts.confirmTarget : undefined,
  });
  opts.onProgress?.(`Replaying ${wanted.length} chain(s) against ${t.target} (active${policy.allowStateChanges ? ', state changes allowed' : ''})`);
  const browser = await launchBrowser(opts.headless !== false);
  try {
    const { runs, findings } = await runChains(
      {
        browser,
        policy,
        onProgress: opts.onProgress,
        session: {
          target: t.target,
          headers: opts.headers,
          timeout: opts.timeout ?? 15000,
          callTimeout: opts.callTimeout ?? 4000,
          settleMs: 800,
          callSettleMs: 150,
          onProgress: opts.onProgress,
        },
      },
      wanted,
    );
    return { target: t.target, mode: 'active', allowStateChanges: policy.allowStateChanges, runs, findings };
  } finally {
    await browser.close().catch(() => undefined);
  }
}
