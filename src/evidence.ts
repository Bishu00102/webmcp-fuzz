import { createHash } from 'node:crypto';
import { RULES } from './fuzzer/rules';
import type { Finding, Reproduction, ToolRiskClass } from './types';

/** Stable finding ID: same rule + tool + parameter + origin always gives the same ID. */
export function findingId(f: Pick<Finding, 'ruleId' | 'tool' | 'parameter'>, origin: string): string {
  const h = createHash('sha256')
    .update([f.ruleId, f.tool ?? '', f.parameter ?? '', origin].join('|'))
    .digest('hex')
    .slice(0, 10);
  return `${f.ruleId}-${h}`;
}

export interface EvidenceContext {
  /** Scanned page URL. */
  target: string;
  /** Risk class per tool name, from the execution policy. */
  riskClasses: Record<string, ToolRiskClass>;
  /** Mutation seed used by the scan (active mode). */
  seed?: number;
  /** Extra CLI flags needed to reproduce (e.g. `--config webmcp-fuzz.config.json`). */
  extraFlags?: string;
  /** Path of the chain trace file, when one was written. */
  traceFile?: string;
}

function cliFor(target: string, mode: Reproduction['mode'], tool?: string, seed?: number, extra?: string): string {
  const flags = mode === 'passive' ? '' : mode === 'active' ? ' --active' : ' --active --allow-state-changes';
  const seedFlag = mode !== 'passive' && seed !== undefined ? ` --seed ${seed}` : '';
  return `npx webmcp-fuzz ${target}${flags}${tool && mode !== 'passive' ? ` --tools ${tool}` : ''}${seedFlag}${extra ? ` ${extra}` : ''} --format json`;
}

/** Shell command that exits 1 while the finding with this ID is still reported. */
function regressionFor(cli: string, id: string): string {
  return `${cli} --output webmcp-regression.json --quiet; node -e "process.exit(require('./webmcp-regression.json').findings.some(f=>f.id==='${id}')?1:0)"`;
}

/**
 * Fill in the evidence fields every reported finding must carry: ID, origin,
 * observed behaviour and reproduction steps. Rule-level defaults (confidence,
 * expected, impact) come from makeFinding(); values set by the detector win.
 */
export function finalizeFinding(f: Finding, ctx: EvidenceContext): Finding {
  const rule = RULES[f.ruleId];
  let origin = '';
  try {
    origin = new URL(ctx.target).origin;
  } catch {
    origin = ctx.target;
  }
  const executed = !!f.payload && rule?.evidenceType !== 'static-analysis' && rule?.evidenceType !== 'header-analysis';
  const mode: Reproduction['mode'] = !executed
    ? 'passive'
    : f.tool && ctx.riskClasses[f.tool] === 'consequential'
      ? 'active+state-changes'
      : 'active';

  const steps: string[] = [];
  if (!executed) {
    steps.push(`Load ${ctx.target} in a browser with the webmcp-fuzz hook (any scan mode).`);
    steps.push(f.tool ? `Inspect the registration of tool "${f.tool}"${f.parameter ? ` (${f.parameter})` : ''}.` : 'Inspect the HTTP response headers of the page.');
  } else {
    steps.push(`Load ${ctx.target} in a fresh browser context.`);
    steps.push(`Call execute() of tool "${f.tool}" with the input below.`);
    steps.push(`Observe: ${rule?.expected ? `expected "${rule.expected}"` : 'the behaviour described'}; see "observed".`);
  }
  const id = f.id ?? findingId(f, origin);
  const chainId = f.reproduction?.chainId;
  const effMode = f.reproduction?.mode ?? mode;
  const cli = cliFor(ctx.target, effMode, chainId ? undefined : f.tool, ctx.seed, [ctx.extraFlags, chainId ? '--chains' : ''].filter(Boolean).join(' '));
  steps.push(`Automated: ${cli}`);
  const regressionTest =
    f.regressionTest ??
    (chainId && ctx.traceFile
      ? `npx webmcp-fuzz replay ${ctx.traceFile} --chain ${chainId}${effMode === 'active+state-changes' ? ' --allow-state-changes' : ''}   # exits 1 while the chain still reproduces`
      : regressionFor(cli, id));

  return {
    ...f,
    id,
    origin: f.origin ?? origin,
    observed: f.observed ?? f.evidence,
    reproduction: f.reproduction
      ? { ...f.reproduction, steps: [...f.reproduction.steps, `Automated: ${cli}`] }
      : { mode, tool: f.tool, input: executed ? f.payload : undefined, steps, seed: executed ? ctx.seed : undefined },
    regressionTest,
  };
}
