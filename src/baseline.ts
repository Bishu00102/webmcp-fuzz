import * as fs from 'node:fs';
import { FindingSet } from './fuzzer/rules';
import type { Finding, ScanResult, Severity } from './types';
import { SEVERITY_ORDER } from './types';

export class BaselineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BaselineError';
  }
}

/** Stable identity of a finding across runs: rule + tool + parameter. */
export function findingKey(f: Pick<Finding, 'ruleId' | 'tool' | 'parameter'>): string {
  return FindingSet.key(f);
}

/**
 * Read finding keys from a previous report. Accepts a webmcp-fuzz JSON report
 * (`--format json`) or a webmcp-fuzz SARIF report (`--format sarif`).
 */
export function loadBaseline(file: string): Set<string> {
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw new BaselineError(`cannot read baseline ${file}: ${(e as Error).message}`);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(raw);
  } catch (e) {
    throw new BaselineError(`baseline ${file} is not valid JSON: ${(e as Error).message}`);
  }
  const keys = new Set<string>();
  const d = doc as {
    findings?: Array<Pick<Finding, 'ruleId' | 'tool' | 'parameter'>>;
    runs?: Array<{ results?: Array<{ ruleId?: string; properties?: { tool?: string; parameter?: string } }> }>;
  };
  if (Array.isArray(d.findings)) {
    for (const f of d.findings) if (f && typeof f.ruleId === 'string') keys.add(findingKey(f));
  } else if (Array.isArray(d.runs)) {
    for (const run of d.runs) {
      for (const r of run.results ?? []) {
        if (typeof r.ruleId === 'string') {
          keys.add(findingKey({ ruleId: r.ruleId, tool: r.properties?.tool, parameter: r.properties?.parameter }));
        }
      }
    }
  } else {
    throw new BaselineError(`baseline ${file} is not a webmcp-fuzz JSON or SARIF report`);
  }
  return keys;
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const out = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) out[f.severity]++;
  return out;
}

/** Drop findings already present in the baseline; returns a new result. */
export function applyBaseline(result: ScanResult, keys: Set<string>, file: string): ScanResult {
  const kept: Finding[] = [];
  const suppressedKeys: string[] = [];
  for (const f of result.findings) {
    const k = findingKey(f);
    if (keys.has(k)) suppressedKeys.push(k);
    else kept.push(f);
  }
  return {
    ...result,
    findings: kept,
    stats: { ...result.stats, findingsBySeverity: countBySeverity(kept) },
    baseline: { path: file, suppressed: suppressedKeys.length, suppressedKeys },
  };
}
