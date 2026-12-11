import { createHash } from 'node:crypto';
import { makeFinding } from './fuzzer/rules';
import type { DiscoveredTool, Finding, InventoryDiff } from './types';

/**
 * Tool inventory comparison (`--compare previous.json`).
 *
 * Compares what agents are told about each tool (title, description, schemas,
 * annotations, API, frame) between two scans. Handler source is not compared:
 * bundlers change it on every build.
 */

const FIELDS = ['title', 'description', 'inputSchema', 'outputSchema', 'annotations', 'api', 'exposedTo', 'frame'] as const;

function canonical(v: unknown): string {
  if (v === undefined) return 'undefined';
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  return `{${Object.keys(v as object)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
    .join(',')}}`;
}

export function fieldHash(t: Partial<DiscoveredTool>, field: (typeof FIELDS)[number]): string {
  const v = field === 'frame' ? (t.frame ? t.frame.origin : undefined) : t[field];
  return createHash('sha256').update(canonical(v)).digest('hex').slice(0, 16);
}

/** Load the tool list from a previous JSON report (or a bare array of tools). */
export function toolsFromReport(json: unknown): DiscoveredTool[] {
  const tools = Array.isArray(json) ? json : (json as { tools?: unknown })?.tools;
  if (!Array.isArray(tools)) throw new Error('compare file is not a webmcp-fuzz JSON report (no "tools" array)');
  return tools.filter((t): t is DiscoveredTool => !!t && typeof t === 'object' && typeof (t as DiscoveredTool).name === 'string');
}

export function diffInventory(previous: DiscoveredTool[], current: DiscoveredTool[], comparedWith: string): { diff: InventoryDiff; findings: Finding[] } {
  const live = (xs: DiscoveredTool[]) => new Map(xs.filter((t) => !t.unregistered).map((t) => [t.name, t]));
  const before = live(previous);
  const now = live(current);
  const diff: InventoryDiff = { comparedWith, added: [], removed: [], changed: [], unchanged: 0 };
  const findings: Finding[] = [];
  for (const [name, t] of now) {
    const old = before.get(name);
    if (!old) {
      diff.added.push(name);
      findings.push(makeFinding('WMCP-INV-002', { tool: name, evidence: `Not present in ${comparedWith}.` }));
      continue;
    }
    const fields = FIELDS.filter((f) => fieldHash(old, f) !== fieldHash(t, f));
    if (fields.length) {
      diff.changed.push({ name, fields: [...fields] });
      const desc = fields.includes('description') ? ` Description was: ${JSON.stringify(old.description).slice(0, 200)}; now: ${JSON.stringify(t.description).slice(0, 200)}.` : '';
      findings.push(makeFinding('WMCP-INV-001', { tool: name, evidence: `Changed since ${comparedWith}: ${fields.join(', ')}.${desc}` }));
    } else {
      diff.unchanged++;
    }
  }
  for (const name of before.keys()) if (!now.has(name)) diff.removed.push(name);
  return { diff, findings };
}
