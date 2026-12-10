import type { ScanResult } from '../types';

/** Full machine-readable report. execute() sources are trimmed to keep reports small. */
export function formatJson(result: ScanResult): string {
  const tools = result.tools.map((t) => ({ ...t, executeSource: t.executeSource.slice(0, 1000) }));
  return JSON.stringify({ ...result, tools }, null, 2);
}
