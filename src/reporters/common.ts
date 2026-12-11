import type { ScanResult, ToolAnnotations } from '../types';

/** Short annotation labels: spec annotations first, legacy MCP ones marked. */
export function annotationHints(a: ToolAnnotations | undefined): string[] {
  if (!a) return [];
  const out: string[] = [];
  if (a.readOnlyHint === true) out.push('readOnly');
  if (a.consequentialHint === true) out.push('consequential');
  if (a.untrustedContentHint === true) out.push('untrustedContent');
  if (a.debugging === true) out.push('debugging');
  if (a.destructiveHint === true) out.push('destructive (legacy)');
  if (a.openWorldHint === true) out.push('openWorld (legacy)');
  return out;
}

/** One-line description of how the scan executed tools. */
export function modeLabel(result: ScanResult): string {
  const ex = result.execution;
  if (!ex || ex.mode === 'passive') return 'passive (no execute() calls)';
  const skipped = ex.skippedTools.length ? `, ${ex.skippedTools.length} tool(s) skipped` : '';
  const sc = ex.allowStateChanges ? `state changes allowed (${ex.stateChangeAuthorization ?? 'authorized'})` : 'state changes blocked';
  return `active: ${result.stats.payloadsExecuted} calls on ${ex.executedTools.length} tool(s)${skipped}; ${sc}`;
}
