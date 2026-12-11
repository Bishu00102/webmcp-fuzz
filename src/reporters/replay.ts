import type { ReplayResult } from '../chains/replay';

/** Terminal output for `webmcp-fuzz replay`. */
export function formatReplay(r: ReplayResult, opts: { color?: boolean } = {}): string {
  const c = opts.color ?? false;
  const paint = (code: string, s: string) => (c ? `\u001b[${code}m${s}\u001b[0m` : s);
  const out = ['', `${paint('1', 'webmcp-fuzz replay')} — ${r.target} (active${r.allowStateChanges ? ', state changes allowed' : ''})`, ''];
  for (const run of r.runs) {
    const status = run.findings.length ? paint('1;31', 'REPRODUCED') : run.status === 'executed' ? paint('32', 'not reproduced') : paint('33', run.status.toUpperCase());
    out.push(`${status}  ${run.spec.id}  ${run.findings.join(', ')}`);
    if (run.reason) out.push(`  reason: ${run.reason}`);
    run.steps.forEach((st, i) => {
      out.push(`  ${i + 1}. ${st.tool}(${st.input.length > 160 ? st.input.slice(0, 160) + '…' : st.input}) → ${st.ok ? 'ok' : st.error ?? 'failed'}${st.xssTriggered ? ', script ran' : ''}${st.externalRequests.length ? `, ${st.externalRequests.length} external request(s) (stubbed)` : ''}`);
    });
    out.push(`  verdict: ${run.verdict}`, '');
  }
  const n = r.runs.filter((x) => x.findings.length).length;
  out.push(n ? paint('1;31', `${n} of ${r.runs.length} chain(s) still reproduce.`) : paint('32', `None of ${r.runs.length} chain(s) reproduce.`));
  return out.join('\n');
}
