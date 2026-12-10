import { DECLARATIVE_API_LABEL } from '../config/spec-constants';
import type { ScanResult, Severity } from '../types';
import { SEVERITY_ORDER } from '../types';

const ESC = '\u001b[';

function paint(enabled: boolean, code: string, s: string): string {
  return enabled ? `${ESC}${code}m${s}${ESC}0m` : s;
}

const SEV_COLOR: Record<Severity, string> = {
  CRITICAL: '1;97;41',
  HIGH: '1;31',
  MEDIUM: '1;33',
  LOW: '36',
  INFO: '90',
};

function stripAnsi(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\u001b\[[0-9;]*m/g, '');
}

function pad(s: string, w: number): string {
  const len = stripAnsi(s).length;
  return len >= w ? s : s + ' '.repeat(w - len);
}

function trunc(s: string, w: number): string {
  const one = s.replace(/\s+/g, ' ');
  return one.length > w ? one.slice(0, Math.max(0, w - 1)) + '…' : one;
}

function renderTable(headers: string[], rows: string[][], widths: number[], color: boolean): string {
  const line = (l: string, m: string, r: string) => paint(color, '90', l + widths.map((w) => '─'.repeat(w + 2)).join(m) + r);
  const row = (cells: string[]) =>
    paint(color, '90', '│') + cells.map((c, i) => ` ${pad(c, widths[i])} `).join(paint(color, '90', '│')) + paint(color, '90', '│');
  const out = [line('┌', '┬', '┐'), row(headers.map((h) => paint(color, '1', h))), line('├', '┼', '┤')];
  for (const r of rows) out.push(row(r));
  out.push(line('└', '┴', '┘'));
  return out.join('\n');
}

/** Human-friendly, colour-coded terminal report. */
export function formatTable(result: ScanResult, opts: { color?: boolean; width?: number; remediation?: boolean } = {}): string {
  const color = opts.color ?? false;
  const width = Math.max(100, opts.width ?? 140);
  const out: string[] = [];
  const b = (s: string) => paint(color, '1', s);
  const dim = (s: string) => paint(color, '90', s);

  out.push('');
  out.push(`${b('webmcp-fuzz')} ${dim('v' + result.scanner.version)}  ${dim('—')}  ${result.target}`);
  out.push(
    dim(
      `HTTP ${result.httpStatus ?? '?'} · native entry points: ${result.nativeEntryPoints.length ? result.nativeEntryPoints.join(', ') : 'none (polyfilled)'} · ` +
        `${result.auditOnly ? 'audit-only' : `${result.stats.payloadsExecuted} payloads executed`} · ${(result.durationMs / 1000).toFixed(1)}s`,
    ),
  );
  if (result.baseline) {
    out.push(dim(`Baseline ${result.baseline.path}: ${result.baseline.suppressed} known finding(s) suppressed; showing new findings only.`));
  }
  out.push('');

  // Tools
  out.push(b(`Discovered tools (${result.tools.length})`));
  if (result.tools.length === 0) {
    out.push(dim('  No WebMCP tools were registered. The page may register tools lazily or behind auth (try --headers).'));
  } else {
    const rows = result.tools.map((t) => {
      const a = t.annotations || {};
      const hints = [a.readOnlyHint ? 'readOnly' : '', a.destructiveHint ? 'destructive' : '', a.openWorldHint ? 'openWorld' : '']
        .filter(Boolean)
        .join(',');
      const params = Object.keys(t.inputSchema?.properties ?? {}).join(', ');
      const worst = result.findings
        .filter((f) => f.tool === t.name)
        .reduce<Severity | null>((acc, f) => (acc === null || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(acc) ? f.severity : acc), null);
      const by = t.registration?.thirdParty ? paint(color, '1;31', ' 3rd-party') : '';
      return [
        trunc(t.name, 24) + (t.unregistered ? dim(' (unreg.)') : ''),
        trunc(t.api === DECLARATIVE_API_LABEL ? '<form> declarative' : t.api, 22),
        t.source + by,
        trunc(params || '-', 26),
        hints || '-',
        worst ? paint(color, SEV_COLOR[worst], worst) : paint(color, '32', 'OK'),
      ];
    });
    out.push(renderTable(['Tool', 'API', 'Method', 'Params', 'Annotations', 'Worst'], rows, [32, 22, 24, 26, 22, 9], color));
  }
  out.push('');

  if (result.clobberEvents.length) {
    out.push(b(`Tool overwrite / clobbering events (${result.clobberEvents.length})`));
    for (const e of result.clobberEvents) {
      const by = `${e.by.thirdParty ? paint(color, '1;31', 'third-party') : 'first-party'} ${e.by.scriptUrl ?? '(unknown)'}`;
      out.push(`  • ${b(e.name)} ${e.kind} via ${e.api}.${e.method}() by ${by}`);
    }
    out.push('');
  }

  // Findings
  out.push(b(`Findings (${result.findings.length})`));
  if (result.findings.length === 0) {
    out.push(paint(color, '32', '  No findings.'));
  } else {
    const fixed = 10 + 14 + 22 + 16 + 3 * 6;
    const payloadW = Math.max(20, Math.floor((width - fixed) * 0.4));
    const titleW = Math.max(24, width - fixed - payloadW);
    const rows = result.findings.map((f) => [
      paint(color, SEV_COLOR[f.severity], f.severity),
      f.ruleId,
      trunc(f.title, titleW),
      trunc(f.tool ?? '(page)', 22),
      trunc(f.parameter ?? '-', 16),
      trunc(f.payload ?? f.evidence ?? '-', payloadW),
    ]);
    out.push(renderTable(['Severity', 'Rule', 'Finding', 'Tool', 'Parameter', 'Payload / evidence'], rows, [8, 13, titleW, 22, 16, payloadW], color));
  }
  out.push('');

  // Remediation: one block per rule (tailored snippet of its first occurrence).
  if (result.findings.length && opts.remediation !== false) {
    out.push(b('Remediation'));
    const seen = new Set<string>();
    for (const f of result.findings) {
      if (seen.has(f.ruleId)) continue;
      seen.add(f.ruleId);
      const tools = [...new Set(result.findings.filter((x) => x.ruleId === f.ruleId).map((x) => x.tool ?? '(page)'))];
      out.push(`  ${paint(color, SEV_COLOR[f.severity], f.ruleId)} ${f.title} ${dim('— ' + tools.join(', '))}`);
      out.push(`    ${f.remediation}`);
      if (f.remediationSnippet) {
        const lines = f.remediationSnippet.split('\n');
        for (const l of lines.slice(0, 16)) out.push(dim(`    │ ${l}`));
        if (lines.length > 16) out.push(dim(`    │ … (${lines.length - 16} more lines in the JSON/HTML report)`));
      }
      out.push('');
    }
  }

  const s = result.stats.findingsBySeverity;
  out.push(
    `${b('Summary:')} ` +
      SEVERITY_ORDER.map((sev) => paint(color, s[sev] ? SEV_COLOR[sev] : '90', `${sev} ${s[sev]}`)).join(dim('  ·  ')),
  );
  out.push(dim('Use --format html for a shareable report, json for full evidence, or sarif for GitHub Code Scanning.'));
  out.push('');
  return out.join('\n');
}
