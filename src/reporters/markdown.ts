import type { Finding, ScanResult } from '../types';
import { SEVERITY_ORDER } from '../types';
import { annotationHints, modeLabel } from './common';
import { surfaceModel } from './surface';

/** Escape text for a Markdown table cell or inline context. */
function md(v: unknown): string {
  return String(v ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/([`*_[\]<>|#])/g, '\\$1')
    .replace(/\r?\n/g, ' ');
}

/** Fenced block that cannot be broken out of by backticks in the content. */
function fence(text: string, lang = ''): string {
  const longest = Math.max(2, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const f = '`'.repeat(longest + 1);
  return `${f}${lang}\n${text}\n${f}`;
}

const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFO: 'Informational' };

function findingSection(f: Finding): string {
  const out: string[] = [];
  out.push(`### ${SEV_LABEL[f.severity]}: ${md(f.title)}`);
  out.push('');
  out.push(
    `| ID | Rule | Confidence | Evidence | Tool | Parameter |\n|---|---|---|---|---|---|\n` +
      `| \`${f.id ?? '-'}\` | ${f.ruleId} | ${f.confidence ?? '-'} | ${f.evidenceType ?? '-'} | ${f.tool ? `\`${md(f.tool)}\`` : 'page'} | ${f.parameter ? md(f.parameter) : '-'} |`,
  );
  out.push('');
  out.push(md(f.description));
  out.push('');
  if (f.expected) out.push(`**Expected:** ${md(f.expected)}`, '');
  const observed = f.observed ?? f.evidence;
  if (observed) out.push('**Observed:**', '', fence(observed), '');
  if (f.impact) out.push(`**Impact:** ${md(f.impact)}`, '');
  if (f.reproduction) {
    out.push(`**Reproduce** (${f.reproduction.mode}):`, '');
    f.reproduction.steps.forEach((s, i) => out.push(`${i + 1}. ${md(s)}`));
    out.push('');
    if (f.reproduction.input) out.push('Input:', '', fence(f.reproduction.input, 'json'), '');
  }
  if (f.regressionTest) out.push('**Regression test** (fails while the finding is present):', '', fence(f.regressionTest, 'sh'), '');
  out.push(`**Remediation:** ${md(f.remediation)}`, '');
  if (f.remediationSnippet) out.push(fence(f.remediationSnippet), '');
  return out.join('\n');
}

/** Mermaid labels: only characters that cannot break the diagram syntax. */
const mm = (v: string) => v.replace(/[^A-Za-z0-9 _.:/@→>,-]/g, ' ').slice(0, 60);

/** Attack surface as a Mermaid flowchart (rendered by GitHub). */
export function surfaceMermaid(result: ScanResult): string {
  const m = surfaceModel(result);
  if (!m.nodes.length) return '';
  const id = new Map(m.nodes.map((n, i) => [n.id, `t${i}`]));
  const lines = ['flowchart LR'];
  m.boundaries.forEach((b, i) => {
    lines.push(`  subgraph b${i}["${mm(b)}"]`);
    for (const n of m.nodes.filter((x) => x.boundary === b)) lines.push(`    ${id.get(n.id)}["${mm(n.id)}<br/>${mm(n.riskClass)}${n.worst ? ` · ${n.worst}` : ''}"]`);
    lines.push('  end');
  });
  for (const e of m.edges) {
    const a = id.get(e.from);
    const b = id.get(e.to);
    if (a && b) lines.push(e.findings.length ? `  ${a} ==>|"${mm(e.findings.join(', '))}"| ${b}` : `  ${a} -.->|"${mm(e.label)}"| ${b}`);
  }
  m.nodes.forEach((n) => {
    if (n.worst === 'CRITICAL' || n.worst === 'HIGH') lines.push(`  style ${id.get(n.id)} stroke:#d1401f,stroke-width:3px`);
  });
  return fence(lines.join('\n'), 'mermaid');
}

/** GitHub-flavoured Markdown report (PR comments, issues, wikis). */
export function formatMarkdown(result: ScanResult): string {
  const s = result.stats.findingsBySeverity;
  const out: string[] = [];
  out.push(`# WebMCP security report`);
  out.push('');
  out.push(`- **Target:** \`${md(result.target)}\``);
  out.push(`- **Scanner:** webmcp-fuzz ${result.scanner.version}, finished ${result.finishedAt} (${(result.durationMs / 1000).toFixed(1)} s)`);
  out.push(`- **Mode:** ${md(modeLabel(result))}`);
  if (result.baseline) out.push(`- **Baseline:** ${result.baseline.suppressed} known finding(s) suppressed`);
  out.push('');
  out.push('| ' + SEVERITY_ORDER.map((x) => SEV_LABEL[x]).join(' | ') + ' |');
  out.push('|' + SEVERITY_ORDER.map(() => '---').join('|') + '|');
  out.push('| ' + SEVERITY_ORDER.map((x) => s[x]).join(' | ') + ' |');
  out.push('');

  out.push(`## Tools (${result.tools.length})`);
  out.push('');
  if (!result.tools.length) {
    out.push('No WebMCP tools were registered.');
  } else {
    out.push('| Tool | API | Risk class | Annotations | Registered by |');
    out.push('|---|---|---|---|---|');
    for (const t of result.tools) {
      const cls = result.execution?.classifications?.[t.name]?.riskClass ?? '-';
      const by = t.declarative ? `form ${md(t.declarative.method)} ${md(t.declarative.action)}` : t.registration ? `${t.registration.thirdParty ? '**third-party** ' : ''}${md(t.registration.scriptUrl ?? 'unknown')}` : '-';
      out.push(`| \`${md(t.name)}\`${t.unregistered ? ' (unregistered)' : ''} | ${md(t.api)} (${t.apiFlavor ?? '-'}) | ${cls} | ${md(annotationHints(t.annotations).join(', ') || '-')} | ${by} |`);
    }
  }
  out.push('');

  const ex = result.execution;
  if (ex && ex.skippedTools.length && ex.mode === 'active') {
    out.push(`## Not executed`, '');
    for (const sk of ex.skippedTools) out.push(`- \`${md(sk.name)}\`: ${md(sk.reason)}`);
    out.push('');
  }

  const surface = surfaceMermaid(result);
  if (surface) out.push('## Attack surface', '', surface, '');

  if (result.inventoryDiff) {
    const d = result.inventoryDiff;
    out.push(`## Inventory changes since \`${md(d.comparedWith)}\``, '');
    for (const n of d.added) out.push(`- added \`${md(n)}\``);
    for (const n of d.removed) out.push(`- removed \`${md(n)}\``);
    for (const c of d.changed) out.push(`- changed \`${md(c.name)}\`: ${md(c.fields.join(', '))}`);
    out.push(`- ${d.unchanged} unchanged`, '');
  }
  if (result.chains) {
    out.push(`## Attack chains (${result.chains.generated} generated)`, '', '| Chain | Kind | Status | Verdict |', '|---|---|---|---|');
    for (const r of result.chains.runs) out.push(`| \`${md(r.spec.steps.map((x) => x.tool).join(' → '))}\` | ${r.spec.kind} | ${r.status}${r.reason ? `: ${md(r.reason)}` : ''} | ${r.findings.length ? '**' + md(r.verdict) + '**' : md(r.verdict)} |`);
    out.push('');
  }
  if (result.authz) {
    const a = result.authz;
    out.push('## Authorization tests', '', `${a.tests.length} cross-identity call(s); ${a.tests.filter((t) => t.outcome === 'leak').length} returned another identity's private data.`, '');
    for (const i of a.identities) out.push(`- **${md(i.name)}**: ${i.tools.length} tool(s), ${i.harvestedIds} identifier(s) harvested, own markers ${i.ownMarkersSeen ? 'seen' : '**not seen**'}`);
    for (const w of a.warnings) out.push(`- ⚠ ${md(w)}`);
    out.push('');
  }

  out.push(`## Findings (${result.findings.length})`);
  out.push('');
  if (!result.findings.length) out.push('No findings.');
  for (const f of result.findings) out.push(findingSection(f));
  out.push('');
  out.push('_Confidence: **confirmed** = security impact observed; **firm** = unsafe behaviour observed, impact depends on context; **tentative** = inferred from metadata or text patterns, review manually. Browser observations are not proof of server-side vulnerabilities._');
  return out.join('\n');
}
