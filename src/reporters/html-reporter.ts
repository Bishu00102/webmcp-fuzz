import { DECLARATIVE_API_LABEL } from '../config/spec-constants';
import { annotationHints, modeLabel } from './common';
import { SURFACE_CSS, surfaceModel, surfaceSvg } from './surface';
import { RULES } from '../fuzzer/rules';
import type { DiscoveredTool, Finding, ScanResult, Severity } from '../types';
import { SEVERITY_ORDER } from '../types';

/** HTML-escape any value. Every piece of scanned data goes through this. */
export function esc(v: unknown): string {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const SEV_CLASS: Record<Severity, string> = {
  CRITICAL: 'crit',
  HIGH: 'high',
  MEDIUM: 'med',
  LOW: 'low',
  INFO: 'info',
};

function worstFor(tool: DiscoveredTool, findings: Finding[]): Severity | null {
  let worst: Severity | null = null;
  for (const f of findings) {
    if (f.tool !== tool.name) continue;
    if (worst === null || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(worst)) worst = f.severity;
  }
  return worst;
}

function badge(s: Severity | null): string {
  return s ? `<span class="sev ${SEV_CLASS[s]}">${s}</span>` : '<span class="sev ok">OK</span>';
}

function apiLabel(t: DiscoveredTool): string {
  if (t.api === DECLARATIVE_API_LABEL) return `declarative &lt;form&gt;`;
  return `<code>${esc(t.api)}</code>`;
}

function toolRow(t: DiscoveredTool, findings: Finding[]): string {
  const a = t.annotations || {};
  const hints = annotationHints(a).join(', ') || '—';
  const params = Object.keys(t.inputSchema?.properties ?? {});
  const origin =
    t.api === DECLARATIVE_API_LABEL
      ? `${esc(t.declarative?.method)} ${esc(t.declarative?.action)}`
      : t.registration
        ? `${t.registration.thirdParty ? '<span class="tag tp">third-party</span> ' : ''}${esc(t.registration.scriptUrl ?? 'unknown')}`
        : '—';
  return `<tr>
  <td><strong>${esc(t.name)}</strong>${t.unregistered ? ' <span class="muted">(unregistered)</span>' : ''}<div class="muted small">${esc(t.description.slice(0, 400))}</div></td>
  <td>${apiLabel(t)}<div class="muted small">${esc(t.source)}</div></td>
  <td>${params.length ? params.map((p) => `<code>${esc(p)}</code>`).join(' ') : '—'}</td>
  <td>${esc(hints)}</td>
  <td class="small">${origin}</td>
  <td>${badge(worstFor(t, findings))}</td>
</tr>`;
}

function findingCard(f: Finding, i: number): string {
  const rule = RULES[f.ruleId];
  return `<details class="finding" data-sev="${f.severity}" ${i < 3 ? 'open' : ''}>
  <summary>${badge(f.severity)} <span class="rule">${esc(f.ruleId)}</span> <span class="ftitle">${esc(f.title)}</span>
    <span class="where">${f.tool ? `<code>${esc(f.tool)}</code>` : 'page'}${f.parameter ? ` · <code>${esc(f.parameter)}</code>` : ''}</span></summary>
  <div class="body">
    <p class="muted small">${f.id ? `<code>${esc(f.id)}</code> · ` : ''}confidence: <strong>${esc(f.confidence ?? 'n/a')}</strong> · evidence: ${esc(f.evidenceType ?? 'n/a')}${f.origin ? ` · origin <code>${esc(f.origin)}</code>` : ''}</p>
    <p>${esc(f.description)}</p>
    ${f.expected ? `<h4>Expected</h4><p>${esc(f.expected)}</p>` : ''}
    ${f.observed ?? f.evidence ? `<h4>Observed</h4><pre>${esc(f.observed ?? f.evidence)}</pre>` : ''}
    ${f.impact ? `<h4>Impact</h4><p>${esc(f.impact)}</p>` : ''}
    ${f.payload ? `<h4>Reproduction input</h4><pre>${esc(f.payload)}</pre>` : ''}
    ${f.reproduction?.steps?.length ? `<h4>Reproduction steps (${esc(f.reproduction.mode)})</h4><ol>${f.reproduction.steps.map((st) => `<li>${esc(st)}</li>`).join('')}</ol>` : ''}
    ${f.regressionTest ? `<h4>Regression test</h4><pre>${esc(f.regressionTest)}</pre>` : ''}
    <h4>Remediation</h4>
    <p>${esc(f.remediation)}</p>
    ${f.remediationSnippet ? `<pre class="snippet"><code>${esc(f.remediationSnippet)}</code></pre>` : ''}
    <p class="muted small">${esc(f.category)}${rule?.cwe ? ` · ${esc(rule.cwe)}` : ''}</p>
  </div>
</details>`;
}

const CSS = `
:root{--bg:#f7f7f9;--panel:#fff;--fg:#1d1f24;--muted:#646b78;--border:#dfe2e8;--code:#f0f1f4;
--crit:#b3002d;--high:#d1401f;--med:#b7791f;--low:#2b6cb0;--info:#718096;--ok:#2f855a;--accent:#4c51bf}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#111318;--panel:#1a1d24;--fg:#e6e8ee;--muted:#9aa3b2;--border:#2c313c;--code:#232733;
--crit:#ff5c7a;--high:#ff7a50;--med:#f6c05c;--low:#6cb2ff;--info:#a0aec0;--ok:#5fd39a;--accent:#9fa8ff}}
:root[data-theme="dark"]{--bg:#111318;--panel:#1a1d24;--fg:#e6e8ee;--muted:#9aa3b2;--border:#2c313c;--code:#232733;
--crit:#ff5c7a;--high:#ff7a50;--med:#f6c05c;--low:#6cb2ff;--info:#a0aec0;--ok:#5fd39a;--accent:#9fa8ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 64px}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:baseline;justify-content:space-between}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:32px 0 12px}h4{margin:14px 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.muted{color:var(--muted)}.small{font-size:12.5px}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px}
code{background:var(--code);padding:1px 5px;border-radius:4px;overflow-wrap:break-word}
td code{white-space:nowrap}td:first-child code,td pre code{white-space:normal}
pre{background:var(--code);padding:10px 12px;border-radius:6px;overflow-x:auto;white-space:pre-wrap;overflow-wrap:anywhere;margin:0}
pre code{background:none;padding:0}
.snippet{border-left:3px solid var(--accent)}
.meta{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:6px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px;cursor:pointer;text-align:left;color:var(--fg);font:inherit}
.card .n{font-size:26px;font-weight:700}.card[aria-pressed="true"]{outline:2px solid var(--accent)}
.card.crit .n{color:var(--crit)}.card.high .n{color:var(--high)}.card.med .n{color:var(--med)}.card.low .n{color:var(--low)}.card.info .n{color:var(--info)}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow-x:auto}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}tr:last-child td{border-bottom:0}
.sev{display:inline-block;font-size:11px;font-weight:700;padding:2px 7px;border-radius:999px;color:#fff;letter-spacing:.03em}
.sev.crit{background:var(--crit)}.sev.high{background:var(--high)}.sev.med{background:var(--med);color:#1d1f24}.sev.low{background:var(--low)}.sev.info{background:var(--info)}.sev.ok{background:var(--ok)}
.tag{font-size:11px;padding:1px 6px;border-radius:4px;border:1px solid var(--high);color:var(--high)}
.finding{background:var(--panel);border:1px solid var(--border);border-radius:8px;margin-bottom:8px}
.finding summary{cursor:pointer;padding:10px 14px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.finding .rule{font-family:ui-monospace,monospace;font-size:12px;color:var(--muted)}.finding .ftitle{font-weight:600}.finding .where{margin-left:auto;font-size:13px}
.finding .body{padding:0 14px 14px}
button.theme{background:var(--panel);color:var(--fg);border:1px solid var(--border);border-radius:6px;padding:5px 10px;font:inherit;cursor:pointer}
.hidden{display:none}
@media (max-width:640px){.finding .where{margin-left:0;width:100%}}
`;

const JS = `
(function(){
  var root=document.documentElement;
  try{var t=localStorage.getItem('webmcp-fuzz-theme');if(t)root.setAttribute('data-theme',t);}catch(e){}
  var b=document.getElementById('theme');
  if(b)b.addEventListener('click',function(){
    var dark=root.getAttribute('data-theme')?root.getAttribute('data-theme')==='dark':matchMedia('(prefers-color-scheme: dark)').matches;
    var next=dark?'light':'dark';root.setAttribute('data-theme',next);
    try{localStorage.setItem('webmcp-fuzz-theme',next);}catch(e){}
  });
  var active=null;
  document.querySelectorAll('.card[data-filter]').forEach(function(c){
    c.addEventListener('click',function(){
      var s=c.getAttribute('data-filter');active=active===s?null:s;
      document.querySelectorAll('.card[data-filter]').forEach(function(x){x.setAttribute('aria-pressed',String(x.getAttribute('data-filter')===active));});
      document.querySelectorAll('.finding').forEach(function(f){f.classList.toggle('hidden',!!active&&f.getAttribute('data-sev')!==active);});
    });
  });
})();
`;

function extraSections(result: ScanResult): string {
  const out: string[] = [];
  const d = result.inventoryDiff;
  if (d) {
    out.push(`<h2>Inventory changes since <code>${esc(d.comparedWith)}</code></h2>
<div class="panel"><table><thead><tr><th>Change</th><th>Tool</th><th>Fields</th></tr></thead><tbody>
${d.added.map((n) => `<tr><td>added</td><td><code>${esc(n)}</code></td><td>-</td></tr>`).join('')}
${d.removed.map((n) => `<tr><td>removed</td><td><code>${esc(n)}</code></td><td>-</td></tr>`).join('')}
${d.changed.map((c) => `<tr><td>changed</td><td><code>${esc(c.name)}</code></td><td>${esc(c.fields.join(', '))}</td></tr>`).join('')}
<tr><td class="muted">unchanged</td><td class="muted" colspan="2">${esc(d.unchanged)} tool(s)</td></tr>
</tbody></table></div>`);
  }
  const c = result.chains;
  if (c) {
    out.push(`<h2>Attack chains (${esc(c.generated)} generated)</h2>
<div class="panel"><table><thead><tr><th>Chain</th><th>Kind</th><th>Status</th><th>Verdict</th></tr></thead><tbody>
${c.runs
  .map(
    (r) => `<tr><td><code>${esc(r.spec.steps.map((s) => s.tool).join(' → '))}</code></td><td>${esc(r.spec.kind)}</td><td>${esc(r.status)}${r.reason ? `<br><span class="muted small">${esc(r.reason)}</span>` : ''}</td><td>${r.findings.length ? `<strong>${esc(r.verdict)}</strong>` : esc(r.verdict)}</td></tr>`,
  )
  .join('\n')}
</tbody></table></div>`);
  }
  const a = result.authz;
  if (a) {
    const leaks = a.tests.filter((t) => t.outcome === 'leak');
    out.push(`<h2>Authorization tests</h2>
<p class="muted small">${esc(a.tests.length)} cross-identity call(s) as ${esc(a.identities.map((i) => i.name).concat(a.anonymous ? ['anonymous'] : []).join(', '))}; ${esc(leaks.length)} returned another identity's private data.</p>
<div class="panel"><table><thead><tr><th>Identity</th><th>Tools</th><th>Identifiers harvested</th><th>Own markers seen</th></tr></thead><tbody>
${a.identities.map((i) => `<tr><td>${esc(i.name)}</td><td class="small">${esc(i.tools.join(', '))}</td><td>${esc(i.harvestedIds)}</td><td>${i.ownMarkersSeen ? 'yes' : '<strong>no</strong>'}</td></tr>`).join('\n')}
</tbody></table></div>
${a.warnings.map((w) => `<p class="small" style="color:var(--med)">${esc(w)}</p>`).join('')}`);
  }
  return out.join('\n');
}

/** Standalone, zero-dependency HTML audit report. */
export function formatHtml(result: ScanResult): string {
  const s = result.stats.findingsBySeverity;
  const total = result.findings.length;
  const byApi = (api: string) => result.tools.filter((t) => t.api === api).length;
  const apis = [...new Set(result.tools.map((t) => t.api))];
  const headerRemediations = result.findings.filter((f) => f.ruleId.startsWith('WMCP-POL-'));

  const model = surfaceModel(result);
  const surface = model.nodes.length
    ? `<h2>Attack surface</h2>
<div class="panel" style="padding:10px">${surfaceSvg(model)}
<div class="legend muted small"><span><i style="background:var(--sv-cons)"></i>consequential</span><span><i style="background:var(--sv-ro)"></i>read-only</span><span><i style="background:var(--sv-unc)"></i>unclassified / not classified</span><span>outline = worst finding</span><span>dashed arrow = data edge between tools</span><span style="color:var(--crit)">red arrow = chain with a finding</span><span>columns = trust boundaries</span></div></div>`
    : '';
  const clobbers = result.clobberEvents.length
    ? `<h2>Tool overwrite / clobbering events (${result.clobberEvents.length})</h2>
<div class="panel"><table><thead><tr><th>Tool</th><th>Change</th><th>Previously registered by</th><th>Changed by</th></tr></thead><tbody>
${result.clobberEvents
  .map(
    (e) => `<tr><td><code>${esc(e.name)}</code></td><td>${esc(e.kind)} via <code>${esc(e.api)}.${esc(e.method)}()</code></td>
<td class="small">${esc(e.previous.api)} ${esc(e.previous.source)}<br>${esc(e.previous.registration?.scriptUrl ?? 'unknown')}</td>
<td class="small">${e.by.thirdParty ? '<span class="tag tp">third-party</span> ' : ''}${esc(e.by.scriptUrl ?? 'unknown')}</td></tr>`,
  )
  .join('\n')}
</tbody></table></div>`
    : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>WebMCP Audit Report</title>
<style>${CSS}${SURFACE_CSS}</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>WebMCP security audit</h1>
    <div class="meta muted small">
      <span>Target: <code>${esc(result.target)}</code></span>
      <span>HTTP ${esc(result.httpStatus ?? '?')}</span>
      <span>${esc(result.finishedAt)}</span>
      <span>${esc(modeLabel(result))}</span>
      <span>webmcp-fuzz v${esc(result.scanner.version)}</span>
    </div>
    <div class="meta muted small">
      <span>Native entry points: ${result.nativeEntryPoints.length ? result.nativeEntryPoints.map((e) => `<code>${esc(e)}</code>`).join(' ') : 'none (polyfilled)'}</span>
      ${apis.map((a) => `<span>${esc(a)}: ${byApi(a)}</span>`).join('')}
      ${result.baseline ? `<span>Baseline <code>${esc(result.baseline.path)}</code>: ${esc(result.baseline.suppressed)} known finding(s) suppressed</span>` : ''}
    </div>
  </div>
  <button class="theme" id="theme" type="button">Toggle theme</button>
</header>

<h2>Summary — ${total} finding${total === 1 ? '' : 's'}</h2>
<div class="cards">
${SEVERITY_ORDER.map(
  (sev) => `<button class="card ${SEV_CLASS[sev]}" data-filter="${sev}" aria-pressed="false" type="button"><div class="n">${s[sev]}</div><div class="muted small">${sev}</div></button>`,
).join('\n')}
</div>

<h2>Discovered tools (${result.tools.length})</h2>
${
  result.tools.length
    ? `<div class="panel"><table><thead><tr><th>Tool</th><th>API</th><th>Parameters</th><th>Annotations</th><th>Registered by / form target</th><th>Worst</th></tr></thead><tbody>
${result.tools.map((t) => toolRow(t, result.findings)).join('\n')}
</tbody></table></div>`
    : '<p class="muted">No WebMCP tools were registered.</p>'
}
${clobbers}
${surface}
${extraSections(result)}

<h2>Findings</h2>
${total ? result.findings.map(findingCard).join('\n') : '<p class="muted">No findings.</p>'}

${
  headerRemediations.length
    ? `<h2>Recommended response headers</h2>
${headerRemediations.map((f) => (f.remediationSnippet ? `<pre class="snippet"><code>${esc(f.remediationSnippet)}</code></pre>` : '')).join('\n<br>\n')}`
    : ''
}
</main>
<script>${JS}</script>
</body>
</html>
`;
}
