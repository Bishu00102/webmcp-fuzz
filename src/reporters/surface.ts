import type { DiscoveredTool, ScanResult, Severity, ToolRiskClass } from '../types';
import { SEVERITY_ORDER } from '../types';

/**
 * Attack-surface model and SVG view.
 *
 * Pure functions over a ScanResult: nothing here runs a browser, and the CLI
 * does not depend on it (only the HTML reporter and API users do).
 *
 *  - Boundaries (columns): first-party page scripts, third-party scripts on the
 *    page, each cross-origin iframe, declarative forms.
 *  - Nodes: tools, coloured by risk class, outlined by their worst finding.
 *  - Edges: producer→consumer data edges from the chain graph (when chains ran),
 *    and chains that produced a finding (highlighted).
 */

export interface SurfaceNode {
  id: string;
  boundary: string;
  riskClass: ToolRiskClass | 'unknown';
  worst: Severity | null;
  tags: string[];
  unregistered: boolean;
}
export interface SurfaceEdge {
  from: string;
  to: string;
  label: string;
  /** Rule IDs of findings produced by a chain along this edge. */
  findings: string[];
}
export interface SurfaceModel {
  boundaries: string[];
  nodes: SurfaceNode[];
  edges: SurfaceEdge[];
}

function boundaryOf(t: DiscoveredTool, targetOrigin: string): string {
  if (t.source === 'declarative') return 'Declarative forms';
  if (t.frame && !t.frame.main) return t.frame.origin === targetOrigin ? 'Same-origin iframe' : `iframe ${t.frame.origin}`;
  if (t.registration?.thirdParty) return `Third-party script ${t.registration.scriptOrigin ?? ''}`.trim();
  return 'First-party page';
}

export function surfaceModel(result: ScanResult): SurfaceModel {
  let origin = '';
  try {
    origin = new URL(result.target).origin;
  } catch {
    /* ignore */
  }
  const nodes: SurfaceNode[] = result.tools.map((t) => {
    const fs = result.findings.filter((f) => f.tool === t.name);
    const worst = fs.reduce<Severity | null>((acc, f) => (acc === null || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(acc) ? f.severity : acc), null);
    return {
      id: t.name,
      boundary: boundaryOf(t, origin),
      riskClass: result.execution?.classifications?.[t.name]?.riskClass ?? 'unknown',
      worst,
      tags: result.chains?.graph.tags[t.name] ?? [],
      unregistered: t.unregistered,
    };
  });
  const order = ['First-party page', 'Declarative forms'];
  const boundaries = [...new Set(nodes.map((n) => n.boundary))].sort((a, b) => {
    const ia = order.indexOf(a);
    const ib = order.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib) || a.localeCompare(b);
  });
  const edges = new Map<string, SurfaceEdge>();
  for (const e of result.chains?.graph.edges ?? []) {
    const k = `${e.from}>${e.to}`;
    const cur = edges.get(k) ?? { from: e.from, to: e.to, label: '', findings: [] };
    cur.label = cur.label ? `${cur.label}, ${e.field}→${e.param}` : `${e.field}→${e.param}`;
    edges.set(k, cur);
  }
  for (const r of result.chains?.runs ?? []) {
    if (!r.findings.length) continue;
    for (let i = 1; i < r.spec.steps.length; i++) {
      const from = r.spec.steps[i - 1].tool;
      const to = r.spec.steps[i].tool;
      const k = `${from}>${to}`;
      const cur = edges.get(k) ?? { from, to, label: r.spec.kind, findings: [] };
      cur.findings = [...new Set([...cur.findings, ...r.findings])];
      edges.set(k, cur);
    }
  }
  return { boundaries, nodes, edges: [...edges.values()] };
}

const esc = (v: unknown) =>
  String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
const clip = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

const RISK_FILL: Record<string, string> = { consequential: 'var(--sv-cons)', 'read-only': 'var(--sv-ro)', unclassified: 'var(--sv-unc)', unknown: 'var(--sv-unc)' };
const SEV_STROKE: Record<Severity, string> = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', INFO: 'var(--border)' };

/** Inline SVG of the attack surface. All labels are escaped. */
export function surfaceSvg(model: SurfaceModel): string {
  if (!model.nodes.length) return '';
  const colW = 250;
  const nodeW = 200;
  const nodeH = 40;
  const gap = 18;
  const top = 46;
  const pos = new Map<string, { x: number; y: number }>();
  let maxRows = 0;
  model.boundaries.forEach((b, ci) => {
    const ns = model.nodes.filter((n) => n.boundary === b);
    maxRows = Math.max(maxRows, ns.length);
    ns.forEach((n, ri) => pos.set(n.id, { x: 20 + ci * colW + (colW - nodeW) / 2 - 10, y: top + ri * (nodeH + gap) }));
  });
  const width = Math.max(colW * model.boundaries.length + 20, 300);
  const height = top + maxRows * (nodeH + gap) + 20;
  const parts: string[] = [];
  parts.push(
    `<svg xmlns="http://www.w3.org/2000/svg" class="surface" viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Attack surface: ${model.nodes.length} tools in ${model.boundaries.length} trust boundaries">`,
    `<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="var(--muted)"/></marker>` +
      `<marker id="arr-bad" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0L10,5L0,10z" fill="var(--crit)"/></marker></defs>`,
  );
  model.boundaries.forEach((b, ci) => {
    const x = 10 + ci * colW;
    parts.push(
      `<rect x="${x}" y="8" width="${colW - 20}" height="${height - 16}" rx="10" fill="none" stroke="var(--border)" stroke-dasharray="${ci === 0 ? '0' : '5 4'}"/>`,
      `<text x="${x + 12}" y="30" class="sv-b">${esc(clip(b, 34))}</text>`,
    );
  });
  for (const e of model.edges) {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) continue;
    const bad = e.findings.length > 0;
    const sameCol = a.x === b.x;
    const x1 = a.x + nodeW / 2;
    const y1 = a.y + nodeH / 2;
    const x2 = b.x + nodeW / 2;
    const y2 = b.y + nodeH / 2;
    const d = sameCol
      ? `M${a.x + nodeW},${y1} C${a.x + nodeW + 40},${y1} ${b.x + nodeW + 40},${y2} ${b.x + nodeW},${y2}`
      : `M${x1 + (x2 > x1 ? nodeW / 2 : -nodeW / 2)},${y1} L${x2 + (x2 > x1 ? -nodeW / 2 : nodeW / 2)},${y2}`;
    parts.push(
      `<path d="${d}" fill="none" stroke="${bad ? 'var(--crit)' : 'var(--muted)'}" stroke-width="${bad ? 2.2 : 1.2}" ${bad ? '' : 'stroke-dasharray="4 3"'} marker-end="url(#${bad ? 'arr-bad' : 'arr'})"><title>${esc(`${e.from} → ${e.to}: ${e.label}${bad ? ` (${e.findings.join(', ')})` : ''}`)}</title></path>`,
    );
  }
  for (const n of model.nodes) {
    const p = pos.get(n.id)!;
    const stroke = n.worst ? SEV_STROKE[n.worst] : 'var(--border)';
    parts.push(
      `<g><title>${esc(`${n.id} — ${n.riskClass}${n.worst ? `, worst finding ${n.worst}` : ''}${n.tags.length ? `, ${n.tags.join(', ')}` : ''}`)}</title>` +
        `<rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="7" fill="${RISK_FILL[n.riskClass]}" stroke="${stroke}" stroke-width="${n.worst && SEVERITY_ORDER.indexOf(n.worst) <= 1 ? 2.5 : 1.2}" ${n.unregistered ? 'stroke-dasharray="3 3" opacity="0.6"' : ''}/>` +
        `<text x="${p.x + 10}" y="${p.y + 17}" class="sv-n">${esc(clip(n.id, 26))}</text>` +
        `<text x="${p.x + 10}" y="${p.y + 32}" class="sv-s">${esc(clip(`${n.riskClass}${n.worst ? ` · ${n.worst}` : ''}`, 32))}</text></g>`,
    );
  }
  parts.push('</svg>');
  return parts.join('\n');
}

export const SURFACE_CSS = `
:root{--sv-cons:rgba(209,64,31,.14);--sv-ro:rgba(47,133,90,.13);--sv-unc:rgba(113,128,150,.14)}
.surface text{fill:var(--fg);font:12px system-ui,sans-serif}.surface .sv-b{fill:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.04em}
.surface .sv-n{font-weight:600;font-family:ui-monospace,Consolas,monospace;font-size:12px}.surface .sv-s{fill:var(--muted);font-size:11px}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin:8px 0 0}.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;vertical-align:-2px;margin-right:5px;border:1px solid var(--border)}
`;
