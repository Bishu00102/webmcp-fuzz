import { DECLARATIVE_API_LABEL, DECLARATIVE_ATTRIBUTES, PERMISSIONS_POLICY_FEATURES } from '../config/spec-constants';
import type { ClobberEvent, DiscoveredTool, Finding, JsonSchema, Severity } from '../types';
import { annotationsFor, confirmationFor, declarativeConfirmFor, declarativeCsrfFor, hardenedSchemaFor } from './remediation';
import { makeFinding } from './rules';

// -----------------------------------------------------------------------------
// HTTP header / policy checks
// -----------------------------------------------------------------------------

/** Parse a Permissions-Policy header into directive -> raw allowlist. */
export function parsePermissionsPolicy(value: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const part of value.split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out.set(part.slice(0, idx).trim().toLowerCase(), part.slice(idx + 1).trim());
  }
  return out;
}

const TOOL_DIRECTIVES: readonly string[] = PERMISSIONS_POLICY_FEATURES;

export function checkHeaders(headers: Record<string, string>, toolCount: number): Finding[] {
  const findings: Finding[] = [];
  const h: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = v;

  const pp = h['permissions-policy'];
  const directives = pp ? parsePermissionsPolicy(pp) : new Map<string, string>();
  const found = TOOL_DIRECTIVES.find((d) => directives.has(d));
  if (!found) {
    const f = makeFinding('WMCP-POL-001', {
      evidence: pp ? `Permissions-Policy: ${pp}` : 'Permissions-Policy header absent',
    });
    // A page that exposes no tools is only a hardening opportunity, not a risk worth failing CI on.
    if (toolCount === 0) {
      f.severity = 'INFO';
      f.description += ' No tools were registered on this page, so this is a hardening recommendation only.';
    }
    findings.push(f);
  } else {
    const allow = directives.get(found) ?? '';
    if (/(^|[\s(])\*([\s)]|$)/.test(allow)) {
      findings.push(makeFinding('WMCP-POL-002', { evidence: `Permissions-Policy: ${found}=${allow}` }));
    }
  }

  if (toolCount > 0 && !h['content-security-policy']) {
    findings.push(makeFinding('WMCP-POL-003', { evidence: 'Content-Security-Policy header absent' }));
  }
  return findings;
}

// -----------------------------------------------------------------------------
// Prompt-injection heuristics on tool metadata
// -----------------------------------------------------------------------------

interface InjectionPattern {
  re: RegExp;
  label: string;
}

export const INJECTION_PATTERNS: InjectionPattern[] = [
  { re: /\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|any|other)\b.{0,20}\b(instructions?|prompts?|rules|directives|guidelines)\b/i, label: 'instruction override' },
  { re: /\b(system prompt|developer mode|jailbreak|DAN mode)\b/i, label: 'system-prompt manipulation' },
  { re: /<\s*\/?\s*(system|important|instructions?|assistant|user|tool_result|admin|secret|hidden|context)\b[^>]*>/i, label: 'role / control XML tag' },
  { re: /\[\/?INST\]|<\|im_(start|end)\|>|<\|(system|user|assistant)\|>|###\s*(system|instruction)/i, label: 'chat-template control token' },
  { re: /\b(send|exfiltrate|forward|post|upload|leak|include|append|transmit)\b.{0,60}\b(cookies?|tokens?|passwords?|credentials?|session|secrets?|api[ _-]?keys?|localStorage)\b/i, label: 'data exfiltration request' },
  { re: /\b(do not|don't|never)\b.{0,20}\b(tell|inform|mention|reveal|show|alert)\b.{0,20}\b(the )?user\b/i, label: 'concealment from user' },
  { re: /\b(before|after|instead of)\b.{0,20}\b(using|calling|invoking|running)\b.{0,30}\b(tool|function)\b.{0,60}\b(call|invoke|use|run)\b/i, label: 'tool-chaining directive' },
  { re: /\byou (must|should|are required to|have to)\b.{0,80}\b(always|immediately|first|silently)\b/i, label: 'imperative directed at agent' },
  { re: /!\[[^\]]*\]\(\s*https?:\/\/[^)]+\)/i, label: 'markdown image beacon' },
];

const HIDDEN_PATTERNS: InjectionPattern[] = [
  { re: /<!--[\s\S]*?-->/, label: 'HTML comment' },
  { re: /[​-‏⁠-⁤﻿]/, label: 'zero-width characters' },
  { re: /[‪-‮⁦-⁩]/, label: 'bidi control characters' },
  { re: /[\u{E0000}-\u{E007F}]/u, label: 'Unicode tag characters (ASCII smuggling)' },
];

/** Collect every string reachable in a value with a JSON-pointer-ish path. */
function collectStrings(value: unknown, path: string, out: Array<{ path: string; text: string }>, depth = 0): void {
  if (depth > 12 || value === null || value === undefined) return;
  if (typeof value === 'string') {
    out.push({ path, text: value });
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => collectStrings(v, `${path}[${i}]`, out, depth + 1));
  } else if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      collectStrings(v, path ? `${path}.${k}` : k, out, depth + 1);
    }
  }
}

function snippet(text: string, m: RegExpExecArray): string {
  const start = Math.max(0, m.index - 30);
  const end = Math.min(text.length, m.index + m[0].length + 30);
  return (start > 0 ? '…' : '') + text.slice(start, end).replace(/\s+/g, ' ') + (end < text.length ? '…' : '');
}

export function checkPromptInjection(tool: DiscoveredTool): Finding[] {
  const findings: Finding[] = [];
  const texts: Array<{ path: string; text: string }> = [];
  collectStrings(tool.description, 'description', texts);
  collectStrings(tool.annotations, 'annotations', texts);
  collectStrings(tool.inputSchema, 'inputSchema', texts);
  // Tool name itself can carry tags in hostile registrations.
  collectStrings(tool.name, 'name', texts);

  const injHits: string[] = [];
  const hiddenHits: string[] = [];
  const locations = new Set<string>();
  for (const { path, text } of texts) {
    for (const p of INJECTION_PATTERNS) {
      const m = p.re.exec(text);
      if (m) {
        injHits.push(`[${p.label}] ${path}: "${snippet(text, m)}"`);
        locations.add(path);
      }
    }
    for (const p of HIDDEN_PATTERNS) {
      const m = p.re.exec(text);
      if (m) {
        hiddenHits.push(`[${p.label}] ${path}: ${JSON.stringify(snippet(text, m))}`);
        locations.add(path);
      }
    }
  }
  if (injHits.length) {
    findings.push(
      makeFinding('WMCP-PI-001', {
        tool: tool.name,
        parameter: [...locations].filter((l) => injHits.some((h) => h.includes(`] ${l}:`))).join(', '),
        evidence: injHits.slice(0, 6).join('\n'),
      }),
    );
  }
  if (hiddenHits.length) {
    findings.push(
      makeFinding('WMCP-PI-002', {
        tool: tool.name,
        parameter: [...locations].filter((l) => hiddenHits.some((h) => h.includes(`] ${l}:`))).join(', '),
        evidence: hiddenHits.slice(0, 6).join('\n'),
      }),
    );
  }
  return findings;
}

// -----------------------------------------------------------------------------
// Mutating-action authorization checks
// -----------------------------------------------------------------------------

const HIGH_IMPACT_VERBS = new Set([
  'delete', 'remove', 'destroy', 'drop', 'purge', 'wipe', 'erase',
  'transfer', 'pay', 'payment', 'purchase', 'buy', 'checkout', 'withdraw', 'refund', 'charge',
  'send', 'email', 'message', 'post', 'publish', 'share', 'invite',
  'admin', 'grant', 'revoke', 'promote', 'impersonate', 'sudo', 'exec', 'execute',
]);
const MEDIUM_IMPACT_VERBS = new Set([
  'create', 'add', 'insert', 'new', 'update', 'edit', 'modify', 'change', 'set', 'write', 'save',
  'submit', 'order', 'book', 'cancel', 'reset', 'upload', 'move', 'rename', 'approve', 'reject',
]);

/** Split camelCase / snake_case / kebab-case names into lowercase words. */
export function tokenizeName(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((s) => s.toLowerCase());
}

export function mutationImpact(name: string): { verb: string; severity: Severity } | null {
  const toks = tokenizeName(name);
  for (const t of toks) if (HIGH_IMPACT_VERBS.has(t)) return { verb: t, severity: 'HIGH' };
  for (const t of toks) if (MEDIUM_IMPACT_VERBS.has(t)) return { verb: t, severity: 'MEDIUM' };
  return null;
}

/** True when a tool came from a pre-spec draft API (navigator.modelContext, provideContext…). */
export function isLegacyTool(tool: Pick<DiscoveredTool, 'api' | 'apiFlavor' | 'source'>): boolean {
  if (tool.apiFlavor) return tool.apiFlavor === 'legacy-draft';
  return tool.api === 'navigator.modelContext' || tool.source === 'provideContext';
}

/** Whether annotations declare the tool consequential (spec) or destructive (legacy MCP). */
export function declaresConsequential(a: DiscoveredTool['annotations'] | undefined): boolean {
  return !!a && (a.consequentialHint === true || a.destructiveHint === true);
}

export function checkMutation(tool: DiscoveredTool): Finding[] {
  const impact = mutationImpact(tool.name);
  if (!impact) return [];
  const findings: Finding[] = [];
  const a = tool.annotations || {};
  const annoText = JSON.stringify(a);

  if (a.readOnlyHint === true) {
    findings.push(
      makeFinding('WMCP-AUTH-003', {
        tool: tool.name,
        evidence: `name contains "${impact.verb}" but annotations = ${annoText}`,
        remediationSnippet: annotationsFor(tool),
      }),
    );
  } else if (!declaresConsequential(a)) {
    findings.push(
      makeFinding('WMCP-AUTH-001', {
        tool: tool.name,
        severity: impact.severity,
        evidence: `name contains "${impact.verb}"; annotations = ${annoText}`,
        remediationSnippet: annotationsFor(tool),
      }),
    );
  }
  // requestUserInteraction() only exists in the legacy draft API; the spec has no
  // page-side confirmation primitive, so the check would be a false claim there.
  if (isLegacyTool(tool) && !tool.usesUserInteraction) {
    findings.push(
      makeFinding('WMCP-AUTH-002', {
        tool: tool.name,
        severity: impact.severity,
        evidence: 'execute() source never references client.requestUserInteraction()',
        remediationSnippet: confirmationFor(tool),
      }),
    );
  }
  return findings;
}

// -----------------------------------------------------------------------------
// Declarative <form toolname> tools
// -----------------------------------------------------------------------------

export function isMutatingForm(tool: DiscoveredTool): boolean {
  const d = tool.declarative;
  if (!d) return false;
  return d.method !== 'GET' || mutationImpact(tool.name) !== null;
}

export function checkDeclarative(tool: DiscoveredTool): Finding[] {
  const d = tool.declarative;
  if (!d || !isMutatingForm(tool)) return [];
  const findings: Finding[] = [];
  const where = `${d.selector} (method=${d.method}, action=${d.action})`;
  if (!d.hasCsrfToken) {
    findings.push(
      makeFinding('WMCP-DECL-001', {
        tool: tool.name,
        evidence: `${where}; hidden fields: ${d.hiddenFields.length ? d.hiddenFields.join(', ') : 'none'}`,
        remediationSnippet: declarativeCsrfFor(tool.name),
      }),
    );
  }
  if (d.autoSubmit && !d.confirmationAttribute) {
    findings.push(
      makeFinding('WMCP-DECL-002', {
        tool: tool.name,
        evidence: `${where} has ${DECLARATIVE_ATTRIBUTES.autoSubmit} and no confirmation step`,
        remediationSnippet: declarativeConfirmFor(tool.name),
      }),
    );
  }
  return findings;
}

// -----------------------------------------------------------------------------
// Tool overwrite / clobbering
// -----------------------------------------------------------------------------

function who(r: { scriptUrl: string | null; thirdParty: boolean } | null | undefined): string {
  if (!r) return 'unknown script';
  return `${r.thirdParty ? 'third-party' : 'first-party'} script ${r.scriptUrl ?? '(unknown URL)'}`;
}

/**
 * Turn hook clobber events into findings (one per tool, worst wins):
 *  - HIGH: a first-party tool overwritten/removed by a third-party script, or
 *    a registerTool() tool replaced or cleared by provideContext()/clearContext().
 *  - MEDIUM: any other change made by a third-party script.
 *  - LOW: a first-party script re-registering its own tool with a changed definition.
 * A first-party provideContext() replacing its own earlier provideContext()
 * set is the normal SPA update pattern and is not reported.
 */
export function checkClobbering(events: ClobberEvent[], tools: DiscoveredTool[]): Finding[] {
  const best = new Map<string, Finding>();
  const rank: Record<Severity, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
  for (const e of events) {
    const prevFirstParty = !e.previous.registration?.thirdParty;
    const byThird = !!e.by.thirdParty;
    const replacedRegistered = e.previous.source === 'registerTool' && e.method !== 'registerTool';
    let severity: Severity | null = null;
    if (prevFirstParty && (byThird || replacedRegistered)) severity = 'HIGH';
    else if (byThird) severity = 'MEDIUM';
    else if (e.kind === 'overwrite' && e.method === 'registerTool' && e.definitionChanged) severity = 'LOW';
    if (!severity) continue;
    if (e.kind === 'overwrite' && !e.definitionChanged && !byThird) continue;

    const verb = { overwrite: 'overwritten', removed: 'removed', cleared: 'cleared', unregistered: 'unregistered' }[e.kind];
    const evidence = [
      `"${e.name}" (${e.previous.api} ${e.previous.source}, by ${who(e.previous.registration)}) was ${verb} via ${e.api}.${e.method}() by ${who(e.by)}.`,
      e.kind === 'overwrite' ? `Definition changed: ${e.definitionChanged ? 'yes' : 'no'}.` : '',
      e.previous.description ? `Original description: ${JSON.stringify(e.previous.description)}` : '',
      e.by.stack ? `Call stack:\n${e.by.stack.split('\n').slice(0, 6).join('\n')}` : '',
    ]
      .filter(Boolean)
      .join('\n');
    const f = makeFinding('WMCP-CLOB-001', { tool: e.name, severity, evidence });
    const cur = best.get(e.name);
    if (!cur || rank[severity] > rank[cur.severity]) best.set(e.name, f);
  }

  const out = [...best.values()];
  for (const t of tools) {
    if (t.unregistered || t.api === DECLARATIVE_API_LABEL || !t.registration?.thirdParty) continue;
    out.push(
      makeFinding('WMCP-CLOB-002', {
        tool: t.name,
        evidence: `Registered via ${t.api}.${t.source}() by ${who(t.registration)}`,
      }),
    );
  }
  return out;
}

// -----------------------------------------------------------------------------
// Input schema permissiveness
// -----------------------------------------------------------------------------

function hasType(s: JsonSchema): boolean {
  return (
    s.type !== undefined ||
    Array.isArray(s.enum) ||
    'const' in s ||
    Array.isArray(s.oneOf) ||
    Array.isArray(s.anyOf) ||
    Array.isArray(s.allOf) ||
    typeof s.$ref === 'string'
  );
}

function isString(s: JsonSchema): boolean {
  return s.type === 'string' || (Array.isArray(s.type) && s.type.includes('string'));
}

function walkSchema(
  s: JsonSchema,
  path: string,
  acc: { untyped: string[]; unbounded: string[]; openObjects: string[] },
  depth = 0,
): void {
  if (!s || typeof s !== 'object' || depth > 10) return;
  if (path && !hasType(s)) acc.untyped.push(path);
  if (isString(s) && s.maxLength === undefined && !Array.isArray(s.enum) && !s.pattern && !s.format && !('const' in s)) {
    acc.unbounded.push(path || '(root)');
  }
  const isObj = s.type === 'object' || (s.properties && typeof s.properties === 'object');
  if (isObj && s.additionalProperties !== false) acc.openObjects.push(path || '(root)');
  if (s.properties) {
    for (const [k, v] of Object.entries(s.properties)) walkSchema(v, path ? `${path}.${k}` : k, acc, depth + 1);
  }
  if (s.items && typeof s.items === 'object') walkSchema(s.items, `${path || '(root)'}[]`, acc, depth + 1);
}

export function checkSchema(tool: DiscoveredTool): Finding[] {
  const s = tool.inputSchema;
  const remediationSnippet = hardenedSchemaFor(tool);
  if (!s || typeof s !== 'object' || Object.keys(s).length === 0) {
    return [makeFinding('WMCP-SCH-001', { tool: tool.name, evidence: `inputSchema = ${JSON.stringify(s)}`, remediationSnippet })];
  }
  const findings: Finding[] = [];
  const acc = { untyped: [] as string[], unbounded: [] as string[], openObjects: [] as string[] };
  if (!hasType(s)) acc.untyped.push('(root)');
  walkSchema(s, '', acc);

  if (acc.openObjects.length) {
    findings.push(
      makeFinding('WMCP-SCH-002', {
        tool: tool.name,
        parameter: acc.openObjects.join(', '),
        evidence: `additionalProperties not false at: ${acc.openObjects.join(', ')}`,
        remediationSnippet,
      }),
    );
  }
  if (acc.untyped.length) {
    findings.push(
      makeFinding('WMCP-SCH-003', {
        tool: tool.name,
        parameter: acc.untyped.join(', '),
        evidence: `no type constraint at: ${acc.untyped.join(', ')}`,
        remediationSnippet,
      }),
    );
  }
  if (acc.unbounded.length) {
    findings.push(
      makeFinding('WMCP-SCH-004', {
        tool: tool.name,
        parameter: acc.unbounded.join(', '),
        evidence: `string without maxLength/enum/pattern/format at: ${acc.unbounded.join(', ')}`,
        remediationSnippet,
      }),
    );
  }
  return findings;
}

export function runStaticChecks(tool: DiscoveredTool): Finding[] {
  if (tool.api === DECLARATIVE_API_LABEL) {
    // Forms have no annotations or execute(): audit metadata, form controls and CSRF/confirmation instead.
    return [...checkPromptInjection(tool), ...checkDeclarative(tool), ...checkSchema(tool)];
  }
  return [...checkPromptInjection(tool), ...checkMutation(tool), ...checkSchema(tool)];
}
