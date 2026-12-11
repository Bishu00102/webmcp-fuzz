import type { Browser } from 'playwright';
import { sampleObject } from '../fuzzer/payloads';
import { makeFinding } from '../fuzzer/rules';
import { leafPaths, norm } from '../chains/graph';
import { classifyTool, executionDecision, ExecutionPolicy } from '../safety/policy';
import { GuardedSession, SessionOptions } from '../session';
import type { AuthzReport, AuthzTest, DiscoveredTool, Finding, TestIdentity } from '../types';

/**
 * Authorization testing with controlled test identities.
 *
 * Only identities declared by the user are used. For each identity (and,
 * optionally, with no credentials) the page is loaded in its own browser
 * context and every executable tool is called with valid input. Identifiers
 * found in each identity's results (fields named `id`, `…Id`, `…_id`) are then
 * replayed as input while running as every OTHER identity.
 *
 * A finding needs proof: a result obtained as identity B (or anonymous)
 * contains a marker string the user declared as private to identity A, and
 * that marker was not part of the input. Public data cannot trigger it.
 */

export const ANONYMOUS = 'anonymous';

export interface AuthzContext {
  browser: Browser;
  session: Omit<SessionOptions, 'identity' | 'headers'>;
  policy: ExecutionPolicy;
  onProgress?: (msg: string) => void;
}

interface Actor {
  name: string;
  identity?: TestIdentity;
  session: GuardedSession;
  tools: Map<string, DiscoveredTool>;
}

const MAX_IDS_PER_OWNER = 3;
const isIdKey = (path: string) => {
  const k = norm(path.split('.').filter((p) => !/^\d+$/.test(p)).pop() ?? '');
  return k === 'id' || k.endsWith('id') || k === 'uuid' || k === 'key' || k === 'number';
};
const isIdParam = (name: string) => isIdKey(name);

export function harvestIds(result: unknown): Array<{ path: string; value: string | number }> {
  return leafPaths(result)
    .filter(([k, v]) => isIdKey(k) && (typeof v === 'string' || typeof v === 'number') && String(v).length > 0 && String(v).length < 200)
    .map(([path, v]) => ({ path, value: v as string | number }));
}

function parse(s?: string): unknown {
  if (s === undefined) return undefined;
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}

/** Which declared identity's marker (other than `self`) appears in `text` but not in `input`? */
export function foreignMarker(text: string, input: string, self: string, identities: TestIdentity[]): { owner: string; marker: string } | undefined {
  for (const id of identities) {
    if (id.name === self) continue;
    for (const m of id.markers) if (m && text.includes(m) && !input.includes(m)) return { owner: id.name, marker: m };
  }
  return undefined;
}

export async function runAuthz(
  ctx: AuthzContext,
  identities: TestIdentity[],
  opts: { anonymous: boolean; only?: string[] },
): Promise<{ report: AuthzReport; findings: Finding[] }> {
  const findings: Finding[] = [];
  const tests: AuthzTest[] = [];
  const warnings: string[] = [];
  const actors: Actor[] = [];
  const everyone = [...identities.map((i) => ({ name: i.name, identity: i })), ...(opts.anonymous ? [{ name: ANONYMOUS, identity: undefined }] : [])];
  try {
    for (const who of everyone) {
      const session = await GuardedSession.open(ctx.browser, {
        ...ctx.session,
        identity: who.identity ? { name: who.name, headers: who.identity.headers, cookies: who.identity.cookies, storageState: who.identity.storageState } : undefined,
      });
      await session.load();
      const inv = await session.inventory();
      actors.push({ name: who.name, identity: who.identity, session, tools: new Map(inv.tools.map((t) => [t.name, t])) });
    }

    // Tool inventory per identity (vertical-privilege map).
    const all = new Set(actors.flatMap((a) => [...a.tools.keys()]));
    for (const name of all) {
      const have = actors.filter((a) => a.tools.has(name)).map((a) => a.name);
      if (have.length !== actors.length) {
        findings.push(
          makeFinding('WMCP-AUTHZ-002', {
            tool: name,
            evidence: `Registered for: ${have.join(', ')}. Not registered for: ${actors.filter((a) => !a.tools.has(name)).map((a) => a.name).join(', ')}.`,
          }),
        );
      }
    }

    const runnable = (t: DiscoveredTool) => {
      if (opts.only?.length && !opts.only.includes(t.name)) return null;
      const cls = classifyTool(t);
      const d = executionDecision(t, cls, ctx.policy);
      return d.execute ? { mayChangeState: ctx.policy.allowStateChanges && cls.riskClass === 'consequential' } : null;
    };
    const call = async (a: Actor, t: DiscoveredTool, input: Record<string, unknown>, mayChangeState: boolean) => {
      const inputJson = JSON.stringify(input);
      try {
        const { outcome } = await a.session.run(t.name, inputJson, mayChangeState);
        return { inputJson, ok: outcome.ok, text: outcome.ok ? (outcome.result ?? '') : `${outcome.errorName ?? ''}: ${outcome.errorMessage ?? ''}` };
      } catch {
        await a.session.load().catch(() => undefined);
        return { inputJson, ok: false, text: '' };
      }
    };

    // 1. Harvest each identity's own identifiers, and check its markers are visible to itself.
    const ids = new Map<string, Array<{ path: string; value: string | number }>>();
    const ownSeen = new Map<string, boolean>();
    for (const a of actors) {
      const got: Array<{ path: string; value: string | number }> = [];
      let seen = false;
      for (const t of a.tools.values()) {
        const r = runnable(t);
        if (!r) continue;
        const res = await call(a, t, sampleObject(t.inputSchema), r.mayChangeState);
        if (a.identity && a.identity.markers.some((m) => res.text.includes(m))) seen = true;
        const leak = foreignMarker(res.text, res.inputJson, a.name, identities);
        if (leak) {
          tests.push({ tool: t.name, as: a.name, outcome: 'leak', leakedFrom: leak.owner });
          findings.push(leakFinding(t.name, a.name, leak, undefined, res.inputJson));
        }
        if (res.ok) for (const h of harvestIds(parse(res.text))) if (!got.some((g) => g.value === h.value)) got.push(h);
      }
      ids.set(a.name, got.slice(0, 20));
      ownSeen.set(a.name, seen);
      if (a.identity && !seen) warnings.push(`No tool result contained a marker of "${a.name}"; cross-identity leaks of its data cannot be detected. Check its markers and credentials.`);
    }

    // 2. Replay every other identity's identifiers.
    for (const a of actors) {
      for (const t of a.tools.values()) {
        const r = runnable(t);
        if (!r) continue;
        const idParams = Object.keys(t.inputSchema?.properties ?? {}).filter(isIdParam);
        for (const p of idParams) {
          for (const owner of actors) {
            if (owner === a || !owner.identity) continue;
            for (const h of (ids.get(owner.name) ?? []).slice(0, MAX_IDS_PER_OWNER)) {
              const input = { ...sampleObject(t.inputSchema), [p]: h.value };
              const res = await call(a, t, input, r.mayChangeState);
              const leak = foreignMarker(res.text, res.inputJson, a.name, identities);
              tests.push({
                tool: t.name,
                as: a.name,
                inputFrom: owner.name,
                parameter: p,
                outcome: leak ? 'leak' : res.ok || res.text ? 'no-foreign-marker' : 'error',
                leakedFrom: leak?.owner,
              });
              if (leak) findings.push(leakFinding(t.name, a.name, leak, p, res.inputJson));
            }
          }
        }
      }
    }
    ctx.onProgress?.(`Authorization: ${tests.length} cross-identity call(s), ${findings.filter((f) => f.ruleId === 'WMCP-AUTHZ-001').length} leak(s)`);
    return {
      report: {
        identities: actors.filter((a) => a.identity).map((a) => ({ name: a.name, tools: [...a.tools.keys()], ownMarkersSeen: ownSeen.get(a.name) ?? false, harvestedIds: ids.get(a.name)?.length ?? 0 })),
        anonymous: opts.anonymous,
        tests,
        warnings,
      },
      findings,
    };
  } finally {
    for (const a of actors) await a.session.close();
  }
}

function leakFinding(tool: string, as: string, leak: { owner: string; marker: string }, parameter: string | undefined, inputJson: string): Finding {
  const anon = as === ANONYMOUS;
  return makeFinding('WMCP-AUTHZ-001', {
    tool,
    parameter: `${parameter ?? 'input'} as ${as}`,
    severity: anon ? 'CRITICAL' : 'HIGH',
    payload: inputJson,
    // Show which declared marker matched, never credentials.
    evidence: `Running as ${anon ? 'an unauthenticated user' : `identity "${as}"`}, ${tool}(${inputJson}) returned data containing "${leak.marker}", a marker declared private to identity "${leak.owner}".`,
    reproduction: {
      mode: 'active',
      tool,
      input: inputJson,
      steps: [
        `Load the target as ${anon ? 'a visitor with no credentials' : `test identity "${as}"`} (from the config file).`,
        `Call ${tool} with ${inputJson}${parameter ? ` (the ${parameter} value belongs to "${leak.owner}")` : ''}.`,
        `Observe that the result contains "${leak.owner}"'s private data.`,
      ],
    },
  });
}
