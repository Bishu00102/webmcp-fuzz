/**
 * Execution safety policy.
 *
 * webmcp-fuzz is passive by default: it only discovers tools and audits
 * metadata and headers. Calling a tool's execute() is "active" testing and is
 * opt-in, with a second opt-in for tools that may change state:
 *
 *   passive (default)                 no execute() calls at all
 *   --active                          read-only and unclassified tools
 *   --active --allow-state-changes    also consequential tools; on hosts other than
 *                                     loopback / *.localhost / *.test the user must
 *                                     also type the host with --confirm-target
 *
 * Whatever the mode, during execute() calls the network guard stubs requests to
 * other origins, and blocks same-origin state-changing requests from tools that
 * were not authorized to change state.
 */
import { DECLARATIVE_API_LABEL } from '../config/spec-constants';
import { declaresConsequential, isMutatingForm, mutationImpact } from '../fuzzer/static-checks';
import type { DiscoveredTool, ToolClassification } from '../types';

export class ExecutionPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExecutionPolicyError';
  }
}

export interface ExecutionPolicy {
  mode: 'passive' | 'active';
  allowStateChanges: boolean;
  /** Human-readable reason state changes are allowed on this target. */
  stateChangeAuthorization?: string;
}

/** Classify a tool from its spec/legacy annotations, its name and (for forms) its method. */
export function classifyTool(tool: DiscoveredTool): ToolClassification {
  const reasons: string[] = [];
  const a = tool.annotations || {};
  const impact = mutationImpact(tool.name);

  if (tool.api === DECLARATIVE_API_LABEL) {
    if (isMutatingForm(tool)) {
      reasons.push(`declarative form (method ${tool.declarative?.method ?? '?'}${impact ? `, name verb "${impact.verb}"` : ''})`);
      return { riskClass: 'consequential', reasons };
    }
    reasons.push('declarative GET form without a mutating name');
    return { riskClass: 'read-only', reasons };
  }

  if (a.consequentialHint === true) reasons.push('annotations.consequentialHint = true');
  if (a.destructiveHint === true) reasons.push('annotations.destructiveHint = true (legacy)');
  if (impact) reasons.push(`name contains state-changing verb "${impact.verb}"`);
  if (declaresConsequential(a) || impact) {
    if (a.readOnlyHint === true) reasons.push('readOnlyHint = true conflicts with the above; treated as consequential');
    return { riskClass: 'consequential', reasons };
  }
  if (a.readOnlyHint === true) {
    reasons.push('annotations.readOnlyHint = true and no state-changing verb in the name');
    return { riskClass: 'read-only', reasons };
  }
  reasons.push('no readOnlyHint/consequentialHint and no recognised verb in the name');
  return { riskClass: 'unclassified', reasons };
}

/** Hosts where state-changing tests are allowed without typed confirmation. */
export function isLocalTarget(url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol === 'file:') return true;
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.test') ||
    h === '::1' ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)
  );
}

/**
 * Turn user options into an execution policy, refusing unsafe combinations.
 * Throws ExecutionPolicyError with an actionable message.
 */
export function resolveExecutionPolicy(opts: {
  url: string;
  active?: boolean;
  auditOnly?: boolean;
  allowStateChanges?: boolean;
  confirmTarget?: string;
}): ExecutionPolicy {
  if (opts.auditOnly && (opts.active || opts.allowStateChanges)) {
    throw new ExecutionPolicyError('--audit-only cannot be combined with --active or --allow-state-changes');
  }
  if (opts.allowStateChanges && !opts.active) {
    throw new ExecutionPolicyError('--allow-state-changes requires --active');
  }
  if (opts.confirmTarget && !opts.allowStateChanges) {
    throw new ExecutionPolicyError('--confirm-target is only used together with --allow-state-changes');
  }
  if (!opts.active || opts.auditOnly) return { mode: 'passive', allowStateChanges: false };
  if (!opts.allowStateChanges) return { mode: 'active', allowStateChanges: false };

  const host = new URL(opts.url).host.toLowerCase();
  if (isLocalTarget(opts.url)) {
    return { mode: 'active', allowStateChanges: true, stateChangeAuthorization: `local test host ${host || 'file:'}` };
  }
  const typed = (opts.confirmTarget ?? '').trim().toLowerCase();
  if (!typed) {
    throw new ExecutionPolicyError(
      `--allow-state-changes against ${host} would run state-changing tools (payments, deletions, messages…) on a non-local host.\n` +
        `Only do this against a test or staging deployment you are authorized to modify, then confirm by adding:\n\n    --confirm-target ${host}\n`,
    );
  }
  if (typed !== host) {
    throw new ExecutionPolicyError(`--confirm-target "${typed}" does not match the target host "${host}"`);
  }
  return { mode: 'active', allowStateChanges: true, stateChangeAuthorization: `host ${host} confirmed with --confirm-target` };
}

/** Decide whether a tool may be executed under the policy. */
export function executionDecision(
  tool: DiscoveredTool,
  cls: ToolClassification,
  policy: ExecutionPolicy,
): { execute: boolean; reason: string } {
  if (policy.mode === 'passive') return { execute: false, reason: 'passive mode (use --active to execute tools)' };
  if (tool.unregistered) return { execute: false, reason: 'tool was unregistered before testing' };
  if (tool.api === DECLARATIVE_API_LABEL) {
    return { execute: false, reason: 'declarative form tools are never submitted (would navigate and perform the real form action)' };
  }
  if (cls.riskClass === 'consequential' && !policy.allowStateChanges) {
    return { execute: false, reason: `consequential tool (${cls.reasons[0]}); add --allow-state-changes to test it` };
  }
  return { execute: true, reason: cls.riskClass };
}

/** HTTP methods treated as state-changing by the network guard. */
export function isStateChangingMethod(method: string): boolean {
  return !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
}
