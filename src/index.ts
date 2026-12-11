/**
 * webmcp-fuzz programmatic API.
 *
 *   import { scan, formatReport } from 'webmcp-fuzz';
 *   const result = await scan({ url: 'https://app.example.com' }); // passive by default
 *   console.log(formatReport(result, 'table'));
 */
export { scan, scannerVersion, BrowserNotInstalledError } from './scanner';
export { getHookScript, webmcpHookMain } from './hooks/webmcp-hook';
export { scanDeclarativeForms, DECLARATIVE_SCAN_CONFIG } from './hooks/declarative-scan';
export * as specConstants from './config/spec-constants';
export { RULES, makeFinding, FindingSet } from './fuzzer/rules';
export { generateFuzzCases, sampleObject } from './fuzzer/payloads';
export {
  runStaticChecks,
  checkHeaders,
  checkPromptInjection,
  checkMutation,
  checkSchema,
  checkDeclarative,
  checkClobbering,
  isLegacyTool,
  declaresConsequential,
} from './fuzzer/static-checks';
export { hardenSchema, defaultSnippet } from './fuzzer/remediation';
export { DynamicFuzzer } from './fuzzer/dynamic';
export { loadBaseline, applyBaseline, findingKey, BaselineError } from './baseline';
export { formatReport, formatTable, formatJson, formatSarif, formatHtml, formatMarkdown, toSarif, REPORT_FORMATS } from './reporters';
export { classifyTool, resolveExecutionPolicy, executionDecision, isLocalTarget, isStateChangingMethod, ExecutionPolicyError } from './safety/policy';
export type { ExecutionPolicy } from './safety/policy';
export { finalizeFinding, findingId } from './evidence';
export { GuardedSession, launchBrowser } from './session';
export { buildGraph, generateChains, fieldMatchesParam, resolveInput, leafPaths, makeCanary } from './chains/graph';
export { runChains, runChainAnalysis, observeTools } from './chains/engine';
export { replayChains, validateTrace, ChainReplayError } from './chains/replay';
export { runAuthz, harvestIds, foreignMarker } from './authz/identities';
export { diffInventory, toolsFromReport } from './inventory';
export { loadConfig, parseConfig, expandEnv, ConfigError } from './config/file';
export type { ConfigFile } from './config/file';
export { generateMutationCases, prng, MUTATION_KINDS } from './fuzzer/payloads';
export { surfaceModel, surfaceSvg } from './reporters/surface';
export { surfaceMermaid } from './reporters/markdown';
export type { ReportFormat } from './reporters';
export * from './types';
