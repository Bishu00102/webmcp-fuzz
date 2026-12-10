/**
 * webmcp-fuzz programmatic API.
 *
 *   import { scan, formatReport } from 'webmcp-fuzz';
 *   const result = await scan({ url: 'https://app.example.com', auditOnly: true });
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
} from './fuzzer/static-checks';
export { hardenSchema, defaultSnippet } from './fuzzer/remediation';
export { DynamicFuzzer } from './fuzzer/dynamic';
export { loadBaseline, applyBaseline, findingKey, BaselineError } from './baseline';
export { formatReport, formatTable, formatJson, formatSarif, formatHtml, toSarif, REPORT_FORMATS } from './reporters';
export type { ReportFormat } from './reporters';
export * from './types';
