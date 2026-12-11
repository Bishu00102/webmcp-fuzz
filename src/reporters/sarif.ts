import { createHash } from 'node:crypto';
import { defaultSnippet } from '../fuzzer/remediation';
import { RULES } from '../fuzzer/rules';
import type { Finding, ScanResult, Severity } from '../types';

const INFO_URI = 'https://github.com/Bishu00102/webmcp-fuzz';

/** SARIF `level` for each severity. */
const LEVEL: Record<Severity, 'error' | 'warning' | 'note' | 'none'> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
  INFO: 'none',
};

/** GitHub code scanning `security-severity` (CVSS-like 0.0–10.0). */
const SECURITY_SEVERITY: Record<Severity, string> = {
  CRITICAL: '9.5',
  HIGH: '8.0',
  MEDIUM: '5.5',
  LOW: '3.0',
  INFO: '0.0',
};

/** SARIF/CodeQL `precision` from the rule's default confidence. */
const PRECISION: Record<string, string> = { confirmed: 'very-high', firm: 'high', tentative: 'medium' };

function fingerprint(f: Finding, target: string): string {
  return createHash('sha256')
    .update([f.ruleId, f.tool ?? '', f.parameter ?? '', new URL(target).origin + new URL(target).pathname].join('|'))
    .digest('hex');
}

function toolApi(result: ScanResult, name: string): string {
  return result.tools.find((t) => t.name === name)?.api ?? 'modelContext';
}

/** Build a SARIF 2.1.0 log suitable for `github/codeql-action/upload-sarif`. */
export function toSarif(result: ScanResult, opts: { artifactUri?: string } = {}): Record<string, unknown> {
  const ruleIds = Object.keys(RULES);
  const rules = ruleIds.map((id) => {
    const r = RULES[id];
    const snippet = defaultSnippet(id);
    return {
      id,
      name: r.title.replace(/[^A-Za-z0-9]+(.)?/g, (_m, c: string | undefined) => (c ? c.toUpperCase() : '')).replace(/^./, (c) => c.toUpperCase()),
      shortDescription: { text: r.title },
      fullDescription: { text: r.description },
      help: {
        text: `${r.description}\n\nRemediation: ${r.remediation}`,
        markdown: `${r.description}\n\n**Remediation:** ${r.remediation}${snippet ? `\n\n\`\`\`\n${snippet}\n\`\`\`` : ''}`,
      },
      helpUri: `${INFO_URI}#rules`,
      defaultConfiguration: { level: LEVEL[r.severity] },
      properties: {
        tags: ['security', 'webmcp', r.category, ...(r.cwe ? [`external/cwe/${r.cwe.toLowerCase()}`] : [])],
        'security-severity': SECURITY_SEVERITY[r.severity],
        precision: PRECISION[r.confidence],
        'problem.severity': LEVEL[r.severity] === 'none' ? 'recommendation' : LEVEL[r.severity],
      },
    };
  });

  // Code scanning needs a physical location; we point at the scanned URL (or a
  // repo file supplied by the caller, e.g. the page's source file).
  const uri = opts.artifactUri ?? result.target;

  const results = result.findings.map((f) => {
    const msg = [
      `${f.title}${f.tool ? ` in WebMCP tool "${f.tool}"` : ''}${f.parameter ? ` (parameter: ${f.parameter})` : ''}.`,
      `Confidence: ${f.confidence ?? 'n/a'} (${f.evidenceType ?? 'n/a'}).`,
      f.evidence ? `Evidence: ${f.evidence}` : '',
      f.expected ? `Expected: ${f.expected}` : '',
      f.payload ? `Reproduce with input: ${f.payload}` : '',
      `Remediation: ${f.remediation}`,
      f.remediationSnippet ? `Example fix:\n${f.remediationSnippet}` : '',
    ]
      .filter(Boolean)
      .join('\n');
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIds.indexOf(f.ruleId),
      level: LEVEL[f.severity],
      message: { text: msg },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: 1 },
          },
          logicalLocations: f.tool
            ? [{ name: f.tool, fullyQualifiedName: `${toolApi(result, f.tool)}.${f.tool}${f.parameter ? '.' + f.parameter : ''}`, kind: 'function' }]
            : undefined,
        },
      ],
      partialFingerprints: { 'webmcpFuzz/v1': fingerprint(f, result.target) },
      properties: {
        findingId: f.id,
        confidence: f.confidence,
        evidenceType: f.evidenceType,
        reproduction: f.reproduction,
        regressionTest: f.regressionTest,
        severity: f.severity,
        'security-severity': SECURITY_SEVERITY[f.severity],
        category: f.category,
        tool: f.tool,
        parameter: f.parameter,
        payload: f.payload,
        remediationSnippet: f.remediationSnippet,
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'webmcp-fuzz',
            semanticVersion: result.scanner.version,
            version: result.scanner.version,
            informationUri: INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            startTimeUtc: result.startedAt,
            endTimeUtc: result.finishedAt,
          },
        ],
        artifacts: [{ location: { uri } }],
        results,
        properties: {
          target: result.target,
          auditOnly: result.auditOnly,
          executionMode: result.execution?.mode,
          allowStateChanges: result.execution?.allowStateChanges,
          skippedTools: result.execution?.skippedTools,
          toolsDiscovered: result.tools.map((t) => t.name),
          payloadsExecuted: result.stats.payloadsExecuted,
          seed: result.seed,
          chains: result.chains
            ? { generated: result.chains.generated, executed: result.chains.runs.filter((r) => r.status === 'executed').length, withFindings: result.chains.runs.filter((r) => r.findings.length).map((r) => r.spec.id) }
            : undefined,
          authz: result.authz
            ? { identities: result.authz.identities.map((i) => i.name), anonymous: result.authz.anonymous, calls: result.authz.tests.length, warnings: result.authz.warnings }
            : undefined,
          inventoryDiff: result.inventoryDiff,
        },
      },
    ],
  };
}

export function formatSarif(result: ScanResult, opts: { artifactUri?: string } = {}): string {
  return JSON.stringify(toSarif(result, opts), null, 2);
}
