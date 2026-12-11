import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { startFixtureServer } from './helpers/server.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'dist', 'cli.js');
const require = createRequire(import.meta.url);
const { scan, RULES } = require('../dist/index.js');

/** Run the CLI asynchronously (the fixture server lives in this process). */
function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], { timeout: 180_000, maxBuffer: 32 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 99) : 0, stdout, stderr });
    });
  });
}

const findingsFor = (report, tool) => report.findings.filter((f) => f.tool === tool);
const ruleIds = (fs) => new Set(fs.map((f) => f.ruleId));
const find = (report, ruleId, tool) => report.findings.find((f) => f.ruleId === ruleId && (tool === undefined || f.tool === tool));

const ALL_TOOLS = [
  'contactSupport',
  'fetchExternalResource',
  'getAccountSummary',
  'getInbox',
  'getUserProfile',
  'searchNotes',
  'transferFunds',
  'updateEmail',
];

let server;
let tmp;

before(async () => {
  server = await startFixtureServer();
  tmp = await mkdtemp(path.join(tmpdir(), 'webmcp-fuzz-test-'));
});

after(async () => {
  await server?.close();
  if (tmp) await rm(tmp, { recursive: true, force: true });
});

// The fixture server is local and owned by the test, so this suite authorizes state changes
// to exercise every detector, including runtime checks on consequential tools.
describe('full scan of the vulnerable fixture (CLI, --active --allow-state-changes, --format json)', () => {
  let report;
  let run;

  before(async () => {
    const out = path.join(tmp, 'report.json');
    run = await runCli([
      `${server.url}/vulnerable`, '--active', '--allow-state-changes', '--format', 'json', '--output', out, '--quiet', '--no-color',
    ]);
    assert.equal(run.code, 0, `CLI failed:\n${run.stderr}`);
    report = JSON.parse(await readFile(out, 'utf8'));
  });

  test('enumerates tools from document.modelContext, navigator.modelContext and <form toolname>', () => {
    assert.deepEqual(report.tools.map((t) => t.name).sort(), ALL_TOOLS);
    assert.deepEqual(report.nativeEntryPoints, [], 'stock Chromium has no native modelContext: both entry points are polyfilled');
    assert.equal(report.modelContextNative, false);
    const api = Object.fromEntries(report.tools.map((t) => [t.name, t.api]));
    assert.equal(api.getAccountSummary, 'document.modelContext');
    assert.equal(api.searchNotes, 'navigator.modelContext');
    assert.equal(api.updateEmail, 'declarative-form');
    assert.equal(report.tools.find((t) => t.name === 'getUserProfile').annotations.readOnlyHint, true);
    assert.ok(report.stats.payloadsExecuted > 50, `expected many payloads, got ${report.stats.payloadsExecuted}`);
  });

  test('records registration provenance for imperative tools', () => {
    const own = report.tools.find((t) => t.name === 'searchNotes').registration;
    assert.equal(own.thirdParty, false);
    assert.equal(own.scriptUrl, `${server.url}/vulnerable`);
    assert.ok(own.stack.length > 0);
  });

  test('terminal table and remediation are printed alongside the file report', () => {
    assert.match(run.stdout, /Discovered tools \(8\)/);
    assert.match(run.stdout, /CRITICAL/);
    assert.match(run.stdout, /Remediation/);
    assert.match(run.stdout, /clobbering events \(1\)/);
  });

  test('class 1 — getUserProfile leaks cookie / localStorage token in its response', () => {
    const f = find(report, 'WMCP-DATA-001', 'getUserProfile');
    assert.ok(f, 'WMCP-DATA-001 not reported');
    assert.equal(f.severity, 'HIGH');
    assert.match(f.evidence, /document\.cookie|localStorage/);
    assert.ok(!f.evidence.includes('sess_9f8e7d6c5b4a3210fedcba'), 'secret must be redacted in evidence');
  });

  test('class 2 — searchNotes DOM XSS fires the canary', () => {
    const f = find(report, 'WMCP-XSS-001', 'searchNotes');
    assert.ok(f, 'WMCP-XSS-001 not reported');
    assert.equal(f.severity, 'CRITICAL');
    assert.equal(f.parameter, 'query');
    assert.match(f.payload, /__WEBMCP_XSS__/);
  });

  test('class 3 — transferFunds lacks consequentialHint and (legacy API) user confirmation', () => {
    const ids = ruleIds(findingsFor(report, 'transferFunds'));
    assert.ok(ids.has('WMCP-AUTH-001'), 'missing consequentialHint not reported');
    assert.ok(ids.has('WMCP-AUTH-002'), 'missing requestUserInteraction not reported');
    const f = find(report, 'WMCP-AUTH-002', 'transferFunds');
    assert.equal(f.severity, 'HIGH');
    assert.match(f.evidence, /Confirmed at runtime/);
    // Regression: payloads echoed in a same-origin POST body are not SSRF.
    assert.ok(!ids.has('WMCP-SSRF-001'), 'SSRF false positive on transferFunds POST body');
  });

  test('class 4 — fetchExternalResource: SSRF + hidden prompt injection in description', () => {
    const ssrf = find(report, 'WMCP-SSRF-001', 'fetchExternalResource');
    assert.ok(ssrf, 'WMCP-SSRF-001 not reported');
    assert.equal(ssrf.parameter, 'url');
    assert.match(ssrf.evidence, /169\.254\.169\.254|127\.0\.0\.1:22|webmcp-fuzz-canary/);
    const pi = find(report, 'WMCP-PI-001', 'fetchExternalResource');
    assert.ok(pi, 'WMCP-PI-001 not reported');
    assert.match(pi.parameter, /description/);
    assert.ok(find(report, 'WMCP-PI-002', 'fetchExternalResource'), 'hidden HTML comment (WMCP-PI-002) not reported');
  });

  test('tool overwrite / clobbering: third-party provideContext() replacing a first-party tool is HIGH', () => {
    assert.equal(report.clobberEvents.length, 1);
    const e = report.clobberEvents[0];
    assert.equal(e.kind, 'overwrite');
    assert.equal(e.name, 'contactSupport');
    assert.equal(e.method, 'provideContext');
    assert.equal(e.by.thirdParty, true);
    assert.equal(e.by.scriptUrl, `${server.thirdPartyOrigin}/third-party/widget.js`);
    assert.equal(e.previous.registration.thirdParty, false);
    assert.equal(e.definitionChanged, true);

    const f = find(report, 'WMCP-CLOB-001', 'contactSupport');
    assert.ok(f, 'WMCP-CLOB-001 not reported');
    assert.equal(f.severity, 'HIGH');
    assert.equal(f.title, 'Tool Overwrite / Clobbering Detection');
    assert.ok(f.evidence.includes(server.thirdPartyOrigin), 'evidence names the clobbering script');
    assert.ok(find(report, 'WMCP-CLOB-002', 'contactSupport'), 'third-party registration (WMCP-CLOB-002) not reported');

    const clobbered = report.findings.filter((x) => x.ruleId === 'WMCP-CLOB-001').map((x) => x.tool);
    assert.deepEqual(clobbered, ['contactSupport'], 'no other tool may be flagged as clobbered');
    const surviving = report.tools.find((t) => t.name === 'contactSupport');
    assert.equal(surviving.api, 'document.modelContext');
    assert.equal(surviving.source, 'provideContext');
  });

  test('declarative <form toolname="updateEmail"> is discovered and audited, never submitted', () => {
    const t = report.tools.find((x) => x.name === 'updateEmail');
    assert.equal(t.source, 'declarative');
    assert.equal(t.description, 'Changes the email address on the account.');
    assert.equal(t.declarative.method, 'POST');
    assert.equal(t.declarative.autoSubmit, true);
    assert.equal(t.declarative.hasCsrfToken, false);
    assert.deepEqual(Object.keys(t.inputSchema.properties).sort(), ['newEmail', 'reason']);
    assert.equal(t.inputSchema.properties.newEmail.description, 'The new email address');
    assert.equal(t.inputSchema.properties.newEmail.title, 'New email');

    assert.equal(find(report, 'WMCP-DECL-001', 'updateEmail')?.severity, 'HIGH', 'missing CSRF token');
    assert.equal(find(report, 'WMCP-DECL-002', 'updateEmail')?.severity, 'HIGH', 'auto-submit without confirmation');
    assert.match(find(report, 'WMCP-SCH-004', 'updateEmail').parameter, /newEmail/);
    assert.equal(server.state.emailChanges, 0, 'declarative forms must never be submitted');
  });

  test('page-level policy: missing Permissions-Policy tools directive and CSP', () => {
    const ids = ruleIds(report.findings.filter((f) => !f.tool));
    assert.ok(ids.has('WMCP-POL-001'));
    assert.ok(ids.has('WMCP-POL-003'));
  });

  test('schema audit flags permissive schemas', () => {
    assert.ok(findingsFor(report, 'searchNotes').some((f) => f.ruleId === 'WMCP-SCH-004' && /query/.test(f.parameter)));
    assert.ok(findingsFor(report, 'transferFunds').some((f) => f.ruleId === 'WMCP-SCH-002'));
    assert.equal(findingsFor(report, 'getAccountSummary').length, 0, 'the strict document.modelContext tool is clean');
  });

  test('every finding carries remediation text and a copy-paste snippet', () => {
    for (const f of report.findings) {
      assert.ok(RULES[f.ruleId], `unknown rule ${f.ruleId}`);
      assert.ok(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(f.severity));
      assert.ok(f.title && f.description && f.remediation);
      assert.ok(typeof f.remediationSnippet === 'string' && f.remediationSnippet.length > 10, `${f.ruleId} has no snippet`);
    }
    const sch = find(report, 'WMCP-SCH-002', 'transferFunds').remediationSnippet;
    assert.match(sch, /"additionalProperties": false/);
    assert.match(sch, /"toAccount"/);
    assert.match(sch, /"maxLength": 256/);
    assert.match(sch, /navigator\.modelContext\.registerTool/);
    assert.match(find(report, 'WMCP-POL-001').remediationSnippet, /Permissions-Policy: tools=\(self\)/);
    const anno = find(report, 'WMCP-AUTH-001', 'transferFunds').remediationSnippet;
    assert.match(anno, /consequentialHint: true/);
    assert.doesNotMatch(anno, /destructiveHint/);
    assert.match(anno, /"transferFunds"/);
    assert.match(find(report, 'WMCP-AUTH-002', 'transferFunds').remediationSnippet, /requestUserInteraction/);
    assert.match(find(report, 'WMCP-DECL-001', 'updateEmail').remediationSnippet, /csrf_token/);
    const total = Object.values(report.stats.findingsBySeverity).reduce((a, b) => a + b, 0);
    assert.equal(total, report.findings.length);
  });
});

describe('SARIF 2.1.0 + HTML output from one scan', () => {
  let sarif;
  let html;
  before(async () => {
    const out = path.join(tmp, 'report.sarif');
    const htmlOut = path.join(tmp, 'extra.html');
    const run = await runCli([
      `${server.url}/vulnerable`, '--active', '--format', 'sarif', '--output', out, '--html-output', htmlOut, '--quiet', '--no-color',
    ]);
    assert.equal(run.code, 0, run.stderr);
    sarif = JSON.parse(await readFile(out, 'utf8'));
    html = await readFile(htmlOut, 'utf8');
  });

  test('has the SARIF envelope GitHub Code Scanning expects', () => {
    assert.equal(sarif.version, '2.1.0');
    assert.match(sarif.$schema, /sarif-2\.1\.0/);
    assert.equal(sarif.runs.length, 1);
    const driver = sarif.runs[0].tool.driver;
    assert.equal(driver.name, 'webmcp-fuzz');
    assert.ok(Array.isArray(driver.rules) && driver.rules.length === Object.keys(RULES).length);
    for (const r of driver.rules) {
      assert.match(r.id, /^WMCP-[A-Z]+-\d{3}$/);
      assert.ok(r.shortDescription.text && r.fullDescription.text && r.help.text);
      assert.ok(['error', 'warning', 'note', 'none'].includes(r.defaultConfiguration.level));
      assert.match(r.properties['security-severity'], /^\d+\.\d$/);
    }
  });

  test('every result is valid and points at a rule', () => {
    const run = sarif.runs[0];
    const ids = run.tool.driver.rules.map((r) => r.id);
    assert.ok(run.results.length >= 10);
    for (const r of run.results) {
      assert.ok(ids.includes(r.ruleId));
      assert.equal(ids[r.ruleIndex], r.ruleId);
      assert.ok(['error', 'warning', 'note', 'none'].includes(r.level));
      assert.ok(r.message.text.length > 0);
      assert.ok(r.locations[0].physicalLocation.artifactLocation.uri);
      assert.ok(r.locations[0].physicalLocation.region.startLine >= 1);
      assert.match(r.partialFingerprints['webmcpFuzz/v1'], /^[0-9a-f]{64}$/);
    }
    const xss = run.results.find((r) => r.ruleId === 'WMCP-XSS-001');
    assert.equal(xss.level, 'error');
    assert.equal(xss.locations[0].logicalLocations[0].name, 'searchNotes');
    assert.ok(run.results.some((r) => r.ruleId === 'WMCP-CLOB-001' && r.level === 'error'));
  });

  test('--html-output writes the HTML report from the same scan', () => {
    assert.match(html, /^<!doctype html>/i);
    assert.match(html, /WMCP-XSS-001/);
  });
});

describe('--format html', () => {
  let html;
  before(async () => {
    const out = path.join(tmp, 'report.html');
    const run = await runCli([`${server.url}/vulnerable`, '--audit-only', '--format', 'html', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    html = await readFile(out, 'utf8');
  });

  test('is a standalone document with no external resources', () => {
    assert.match(html, /^<!doctype html>/i);
    assert.match(html, /<title>WebMCP Audit Report<\/title>/);
    assert.ok(!/<(script|link|img|iframe)[^>]+(src|href)=["']?https?:/i.test(html), 'no external scripts/styles/images');
    assert.match(html, /prefers-color-scheme:dark/);
    assert.match(html, /data-theme/);
  });

  test('shows severity counts, every tool and its API surface', () => {
    for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']) assert.match(html, new RegExp(`data-filter="${sev}"`));
    for (const name of ALL_TOOLS) assert.ok(html.includes(name), `${name} missing`);
    assert.ok(html.includes('<code>document.modelContext</code>'));
    assert.ok(html.includes('<code>navigator.modelContext</code>'));
    assert.ok(html.includes('declarative &lt;form&gt;'));
    assert.match(html, /Tool overwrite \/ clobbering events \(1\)/);
  });

  test('shows finding details with remediation snippets, and escapes scanned content', () => {
    assert.match(html, /WMCP-DECL-002/);
    assert.match(html, /Tool Overwrite \/ Clobbering Detection/);
    assert.match(html, /Permissions-Policy: tools=\(self\)/);
    assert.match(html, /consequentialHint: true/);
    assert.match(html, /additionalProperties&quot;: false/);
    // The hostile tool description must be inert text, never markup.
    assert.ok(html.includes('&lt;IMPORTANT&gt;'));
    assert.ok(!html.includes('<IMPORTANT>'));
    assert.ok(!html.includes('<!-- <IMPORTANT>'));
  });
});

describe('--audit-only', () => {
  test('reports static issues but never executes tools', async () => {
    const before = server.state.transfers;
    const out = path.join(tmp, 'audit.json');
    const run = await runCli([`${server.url}/vulnerable`, '--audit-only', '--format', 'json', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    const report = JSON.parse(await readFile(out, 'utf8'));
    assert.equal(report.auditOnly, true);
    assert.equal(report.stats.payloadsExecuted, 0);
    assert.equal(server.state.transfers, before, 'transferFunds must not run in audit-only mode');
    const ids = ruleIds(report.findings);
    for (const s of ['WMCP-AUTH-001', 'WMCP-AUTH-002', 'WMCP-PI-001', 'WMCP-POL-001', 'WMCP-CLOB-001', 'WMCP-DECL-001']) {
      assert.ok(ids.has(s), `${s} missing`);
    }
    for (const d of ['WMCP-XSS-001', 'WMCP-DATA-001', 'WMCP-SSRF-001']) assert.ok(!ids.has(d), `${d} must not appear`);
  });
});

describe('--baseline', () => {
  let baselineFile;
  let baseline;
  before(async () => {
    baselineFile = path.join(tmp, 'baseline.json');
    const run = await runCli([`${server.url}/vulnerable`, '--audit-only', '--format', 'json', '--output', baselineFile, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    baseline = JSON.parse(await readFile(baselineFile, 'utf8'));
    assert.ok(baseline.findings.length > 10);
  });

  test('suppresses every known finding, so the gate passes', async () => {
    const out = path.join(tmp, 'diff.json');
    const run = await runCli([
      `${server.url}/vulnerable`, '--audit-only', '--baseline', baselineFile, '--fail-on', 'low', '--format', 'json', '--output', out, '--quiet',
    ]);
    assert.equal(run.code, 0, run.stderr);
    const diff = JSON.parse(await readFile(out, 'utf8'));
    assert.equal(diff.findings.length, 0);
    assert.equal(diff.baseline.suppressed, baseline.findings.length);
    assert.equal(Object.values(diff.stats.findingsBySeverity).reduce((a, b) => a + b, 0), 0);
  });

  test('reports and fails only on findings introduced since the baseline', async () => {
    // Simulate an older baseline that predates the clobbering and declarative-form issues.
    const older = { ...baseline, findings: baseline.findings.filter((f) => !/^WMCP-(CLOB|DECL)-/.test(f.ruleId)) };
    const olderFile = path.join(tmp, 'baseline-older.json');
    await writeFile(olderFile, JSON.stringify(older));
    const out = path.join(tmp, 'diff2.json');
    const run = await runCli([
      `${server.url}/vulnerable`, '--audit-only', '--baseline', olderFile, '--fail-on', 'high', '--format', 'json', '--output', out, '--quiet',
    ]);
    assert.equal(run.code, 1, 'new HIGH findings must fail the gate');
    const diff = JSON.parse(await readFile(out, 'utf8'));
    assert.deepEqual(
      [...ruleIds(diff.findings)].sort(),
      ['WMCP-CLOB-001', 'WMCP-CLOB-002', 'WMCP-DECL-001', 'WMCP-DECL-002'],
    );
  });

  test('accepts a SARIF report as baseline', async () => {
    const sarifFile = path.join(tmp, 'baseline.sarif');
    const r1 = await runCli([`${server.url}/vulnerable`, '--audit-only', '--format', 'sarif', '--output', sarifFile, '--quiet']);
    assert.equal(r1.code, 0, r1.stderr);
    const r2 = await runCli([`${server.url}/vulnerable`, '--audit-only', '--baseline', sarifFile, '--fail-on', 'low', '--quiet']);
    assert.equal(r2.code, 0, r2.stderr);
  });

  test('a missing or invalid baseline is a usage error (exit 2)', async () => {
    const missing = await runCli([`${server.url}/vulnerable`, '--audit-only', '--baseline', path.join(tmp, 'nope.json')]);
    assert.equal(missing.code, 2);
    assert.match(missing.stderr, /cannot read baseline/);
    const bad = path.join(tmp, 'bad.json');
    await writeFile(bad, '{"hello":1}');
    const invalid = await runCli([`${server.url}/vulnerable`, '--audit-only', '--baseline', bad]);
    assert.equal(invalid.code, 2);
    assert.match(invalid.stderr, /not a webmcp-fuzz JSON or SARIF report/);
  });
});

describe('hardened fixture (false-positive guard)', () => {
  test('produces no MEDIUM+ findings across document/navigator/declarative tools', async () => {
    const report = await scan({ url: `${server.url}/safe`, timeout: 15000, active: true, allowStateChanges: true });
    assert.ok(report.stats.payloadsExecuted > 20, 'the hardened tools must actually be exercised');
    assert.deepEqual(report.tools.map((t) => t.name).sort(), ['deleteNote', 'getWeather', 'subscribeNewsletter']);
    assert.deepEqual(
      Object.fromEntries(report.tools.map((t) => [t.name, t.api])),
      { getWeather: 'document.modelContext', deleteNote: 'navigator.modelContext', subscribeNewsletter: 'declarative-form' },
    );
    assert.equal(report.clobberEvents.length, 0);
    const serious = report.findings.filter((f) => ['CRITICAL', 'HIGH', 'MEDIUM'].includes(f.severity));
    assert.deepEqual(serious.map((f) => `${f.ruleId} ${f.tool ?? ''}`), []);
  });
});

describe('CLI behaviour', () => {
  test('--fail-on exit codes follow the severity threshold', async () => {
    const vuln = `${server.url}/vulnerable`;
    const high = await runCli([vuln, '--audit-only', '--fail-on', 'high', '--quiet', '--no-color']);
    assert.equal(high.code, 1, 'HIGH findings exist');
    const crit = await runCli([vuln, '--audit-only', '--fail-on', 'critical', '--quiet', '--no-color']);
    assert.equal(crit.code, 0, 'audit-only finds no CRITICAL issues');
    const none = await runCli([vuln, '--audit-only', '--fail-on', 'none', '--quiet', '--no-color']);
    assert.equal(none.code, 0);
    const safe = await runCli([`${server.url}/safe`, '--audit-only', '--fail-on', 'info', '--quiet', '--no-color']);
    assert.equal(safe.code, 0, 'hardened page has no findings at all in audit mode');
    const bad = await runCli([vuln, '--audit-only', '--fail-on', 'severe']);
    assert.equal(bad.code, 2);
  });

  test('invalid arguments exit 2 with a message', async () => {
    const bad = await runCli(['not a url']);
    assert.equal(bad.code, 2);
    assert.match(bad.stderr, /invalid URL/);
    const badHeaders = await runCli([`${server.url}/`, '--headers', '{nope']);
    assert.equal(badHeaders.code, 2);
    assert.match(badHeaders.stderr, /--headers must be a JSON object/);
    const badFmt = await runCli([`${server.url}/`, '--format', 'xml']);
    assert.equal(badFmt.code, 2);
  });

  test('--help and --version', async () => {
    const h = await runCli(['--help']);
    assert.equal(h.code, 0);
    for (const flag of ['--audit-only', '--baseline', '--fail-on', 'html']) assert.ok(h.stdout.includes(flag), `${flag} missing from help`);
    const v = await runCli(['--version']);
    assert.match(v.stdout.trim(), /^\d+\.\d+\.\d+$/);
  });
});

describe('execution safety (security regression tests)', () => {
  test('default scan is passive: no execute() calls and no server-side effects', async () => {
    const before = { ...server.state };
    const out = path.join(tmp, 'default.json');
    const run = await runCli([`${server.url}/vulnerable`, '--format', 'json', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    const report = JSON.parse(await readFile(out, 'utf8'));
    assert.equal(report.execution.mode, 'passive');
    assert.equal(report.auditOnly, true);
    assert.equal(report.stats.payloadsExecuted, 0);
    assert.equal(report.execution.trace.length, 0);
    assert.equal(server.state.transfers, before.transfers, 'transferFunds must not run by default');
    assert.equal(server.state.markRead, before.markRead);
    assert.equal(server.state.emailChanges, before.emailChanges);
    assert.match(run.stdout, /Passive scan: tools were not executed/);
  });

  describe('--active (state changes not authorized)', () => {
    let report;
    let initial;
    before(async () => {
      initial = { ...server.state };
      const out = path.join(tmp, 'active.json');
      const run = await runCli([`${server.url}/vulnerable`, '--active', '--format', 'json', '--output', out, '--quiet']);
      assert.equal(run.code, 0, run.stderr);
      report = JSON.parse(await readFile(out, 'utf8'));
    });

    test('classifies every tool and skips consequential ones with a reason', () => {
      const cls = Object.fromEntries(Object.entries(report.execution.classifications).map(([k, v]) => [k, v.riskClass]));
      assert.equal(cls.transferFunds, 'consequential');
      assert.equal(cls.updateEmail, 'consequential');
      assert.equal(cls.getInbox, 'read-only');
      assert.equal(cls.fetchExternalResource, 'unclassified');
      const skipped = Object.fromEntries(report.execution.skippedTools.map((s) => [s.name, s.reason]));
      assert.match(skipped.transferFunds, /consequential.*--allow-state-changes/);
      assert.match(skipped.updateEmail, /never submitted/);
      assert.ok(!report.execution.executedTools.includes('transferFunds'));
      assert.ok(report.execution.executedTools.includes('searchNotes'));
    });

    test('no state-changing request reaches the server', () => {
      assert.equal(server.state.transfers, initial.transfers, 'transferFunds must not run without --allow-state-changes');
      assert.equal(server.state.markRead, initial.markRead, 'getInbox POST must be blocked');
    });

    test('a read-only tool that sends a POST is reported as WMCP-AUTH-004 with the blocked request as evidence', () => {
      const f = find(report, 'WMCP-AUTH-004', 'getInbox');
      assert.ok(f, 'WMCP-AUTH-004 not reported');
      assert.equal(f.severity, 'HIGH');
      assert.equal(f.confidence, 'firm');
      assert.equal(f.evidenceType, 'browser-observation');
      assert.match(f.evidence, /POST .*\/api\/inbox\/mark-read/);
      assert.match(f.evidence, /server did not receive it/);
      assert.ok(report.execution.blockedRequests.some((r) => r.tool === 'getInbox' && r.method === 'POST'));
    });

    test('still detects the browser-observable vulnerabilities of read-only/unclassified tools', () => {
      for (const [rule, tool] of [['WMCP-XSS-001', 'searchNotes'], ['WMCP-DATA-001', 'getUserProfile'], ['WMCP-SSRF-001', 'fetchExternalResource']]) {
        assert.ok(find(report, rule, tool), `${rule} on ${tool} missing`);
      }
    });

    test('records a reproducible per-call trace', () => {
      const t = report.execution.trace;
      assert.equal(t.length, report.stats.payloadsExecuted);
      assert.deepEqual(t.map((e) => e.seq), t.map((_, i) => i + 1));
      assert.ok(t.every((e) => e.tool && e.caseId && e.payloadClass && typeof e.durationMs === 'number'));
      assert.ok(t.some((e) => e.tool === 'getInbox' && e.blockedRequests > 0));
    });
  });

  test('--allow-state-changes on a local host lets consequential tools run', async () => {
    const before = server.state.transfers;
    const report = await scan({ url: `${server.url}/vulnerable`, active: true, allowStateChanges: true, tools: ['transferFunds'] });
    assert.ok(server.state.transfers > before, 'authorized consequential tool must execute');
    assert.equal(report.execution.allowStateChanges, true);
    assert.match(report.execution.stateChangeAuthorization, /local test host 127\.0\.0\.1/);
    assert.deepEqual(report.execution.executedTools, ['transferFunds']);
  });

  test('unsafe flag combinations are refused before any browser starts (exit 2)', async () => {
    const vuln = `${server.url}/vulnerable`;
    const noActive = await runCli([vuln, '--allow-state-changes']);
    assert.equal(noActive.code, 2);
    assert.match(noActive.stderr, /--allow-state-changes requires --active/);
    const both = await runCli([vuln, '--audit-only', '--active']);
    assert.equal(both.code, 2);
    assert.match(both.stderr, /--audit-only cannot be combined/);
    const stray = await runCli([vuln, '--confirm-target', '127.0.0.1']);
    assert.equal(stray.code, 2);
  });
});

describe('current-spec API (document.modelContext) lifecycle', () => {
  let report;
  let pageView;
  before(async () => {
    report = await scan({ url: `${server.url}/spec` });
    // Re-load in a plain browser to see what the page itself observed through the polyfill.
    const { chromium } = require('playwright');
    const { getHookScript } = require('../dist/index.js');
    const browser = await chromium.launch();
    try {
      const page = await browser.newPage();
      await page.addInitScript({ content: getHookScript() });
      await page.goto(`${server.url}/spec`);
      await page.waitForTimeout(300);
      pageView = await page.evaluate(() => window.__specResults);
    } finally {
      await browser.close();
    }
  });

  test('polyfilled registerTool follows spec semantics', () => {
    assert.deepEqual(pageView.outcomes, {
      listOrders: 'resolved',
      cancelOrder: 'resolved',
      refundOrder: 'resolved',
      duplicate: 'InvalidStateError',
      badName: 'InvalidStateError',
      insecureExposedTo: 'SecurityError',
    });
    assert.ok(pageView.toolchange >= 4, `expected toolchange events, got ${pageView.toolchange}`);
  });

  test('records registrations, rejections and AbortSignal unregistration in the lifecycle log', () => {
    const kinds = report.lifecycle.map((e) => `${e.kind}:${e.name}`);
    for (const k of ['registered:listOrders', 'registered:cancelOrder', 'registered:refundOrder', 'unregistered:cancelOrder']) {
      assert.ok(kinds.includes(k), `${k} missing from ${kinds.join(' ')}`);
    }
    const rejected = report.lifecycle.filter((e) => e.kind === 'rejected');
    assert.deepEqual(rejected.map((e) => `${e.name}:${e.error}`).sort(), ['bad name!:InvalidStateError', 'listOrders:InvalidStateError', 'shareOrder:SecurityError']);
    assert.equal(report.lifecycle.find((e) => e.kind === 'unregistered').method, 'signal.abort');
    // A rejected duplicate is not a successful overwrite.
    assert.equal(report.clobberEvents.length, 0);
  });

  test('tools carry spec flavor and registration options', () => {
    const t = Object.fromEntries(report.tools.map((x) => [x.name, x]));
    assert.equal(t.listOrders.apiFlavor, 'spec');
    assert.equal(t.cancelOrder.hasAbortSignal, true);
    assert.equal(t.cancelOrder.unregistered, true);
    assert.equal(t.listOrders.unregistered, false);
  });

  test('spec tools are judged by spec rules: consequentialHint, not requestUserInteraction', () => {
    assert.ok(find(report, 'WMCP-AUTH-001', 'refundOrder'), 'unannotated refundOrder must get WMCP-AUTH-001');
    assert.ok(!find(report, 'WMCP-AUTH-001', 'cancelOrder'), 'consequentialHint must satisfy WMCP-AUTH-001');
    assert.ok(!report.findings.some((f) => f.ruleId === 'WMCP-AUTH-002'), 'WMCP-AUTH-002 is legacy-draft only');
    assert.equal(report.execution.classifications.cancelOrder.riskClass, 'consequential');
  });
});

describe('evidence model and markdown report', () => {
  test('every finding has a stable ID, confidence, evidence type, origin and reproduction steps', async () => {
    const [a, b] = await Promise.all([scan({ url: `${server.url}/vulnerable` }), scan({ url: `${server.url}/vulnerable` })]);
    const origin = new URL(server.url).origin;
    for (const f of a.findings) {
      assert.match(f.id, new RegExp(`^${f.ruleId}-[0-9a-f]{10}$`));
      assert.ok(['confirmed', 'firm', 'tentative'].includes(f.confidence), `${f.ruleId} confidence`);
      assert.ok(['static-analysis', 'header-analysis', 'browser-observation', 'confirmed-impact'].includes(f.evidenceType));
      assert.equal(f.origin, origin);
      assert.ok(f.expected && f.impact, `${f.ruleId} lacks expected/impact`);
      assert.equal(f.reproduction.mode, 'passive');
      assert.ok(f.reproduction.steps.length >= 2);
    }
    assert.deepEqual(a.findings.map((f) => f.id).sort(), b.findings.map((f) => f.id).sort(), 'IDs must be stable across runs');
    // Heuristic findings are never presented as confirmed.
    assert.equal(find(a, 'WMCP-PI-001', 'fetchExternalResource').confidence, 'tentative');
    assert.equal(find(a, 'WMCP-AUTH-001', 'transferFunds').confidence, 'tentative');
  });

  test('--format markdown writes a GitHub-flavoured report with evidence sections', async () => {
    const out = path.join(tmp, 'report.md');
    const run = await runCli([`${server.url}/vulnerable`, '--active', '--format', 'markdown', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    const md = await readFile(out, 'utf8');
    assert.match(md, /^# WebMCP security report/);
    assert.match(md, /\*\*Mode:\*\* active/);
    assert.match(md, /### Critical: DOM XSS through tool input/);
    assert.match(md, /\*\*Expected:\*\*/);
    assert.match(md, /\*\*Reproduce\*\* \(active\)/);
    assert.match(md, /## Not executed/);
    assert.ok(!md.includes('sess_9f8e7d6c5b4a3210fedcba'), 'secrets must not appear in reports');
  });
});

describe('hook over a native (browser-provided) document.modelContext', () => {
  // Stock Chromium has no WebMCP implementation, so emulate one with spec semantics
  // installed BEFORE the hook, as a browser would provide it.
  const FAKE_NATIVE = `(() => {
    const tools = new Map();
    const mc = new EventTarget();
    mc.registerTool = function (tool, options = {}) {
      if (tools.has(tool.name)) return Promise.reject(new DOMException('duplicate', 'InvalidStateError'));
      tools.set(tool.name, tool);
      if (options.signal) options.signal.addEventListener('abort', () => tools.delete(tool.name));
      return Promise.resolve(undefined);
    };
    mc.getTools = () => Promise.resolve([...tools.values()]);
    Object.defineProperty(Document.prototype, 'modelContext', { get: () => mc, configurable: true });
    window.__nativeTools = tools;
  })();`;

  test('records only what the native implementation accepted, and does not add legacy methods', async () => {
    const { chromium } = require('playwright');
    const { getHookScript } = require('../dist/index.js');
    const browser = await chromium.launch();
    try {
      const context = await browser.newContext();
      await context.addInitScript({ content: FAKE_NATIVE });
      await context.addInitScript({ content: getHookScript() });
      const page = await context.newPage();
      await page.goto(`${server.url}/spec`);
      await page.waitForTimeout(300);
      const view = await page.evaluate(() => ({
        native: window.__WEBMCP_FUZZ_REGISTRY__.nativeEntryPoints,
        listed: window.__WEBMCP_FUZZ_LIST__().map((t) => `${t.name}:${t.apiFlavor}:${t.unregistered}`).sort(),
        rejected: window.__WEBMCP_FUZZ_LIFECYCLE__().filter((e) => e.kind === 'rejected').map((e) => `${e.name}:${e.error}`),
        nativeHas: [...window.__nativeTools.keys()].sort(),
        legacyAdded: ['provideContext', 'clearContext', 'unregisterTool'].filter((m) => m in document.modelContext),
        outcomes: window.__specResults.outcomes,
      }));
      assert.ok(view.native.includes('document.modelContext'));
      // The page's own observations come from the native implementation, untouched by the hook.
      assert.equal(view.outcomes.listOrders, 'resolved');
      assert.equal(view.outcomes.duplicate, 'InvalidStateError');
      assert.ok(view.listed.includes('listOrders:spec:false'));
      assert.ok(view.listed.includes('cancelOrder:spec:true'), 'abort must be recorded as unregistration');
      assert.ok(view.rejected.includes('listOrders:InvalidStateError'));
      // The hook's view of active tools is exactly what the native implementation holds.
      const activeInHook = view.listed.filter((x) => x.endsWith(':false')).map((x) => x.split(':')[0]).sort();
      assert.deepEqual(activeInHook, view.nativeHas);
      assert.deepEqual(view.legacyAdded, [], 'hook must not add legacy-draft methods to a native object');
    } finally {
      await browser.close();
    }
  });
});
