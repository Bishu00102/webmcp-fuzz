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

describe('full scan of the vulnerable fixture (CLI, --format json)', () => {
  let report;
  let run;

  before(async () => {
    const out = path.join(tmp, 'report.json');
    run = await runCli([`${server.url}/vulnerable`, '--format', 'json', '--output', out, '--quiet', '--no-color']);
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
    assert.match(run.stdout, /Discovered tools \(7\)/);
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

  test('class 3 — transferFunds lacks destructiveHint and user confirmation', () => {
    const ids = ruleIds(findingsFor(report, 'transferFunds'));
    assert.ok(ids.has('WMCP-AUTH-001'), 'missing destructiveHint not reported');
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
    assert.match(anno, /destructiveHint: true/);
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
      `${server.url}/vulnerable`, '--format', 'sarif', '--output', out, '--html-output', htmlOut, '--quiet', '--no-color',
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
    assert.match(html, /destructiveHint: true/);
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
    const report = await scan({ url: `${server.url}/safe`, timeout: 15000 });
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
