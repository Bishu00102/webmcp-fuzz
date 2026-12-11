// Integration tests for attack chains, identity-based authorization testing,
// frames, inventory comparison, seeded mutation and the config file.
// Everything runs against the local fixture server; no external host is contacted.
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
const { scan } = require('../dist/index.js');

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI, ...args], { timeout: 240_000, maxBuffer: 32 * 1024 * 1024, env: { ...process.env, ...env } }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 99) : 0, stdout, stderr });
    });
  });
}
const find = (report, ruleId, tool) => report.findings.find((f) => f.ruleId === ruleId && (tool === undefined || f.tool === tool));

const ALICE_SID = 'sess-alice-7f3a9c21d4';
const BOB_SID = 'sess-bob-4d2e8b90c1';

let server;
let tmp;
before(async () => {
  server = await startFixtureServer();
  tmp = await mkdtemp(path.join(tmpdir(), 'webmcp-fuzz-adv-'));
});
after(async () => {
  await server?.close();
  if (tmp) await rm(tmp, { recursive: true, force: true });
});

describe('attack chains (--chains)', () => {
  let report;
  let trace;
  let tracePath;
  before(async () => {
    const out = path.join(tmp, 'chains.json');
    tracePath = path.join(tmp, 'chains-trace.json');
    const run = await runCli([
      `${server.url}/chains`, '--active', '--allow-state-changes', '--chains', '--mutations', '0',
      '--trace-output', tracePath, '--format', 'json', '--output', out, '--quiet',
    ]);
    assert.equal(run.code, 0, run.stderr);
    report = JSON.parse(await readFile(out, 'utf8'));
    trace = JSON.parse(await readFile(tracePath, 'utf8'));
    assert.match(run.stdout, /Attack chains \(\d+ generated/);
  });

  test('builds a data-flow graph from outputSchema and observed results', () => {
    const e = report.chains.graph.edges;
    assert.ok(e.some((x) => x.from === 'saveNote' && x.to === 'previewNote' && x.field === 'id' && x.param === 'id'));
    assert.ok(report.chains.graph.tags.getSessionInfo.includes('returns-secret'));
    assert.ok(report.chains.graph.tags.translateText.includes('external-network'));
  });

  test('stored XSS that no single call shows is confirmed as WMCP-CHAIN-001', () => {
    const f = find(report, 'WMCP-CHAIN-001', 'previewNote');
    assert.ok(f, 'CHAIN-001 missing');
    assert.equal(f.severity, 'CRITICAL');
    assert.equal(f.confidence, 'confirmed');
    assert.equal(f.parameter, 'via saveNote');
    assert.equal(f.reproduction.chainId, 'second-order:saveNote>previewNote');
    assert.equal(f.reproduction.mode, 'active+state-changes');
    assert.match(f.regressionTest, /replay .*--chain second-order:saveNote>previewNote --allow-state-changes/);
    // Neither tool alone is reported for XSS.
    assert.ok(!find(report, 'WMCP-XSS-001', 'saveNote') && !find(report, 'WMCP-XSS-001', 'previewNote'));
  });

  test('secret flow to another origin is WMCP-CHAIN-002, with the secret redacted', () => {
    const f = find(report, 'WMCP-CHAIN-002', 'translateText');
    assert.ok(f, 'CHAIN-002 missing');
    assert.equal(f.parameter, 'via getSessionInfo');
    assert.match(f.evidence, /translate\.thirdparty\.test/);
    const json = JSON.stringify(report);
    assert.ok(!json.includes('tok_live_9a8b7c6d5e4f3a2b1c0d'), 'the session token must not appear anywhere in the report');
  });

  test('stored prompt injection returned without untrustedContentHint is WMCP-CHAIN-003 (firm, not confirmed)', () => {
    const f = find(report, 'WMCP-CHAIN-003', 'listNotes');
    assert.ok(f);
    assert.equal(f.confidence, 'firm');
  });

  test('every chain ran in its own context and has a verdict', () => {
    assert.ok(report.chains.runs.length >= 3);
    for (const r of report.chains.runs) {
      assert.equal(r.status, 'executed', `${r.spec.id}: ${r.reason}`);
      assert.ok(r.verdict);
    }
  });

  test('trace file is replayable and replay exits 1 while the chain reproduces', async () => {
    assert.equal(trace.format, 'webmcp-fuzz-chain-trace');
    assert.ok(trace.chains.some((c) => c.id === 'second-order:saveNote>previewNote'));
    const ok = await runCli(['replay', tracePath, '--chain', 'second-order:saveNote>previewNote', '--allow-state-changes', '--quiet']);
    assert.equal(ok.code, 1, ok.stderr);
    assert.match(ok.stdout, /REPRODUCED\s+second-order:saveNote>previewNote\s+WMCP-CHAIN-001/);
  });

  test('replay against the fixed version does not reproduce (exit 0)', async () => {
    const fixed = { ...trace, target: `${server.url}/chains-safe` };
    const p = path.join(tmp, 'fixed-trace.json');
    await writeFile(p, JSON.stringify(fixed));
    const run = await runCli(['replay', p, '--allow-state-changes', '--quiet']);
    assert.equal(run.code, 0, run.stdout + run.stderr);
    assert.match(run.stdout, /None of \d+ chain\(s\) reproduce/);
  });

  test('replay obeys the execution policy: consequential steps need --allow-state-changes', async () => {
    const run = await runCli(['replay', tracePath, '--chain', 'second-order:saveNote>previewNote', '--quiet']);
    assert.equal(run.code, 0);
    assert.match(run.stdout, /SKIPPED[\s\S]*consequential/);
  });

  test('replaying a trace for a non-local host needs --confirm-target, before any browser starts', async () => {
    const p = path.join(tmp, 'remote-trace.json');
    await writeFile(p, JSON.stringify({ ...trace, target: 'https://shop.example.com/app' }));
    const run = await runCli(['replay', p]);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /not a local test host.*--confirm-target shop\.example\.com/);
  });

  test('malformed trace files are rejected (exit 2)', async () => {
    const p = path.join(tmp, 'bad-trace.json');
    await writeFile(p, JSON.stringify({ format: 'webmcp-fuzz-chain-trace', version: 1, target: server.url, chains: [{ id: 'x', kind: 'rm -rf', steps: [] }] }));
    const run = await runCli(['replay', p]);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /malformed/);
  });
});

describe('attack chains: false positives and safety', () => {
  test('hardened twin produces no chain findings', async () => {
    const r = await scan({ url: `${server.url}/chains-safe`, active: true, allowStateChanges: true, chains: true, mutations: 0 });
    assert.deepEqual(r.findings.filter((f) => f.ruleId.startsWith('WMCP-CHAIN-')), []);
    const flagged = r.chains.runs.find((x) => x.spec.id === 'second-order:saveNote>listNotes');
    assert.match(flagged.verdict, /untrustedContentHint/);
  });

  test('without --allow-state-changes, chains through consequential tools are skipped with a reason', async () => {
    const r = await scan({ url: `${server.url}/chains`, active: true, chains: true, mutations: 0 });
    const skipped = r.chains.runs.filter((x) => x.status === 'skipped');
    assert.ok(skipped.length > 0);
    for (const s of skipped) assert.match(s.reason, /saveNote: consequential/);
    assert.ok(!find(r, 'WMCP-CHAIN-001'));
    assert.ok(find(r, 'WMCP-CHAIN-002', 'translateText'), 'read-only/unclassified chains still run');
  });

  test('--chains without --active is refused (exit 2)', async () => {
    const run = await runCli([`${server.url}/chains`, '--chains']);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /--chains requires --active/);
  });
});

describe('authorization testing with controlled identities (config file)', () => {
  let report;
  let cfgPath;
  before(async () => {
    cfgPath = path.join(tmp, 'authz.config.json');
    await writeFile(
      cfgPath,
      JSON.stringify({
        url: `${server.url}/authz`,
        active: true,
        mutations: 0,
        identities: [
          { name: 'alice', cookies: [{ name: 'sid', value: '${ALICE_SID}' }], markers: ['alice@example.test', 'wonderland retreat'] },
          { name: 'bob', cookies: [{ name: 'sid', value: '${BOB_SID}' }], markers: ['bob@example.test', 'scaffolding rental'] },
        ],
      }),
    );
    const out = path.join(tmp, 'authz.json');
    const run = await runCli(['--config', cfgPath, '--format', 'json', '--output', out, '--quiet'], { ALICE_SID, BOB_SID });
    assert.equal(run.code, 0, run.stderr);
    report = JSON.parse(await readFile(out, 'utf8'));
  });

  test('IDOR between identities is confirmed with the other identity\'s marker', () => {
    const asBob = report.findings.find((f) => f.ruleId === 'WMCP-AUTHZ-001' && f.parameter === 'invoiceId as bob');
    assert.ok(asBob, 'bob reading alice\'s invoice not reported');
    assert.equal(asBob.severity, 'HIGH');
    assert.equal(asBob.confidence, 'confirmed');
    assert.match(asBob.evidence, /alice@example\.test.*private to identity "alice"/);
    assert.ok(report.findings.some((f) => f.ruleId === 'WMCP-AUTHZ-001' && f.parameter === 'invoiceId as alice'));
  });

  test('unauthenticated access to private data is CRITICAL', () => {
    const anon = report.findings.find((f) => f.ruleId === 'WMCP-AUTHZ-001' && f.parameter === 'invoiceId as anonymous');
    assert.ok(anon);
    assert.equal(anon.severity, 'CRITICAL');
  });

  test('privileged tools are mapped (WMCP-AUTHZ-002, informational)', () => {
    const f = find(report, 'WMCP-AUTHZ-002', 'countUsers');
    assert.ok(f);
    assert.equal(f.severity, 'INFO');
    assert.match(f.evidence, /Registered for: alice/);
  });

  test('positive control: each identity saw its own markers', () => {
    assert.deepEqual(report.authz.identities.map((i) => [i.name, i.ownMarkersSeen]), [['alice', true], ['bob', true]]);
    assert.deepEqual(report.authz.warnings, []);
  });

  test('credentials never appear in the report', () => {
    const json = JSON.stringify(report);
    assert.ok(!json.includes(ALICE_SID) && !json.includes(BOB_SID));
  });

  test('server-side ownership checks produce no leak (false-positive guard)', async () => {
    const ids = [
      { name: 'alice', cookies: [{ name: 'sid', value: ALICE_SID }], markers: ['alice@example.test', 'wonderland retreat'] },
      { name: 'bob', cookies: [{ name: 'sid', value: BOB_SID }], markers: ['bob@example.test', 'scaffolding rental'] },
    ];
    const r = await scan({ url: `${server.url}/authz-safe`, active: true, identities: ids, mutations: 0 });
    assert.deepEqual(r.findings.filter((f) => f.ruleId === 'WMCP-AUTHZ-001'), []);
    assert.ok(r.authz.tests.length > 0);
  });

  test('identities require --active (exit 2)', async () => {
    const p = path.join(tmp, 'passive-authz.json');
    await writeFile(p, JSON.stringify({ url: `${server.url}/authz`, identities: [{ name: 'a', cookies: [{ name: 'sid', value: 'x' }], markers: ['xxxx'] }] }));
    const run = await runCli(['--config', p]);
    assert.equal(run.code, 2);
    assert.match(run.stderr, /require --active/);
  });
});

describe('config file validation', () => {
  test('unknown keys, missing env vars and bad identities are errors (exit 2)', async () => {
    const cases = [
      [{ url: server.url, allowStateChange: true }, /unknown key "allowStateChange"/],
      [{ url: server.url, headers: { Authorization: 'Bearer ${WMF_TEST_UNSET_VAR}' } }, /WMF_TEST_UNSET_VAR is not set/],
      [{ url: server.url, identities: [{ name: 'x', cookies: [{ name: 'sid', value: 'v' }], markers: [] }] }, /markers must list/],
    ];
    for (const [cfg, re] of cases) {
      const p = path.join(tmp, `bad-${Math.random().toString(36).slice(2)}.json`);
      await writeFile(p, JSON.stringify(cfg));
      const run = await runCli(['--config', p]);
      assert.equal(run.code, 2, JSON.stringify(cfg));
      assert.match(run.stderr, re);
    }
  });

  test('command-line flags override the config file', async () => {
    const p = path.join(tmp, 'override.json');
    await writeFile(p, JSON.stringify({ url: `${server.url}/vulnerable`, active: true, mutations: 0 }));
    const out = path.join(tmp, 'override-out.json');
    const run = await runCli(['--config', p, '--tools', 'searchNotes', '--format', 'json', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    const r = JSON.parse(await readFile(out, 'utf8'));
    assert.equal(r.execution.mode, 'active');
    assert.deepEqual(r.execution.executedTools, ['searchNotes']);
    assert.ok(find(r, 'WMCP-XSS-001', 'searchNotes').reproduction.steps.at(-1).includes(`--config ${p}`));
  });
});

describe('frames and exposedTo (passive)', () => {
  test('tools registered by a cross-origin iframe are discovered and flagged', async () => {
    const r = await scan({ url: `${server.url}/frames` });
    const w = r.tools.find((t) => t.name === 'widgetLookup');
    assert.ok(w, 'iframe tool not discovered');
    assert.equal(w.frame.origin, server.thirdPartyOrigin);
    assert.ok(find(r, 'WMCP-FRAME-001', 'widgetLookup'));
    assert.ok(!find(r, 'WMCP-FRAME-001', 'searchHelp'));
    const e = find(r, 'WMCP-EXPO-001', 'searchHelp');
    assert.match(e.evidence, /partner\.example/);
    assert.equal(r.stats.payloadsExecuted, 0);
  });
});

describe('inventory comparison (--compare)', () => {
  test('reports added, removed and changed tools', async () => {
    const prevPath = path.join(tmp, 'prev.json');
    const base = await runCli([`${server.url}/chains`, '--format', 'json', '--output', prevPath, '--quiet']);
    assert.equal(base.code, 0, base.stderr);
    const prev = JSON.parse(await readFile(prevPath, 'utf8'));
    prev.tools = prev.tools.filter((t) => t.name !== 'translateText');
    prev.tools.find((t) => t.name === 'listNotes').description = 'Old description';
    prev.tools.push({ ...prev.tools[0], name: 'legacyExport' });
    await writeFile(prevPath, JSON.stringify(prev));
    const out = path.join(tmp, 'diff.json');
    const run = await runCli([`${server.url}/chains`, '--compare', prevPath, '--format', 'json', '--output', out, '--quiet']);
    assert.equal(run.code, 0, run.stderr);
    const r = JSON.parse(await readFile(out, 'utf8'));
    assert.deepEqual(r.inventoryDiff.added, ['translateText']);
    assert.deepEqual(r.inventoryDiff.removed, ['legacyExport']);
    assert.deepEqual(r.inventoryDiff.changed, [{ name: 'listNotes', fields: ['description'] }]);
    assert.match(find(r, 'WMCP-INV-001', 'listNotes').evidence, /Old description/);
    assert.ok(find(r, 'WMCP-INV-002', 'translateText'));
    assert.match(run.stdout, /Inventory compared with prev\.json/);
  });
});

describe('seeded mutation', () => {
  test('the same seed gives the same cases and findings; the seed is recorded', async () => {
    const opts = { url: `${server.url}/vulnerable`, active: true, tools: ['searchNotes'], seed: 42, mutations: 8 };
    const [a, b] = [await scan(opts), await scan(opts)];
    assert.equal(a.seed, 42);
    const labels = (r) => r.execution.trace.filter((e) => e.payloadClass === 'mutation').map((e) => e.label);
    assert.equal(labels(a).length, 8);
    assert.deepEqual(labels(a), labels(b));
    assert.ok(labels(a).every((l) => l.startsWith('[seed 42 m')));
    assert.deepEqual(a.findings.map((f) => f.id).sort(), b.findings.map((f) => f.id).sort());
    const c = await scan({ ...opts, seed: 43 });
    assert.notDeepEqual(labels(a), labels(c));
    assert.match(find(a, 'WMCP-XSS-001', 'searchNotes').reproduction.steps.at(-1), /--seed 42/);
  });
});

describe('attack-surface view in reports', () => {
  test('HTML has an escaped SVG surface with trust boundaries and chain edges; Markdown has Mermaid', async () => {
    const r = await scan({ url: `${server.url}/chains`, active: true, allowStateChanges: true, chains: true, maxChains: 3, mutations: 0 });
    const { formatHtml, formatMarkdown } = require('../dist/index.js');
    const html = formatHtml(r);
    assert.match(html, /<h2>Attack surface<\/h2>/);
    assert.match(html, /<svg [^>]*class="surface"/);
    assert.match(html, /stroke="var\(--crit\)"[^>]*marker-end="url\(#arr-bad\)"><title>saveNote → previewNote/);
    assert.match(html, /<h2>Attack chains/);
    assert.match(html, /<h4>Regression test<\/h4>/);
    const md = formatMarkdown(r);
    assert.match(md, /```mermaid\nflowchart LR/);
    assert.match(md, /==>\|"WMCP-CHAIN-001/);
  });
});
