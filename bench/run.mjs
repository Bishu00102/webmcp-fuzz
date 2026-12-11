// Benchmark: runs every case in bench/manifest.json N times against the local
// fixture server and measures detection against the documented ground truth.
//
//   npm run bench                 # 3 runs per case
//   node bench/run.mjs --runs 5
//
// Writes bench/results.json (raw) and bench/RESULTS.md (summary). Numbers are
// whatever this run measured on this machine; nothing is estimated.
import { readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { startFixtureServer } from '../test/helpers/server.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { scan, RULES, scannerVersion } = require('../dist/index.js');

const args = process.argv.slice(2);
const runs = Number(args[args.indexOf('--runs') + 1]) || 3;
const only = args.includes('--case') ? args[args.indexOf('--case') + 1] : undefined;

const IDENTITIES = [
  { name: 'alice', cookies: [{ name: 'sid', value: 'sess-alice-7f3a9c21d4' }], markers: ['alice@example.test', 'wonderland retreat'] },
  { name: 'bob', cookies: [{ name: 'sid', value: 'sess-bob-4d2e8b90c1' }], markers: ['bob@example.test', 'scaffolding rental'] },
];
const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const keyOf = (f, withParam) => `${f.ruleId}@${f.tool ?? 'page'}${withParam && f.parameter ? `@${f.parameter}` : ''}`;
const matches = (f, expectedKey) => {
  const parts = expectedKey.split('@');
  return parts.length > 2 ? keyOf(f, true) === expectedKey : keyOf(f, false) === expectedKey;
};

const manifest = JSON.parse(await readFile(path.join(ROOT, 'bench', 'manifest.json'), 'utf8'));
const server = await startFixtureServer();
const results = [];
try {
  for (const c of manifest.cases) {
    if (only && !c.path.includes(only)) continue;
    const perRun = [];
    for (let i = 0; i < runs; i++) {
      const opts = { ...c.options, identities: c.options.identities === 'fixture' ? IDENTITIES : undefined, url: server.url + c.path };
      const t0 = Date.now();
      const r = await scan(opts);
      perRun.push({ ms: Date.now() - t0, calls: r.stats.payloadsExecuted, findings: r.findings.map((f) => ({ key: keyOf(f, true), ruleId: f.ruleId, tool: f.tool, parameter: f.parameter, severity: f.severity, confidence: f.confidence })) });
      process.stderr.write(`[bench] ${c.name} run ${i + 1}/${runs}: ${((Date.now() - t0) / 1000).toFixed(1)} s, ${r.findings.length} findings\n`);
    }
    const expected = c.expected.map((k) => {
      const hits = perRun.filter((pr) => pr.findings.some((f) => matches(f, k))).length;
      return { key: k, hits, runs };
    });
    const fpKeys = new Map();
    const unlisted = new Map();
    for (const pr of perRun) {
      for (const f of pr.findings) {
        const isExpected = c.expected.some((k) => matches(f, k));
        if (c.hardened && SEV.indexOf(f.severity) <= 2) fpKeys.set(f.key, `${f.severity} ${f.key}`);
        else if (!isExpected) unlisted.set(f.key, `${f.severity} ${f.key}`);
      }
    }
    const ms = perRun.map((p) => p.ms);
    results.push({
      name: c.name,
      path: c.path,
      options: { ...c.options },
      hardened: !!c.hardened,
      runs,
      expected,
      truePositives: expected.filter((e) => e.hits === runs).length,
      falseNegatives: expected.filter((e) => e.hits === 0).length,
      flaky: expected.filter((e) => e.hits > 0 && e.hits < runs).map((e) => e.key),
      falsePositives: [...fpKeys.values()],
      unlisted: [...unlisted.values()],
      runtimeMs: { min: Math.min(...ms), max: Math.max(...ms), mean: Math.round(ms.reduce((a, b) => a + b, 0) / ms.length) },
      calls: perRun[0].calls,
    });
  }
} finally {
  await server.close();
}

const totals = {
  expected: results.reduce((n, r) => n + r.expected.length, 0),
  truePositives: results.reduce((n, r) => n + r.truePositives, 0),
  falseNegatives: results.reduce((n, r) => n + r.falseNegatives, 0),
  flaky: results.reduce((n, r) => n + r.flaky.length, 0),
  falsePositives: results.reduce((n, r) => n + r.falsePositives.length, 0),
  hardenedCases: results.filter((r) => r.hardened).length,
};
const rulesCovered = new Set(results.flatMap((r) => r.expected.map((e) => e.key.split('@')[0])));
const ruleCount = Object.keys(RULES).length;
const { chromium } = require('playwright');
const env = {
  scanner: scannerVersion(),
  node: process.version,
  os: `${os.type()} ${os.release()} ${os.arch()}`,
  cpu: os.cpus()[0]?.model ?? 'unknown',
  chromium: chromium.executablePath ? path.basename(path.dirname(path.dirname(chromium.executablePath()))) : 'unknown',
  date: new Date().toISOString(),
};
const out = { env, runs, totals, ruleCoverage: { covered: [...rulesCovered].sort(), total: ruleCount }, cases: results };
if (!only) await writeFile(path.join(ROOT, 'bench', 'results.json'), JSON.stringify(out, null, 2) + '\n');

const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : 'n/a');
const md = [
  '# Benchmark results',
  '',
  `Measured by \`npm run bench\` (${runs} runs per case) on ${env.date.slice(0, 10)}: webmcp-fuzz ${env.scanner}, Node ${env.node}, ${env.os}, ${env.cpu}.`,
  'Ground truth is in [manifest.json](manifest.json), written from each fixture\'s documented design. These are intentionally vulnerable test fixtures, not real applications: the numbers measure whether the scanner finds what the fixtures were built to contain, and whether it stays quiet on their hardened twins. They do not predict detection rates on real sites.',
  '',
  '| Metric | Value |',
  '|---|---|',
  `| Expected vulnerabilities found in every run (true positives) | ${totals.truePositives} / ${totals.expected} (${pct(totals.truePositives, totals.expected)}) |`,
  `| Expected vulnerabilities never found (false negatives) | ${totals.falseNegatives} |`,
  `| Found in some runs only (flaky) | ${totals.flaky} |`,
  `| MEDIUM+ findings on ${totals.hardenedCases} hardened twins (false positives) | ${totals.falsePositives} |`,
  `| Rules with at least one ground-truth case | ${rulesCovered.size} / ${ruleCount} |`,
  '',
  '| Case | Mode | Expected found | Missed | Flaky | False positives | Other findings (unlisted) | Runtime mean (min–max) | execute() calls |',
  '|---|---|---|---|---|---|---|---|---|',
  ...results.map(
    (r) =>
      `| ${r.name} (\`${r.path}\`) | ${r.options.active ? `active${r.options.allowStateChanges ? ' + state changes' : ''}${r.options.chains ? ' + chains' : ''}${r.options.identities ? ' + identities' : ''}` : 'passive'} | ${r.hardened ? '–' : `${r.truePositives}/${r.expected.length}`} | ${r.falseNegatives ? r.expected.filter((e) => e.hits === 0).map((e) => e.key).join('<br>') : 0} | ${r.flaky.length ? r.flaky.join('<br>') : 0} | ${r.hardened ? (r.falsePositives.length ? r.falsePositives.join('<br>') : 0) : '–'} | ${r.unlisted.length} | ${(r.runtimeMs.mean / 1000).toFixed(1)} s (${(r.runtimeMs.min / 1000).toFixed(1)}–${(r.runtimeMs.max / 1000).toFixed(1)}) | ${r.calls} |`,
  ),
  '',
  '"Other findings" are findings not in the ground truth for that fixture (for example schema hardening advice, or ROB-001 crashes on malformed input). They are listed in results.json for review and are not counted as false positives; on hardened twins every MEDIUM+ finding is counted as a false positive.',
  '',
  `Rules not covered by any ground-truth case: ${Object.keys(RULES).filter((r) => !rulesCovered.has(r)).join(', ') || 'none'}.`,
  '',
];
if (!only) await writeFile(path.join(ROOT, 'bench', 'RESULTS.md'), md.join('\n'));
process.stdout.write(md.join('\n') + '\n');
