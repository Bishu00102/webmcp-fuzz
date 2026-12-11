#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import { BaselineError, applyBaseline, loadBaseline } from './baseline';
import { ChainReplayError, replayChains } from './chains/replay';
import { ConfigError, ConfigFile, loadConfig } from './config/file';
import { toolsFromReport } from './inventory';
import { REPORT_FORMATS, ReportFormat, formatReport, formatTable } from './reporters';
import { formatReplay } from './reporters/replay';
import { ExecutionPolicyError } from './safety/policy';
import { BrowserNotInstalledError, scan, scannerVersion } from './scanner';
import { ChainTraceFile, SEVERITY_ORDER, Severity, severityRank } from './types';

const HELP = `webmcp-fuzz — security scanner and fuzzer for the WebMCP API (document.modelContext)

Usage:
  webmcp-fuzz <url> [options]
  webmcp-fuzz --config webmcp-fuzz.config.json [options]
  webmcp-fuzz replay <trace.json> [--chain <id>] [--allow-state-changes] [--confirm-target <host>]

Execution safety (passive by default):
  (no flag)               Passive audit: discover tools, check metadata, schemas, headers,
                          frames and lifecycle. No tool is ever executed.
  --active                Fuzz execute() of read-only and unclassified tools. Requests to other
                          origins are stubbed; same-origin POST/PUT/PATCH/DELETE are blocked.
  --allow-state-changes   With --active: also execute tools classified as consequential
                          (payments, deletion, messages…) and let their requests through.
                          Only on loopback, *.localhost or *.test hosts unless confirmed:
  --confirm-target <host> Type the target host to authorize --allow-state-changes on it.
                          Only use against test systems you are authorized to modify.
  --audit-only            Deprecated alias for the default passive mode.

Active testing (all need --active):
  --chains                Multi-tool attack chains: stored XSS across tools, secret flows
                          to other origins, stored prompt injection. Each chain runs in a
                          fresh browser context under the same safety policy.
  --max-chains <n>        Upper bound on generated chains (default 20)
  --trace-output <path>   Write the chains as a replayable trace file
  --seed <n>              Mutation seed (default 1). Same seed = same inputs.
  --mutations <n>         Seeded mutation cases per tool (default 12, 0 = off)
  Identity-based authorization tests are configured in the config file ("identities").

Options:
  --config <path>         JSON config file (see docs/CONFIG.md); command-line flags win
  --timeout <ms>          Navigation / page-load timeout (default 15000)
  --call-timeout <ms>     Per execute() call timeout (default 4000)
  --headers <json>        Extra HTTP headers, e.g. '{"Authorization":"Bearer …","Cookie":"sid=…"}'
  --tools <a,b,…>         Only execute the named tools (active mode)
  --format <fmt>          table | json | sarif | html | markdown (default table)
  --output <path>         Write the report to a file (terminal still shows the table)
  --html-output <path>    Also write a standalone HTML report from the same scan
  --markdown-output <path> Also write a Markdown report (e.g. for a CI job summary)
  --compare <path>        Previous JSON report: report added, removed and changed tools
  --headless <bool>       true | false (default true)
  --fail-on <severity>    Exit 1 if any finding >= critical|high|medium|low|info; "none" never fails (default)
  --baseline <path>       Previous JSON or SARIF report: suppress known findings, report/fail only on new ones
  --no-color              Disable ANSI colours
  -q, --quiet             No progress output on stderr
  -v, --version           Print version
  -h, --help              Show this help

Exit codes: 0 ok, 1 --fail-on threshold reached (replay: a chain still reproduces),
            2 usage, config, policy or scan error.

Examples:
  npx webmcp-fuzz https://app.example.com
  npx webmcp-fuzz http://localhost:3000 --active
  npx webmcp-fuzz http://localhost:3000 --active --allow-state-changes --chains --trace-output chains.json
  npx webmcp-fuzz replay chains.json --allow-state-changes
  npx webmcp-fuzz https://staging.example.com --active --allow-state-changes --confirm-target staging.example.com
  npx webmcp-fuzz --config webmcp-fuzz.config.json --format sarif --output webmcp.sarif --fail-on high
  npx webmcp-fuzz http://localhost:3000 --compare webmcp-inventory.json
`;

class UsageError extends Error {}

function parseBool(v: string | undefined, name: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (/^(true|1|yes)$/i.test(v)) return true;
  if (/^(false|0|no)$/i.test(v)) return false;
  throw new UsageError(`--${name} expects true or false, got "${v}"`);
}

function parseNum(v: string | undefined, name: string, opts: { min: number; what: string }): number | undefined {
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isFinite(n) || n < opts.min || !Number.isInteger(n)) throw new UsageError(`--${name} expects ${opts.what}`);
  return n;
}

function parseHeaders(v: string | undefined): Record<string, string> | undefined {
  if (!v) return undefined;
  let obj: unknown;
  try {
    obj = JSON.parse(v);
  } catch (e) {
    throw new UsageError(`--headers must be a JSON object: ${(e as Error).message}`);
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new UsageError('--headers must be a JSON object');
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(obj as Record<string, unknown>)) out[k] = String(val);
  return out;
}

function writeFile(file: string, content: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, 'utf8');
}

function reportError(e: unknown, target: string | undefined): number {
  if (e instanceof UsageError) {
    process.stderr.write(`error: ${e.message}\n\nRun "webmcp-fuzz --help" for usage.\n`);
  } else if (
    e instanceof BrowserNotInstalledError ||
    e instanceof BaselineError ||
    e instanceof ExecutionPolicyError ||
    e instanceof ConfigError ||
    e instanceof ChainReplayError
  ) {
    process.stderr.write(`error: ${e.message}\n`);
  } else {
    const err = e as Error;
    const msg = String(err?.message ?? e);
    const net = /net::(ERR_[A-Z_]+)/.exec(msg);
    if (net) {
      process.stderr.write(`error: could not load ${target} (${net[1]}). Check the URL and that the site is reachable.\n`);
    } else if (/Timeout \d+ms exceeded/.test(msg)) {
      process.stderr.write(`error: ${target} did not finish loading in time. Try a larger --timeout.\n`);
    } else {
      process.stderr.write(`error: scan failed: ${process.env.WEBMCP_FUZZ_DEBUG ? err?.stack || msg : msg.split('\n')[0]}\n`);
    }
  }
  return 2;
}

async function replayMain(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        chain: { type: 'string', multiple: true },
        'allow-state-changes': { type: 'boolean' },
        'confirm-target': { type: 'string' },
        headers: { type: 'string' },
        timeout: { type: 'string' },
        'call-timeout': { type: 'string' },
        format: { type: 'string' },
        headless: { type: 'string' },
        quiet: { type: 'boolean', short: 'q' },
        'no-color': { type: 'boolean' },
      },
    });
  } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n`);
    return 2;
  }
  const { values: o, positionals } = parsed;
  let target: string | undefined;
  try {
    if (positionals.length !== 1) throw new UsageError('replay needs exactly one trace file');
    const format = o.format ?? 'table';
    if (format !== 'table' && format !== 'json') throw new UsageError('replay --format must be table or json');
    let trace: ChainTraceFile;
    try {
      trace = JSON.parse(fs.readFileSync(positionals[0], 'utf8'));
    } catch (e) {
      throw new ChainReplayError(`cannot read trace file ${positionals[0]}: ${(e as Error).message}`);
    }
    target = trace.target;
    const quiet = !!o.quiet;
    const result = await replayChains(trace, {
      chainIds: o.chain,
      allowStateChanges: !!o['allow-state-changes'],
      confirmTarget: o['confirm-target'],
      headers: parseHeaders(o.headers),
      timeout: parseNum(o.timeout, 'timeout', { min: 1, what: 'a positive number of milliseconds' }),
      callTimeout: parseNum(o['call-timeout'], 'call-timeout', { min: 1, what: 'a positive number of milliseconds' }),
      headless: parseBool(o.headless, 'headless') ?? true,
      onProgress: quiet ? undefined : (m) => process.stderr.write(`[webmcp-fuzz] ${m}\n`),
    });
    const color = !o['no-color'] && !process.env.NO_COLOR && !!process.stdout.isTTY;
    process.stdout.write((format === 'json' ? JSON.stringify(result, null, 2) : formatReplay(result, { color })) + '\n');
    return result.runs.some((r) => r.findings.length) ? 1 : 0;
  } catch (e) {
    return reportError(e, target);
  }
}

export async function main(argv: string[]): Promise<number> {
  if (argv[0] === 'replay') return replayMain(argv.slice(1));
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        config: { type: 'string' },
        timeout: { type: 'string' },
        'call-timeout': { type: 'string' },
        headers: { type: 'string' },
        'audit-only': { type: 'boolean' },
        active: { type: 'boolean' },
        'allow-state-changes': { type: 'boolean' },
        'confirm-target': { type: 'string' },
        chains: { type: 'boolean' },
        'max-chains': { type: 'string' },
        'trace-output': { type: 'string' },
        seed: { type: 'string' },
        mutations: { type: 'string' },
        compare: { type: 'string' },
        tools: { type: 'string' },
        format: { type: 'string' },
        output: { type: 'string', short: 'o' },
        'html-output': { type: 'string' },
        'markdown-output': { type: 'string' },
        headless: { type: 'string' },
        'fail-on': { type: 'string' },
        baseline: { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        version: { type: 'boolean', short: 'v', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (e) {
    process.stderr.write(`error: ${(e as Error).message}\n\n${HELP}`);
    return 2;
  }
  const { values: o, positionals } = parsed;

  if (o.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (o.version) {
    process.stdout.write(`${scannerVersion()}\n`);
    return 0;
  }

  let target: string | undefined;
  try {
    const cfg: ConfigFile = o.config ? loadConfig(o.config) : {};
    if (positionals.length > 1) throw new UsageError('exactly one target URL is required');
    target = positionals[0] ?? cfg.url;
    if (!target) throw new UsageError('a target URL is required (argument or "url" in the config file)');
    let url: URL;
    try {
      url = new URL(target);
    } catch {
      throw new UsageError(`invalid URL: ${target}`);
    }
    if (!/^https?:$/.test(url.protocol) && url.protocol !== 'file:') throw new UsageError('URL must be http(s):// or file://');

    const format = (o.format ?? cfg.format ?? 'table') as ReportFormat;
    if (!REPORT_FORMATS.includes(format)) throw new UsageError(`--format must be one of ${REPORT_FORMATS.join(', ')}`);

    let failOn: Severity | null = null;
    const failOnRaw = o['fail-on'] ?? cfg.failOn;
    if (failOnRaw && failOnRaw.toLowerCase() !== 'none') {
      const s = failOnRaw.toUpperCase() as Severity;
      if (!SEVERITY_ORDER.includes(s)) throw new UsageError(`--fail-on must be one of ${SEVERITY_ORDER.join(', ')} or none`);
      failOn = s;
    }

    // Load files before scanning so a bad path fails fast.
    const baselineArg = o.baseline ? path.resolve(o.baseline) : cfg.baseline;
    const baselineKeys = baselineArg ? loadBaseline(baselineArg) : null;
    const compareArg = o.compare ? path.resolve(o.compare) : cfg.compare;
    let compare: { label: string; tools: ReturnType<typeof toolsFromReport> } | undefined;
    if (compareArg) {
      try {
        compare = { label: path.basename(compareArg), tools: toolsFromReport(JSON.parse(fs.readFileSync(compareArg, 'utf8'))) };
      } catch (e) {
        throw new UsageError(`--compare ${compareArg}: ${(e as Error).message}`);
      }
    }
    const traceOutput = o['trace-output'] ? path.resolve(o['trace-output']) : cfg.traceOutput;
    const chains = o.chains ?? cfg.chains ?? false;
    if (traceOutput && !chains) throw new UsageError('--trace-output requires --chains');

    const output = o.output ? path.resolve(o.output) : cfg.output;
    const htmlOutput = o['html-output'] ? path.resolve(o['html-output']) : cfg.htmlOutput;
    const markdownOutput = o['markdown-output'] ? path.resolve(o['markdown-output']) : cfg.markdownOutput;
    const color = !o['no-color'] && !process.env.NO_COLOR && !!process.stdout.isTTY;
    const quiet = !!o.quiet;
    let result = await scan({
      url: url.href,
      timeout: parseNum(o.timeout, 'timeout', { min: 1, what: 'a positive number of milliseconds' }) ?? cfg.timeout ?? 15000,
      callTimeout: parseNum(o['call-timeout'], 'call-timeout', { min: 1, what: 'a positive number of milliseconds' }) ?? cfg.callTimeout ?? 4000,
      headers: parseHeaders(o.headers) ?? cfg.headers,
      auditOnly: !!o['audit-only'],
      active: o.active ?? cfg.active ?? false,
      allowStateChanges: o['allow-state-changes'] ?? cfg.allowStateChanges ?? false,
      confirmTarget: o['confirm-target'] ?? cfg.confirmTarget,
      headless: parseBool(o.headless, 'headless') ?? cfg.headless ?? true,
      tools: o.tools ? o.tools.split(',').map((s) => s.trim()).filter(Boolean) : cfg.tools,
      seed: parseNum(o.seed, 'seed', { min: 0, what: 'a non-negative integer' }) ?? cfg.seed,
      mutations: parseNum(o.mutations, 'mutations', { min: 0, what: 'a non-negative integer' }) ?? cfg.mutations,
      chains,
      maxChains: parseNum(o['max-chains'], 'max-chains', { min: 1, what: 'a positive integer' }) ?? cfg.maxChains,
      identities: cfg.identities,
      anonymous: cfg.anonymous,
      compare,
      traceFile: traceOutput ? path.relative(process.cwd(), traceOutput) || traceOutput : undefined,
      reproduceFlags: o.config ? `--config ${o.config}` : undefined,
      onProgress: quiet ? undefined : (m) => process.stderr.write(`[webmcp-fuzz] ${m}\n`),
    });
    if (baselineArg && baselineKeys) {
      result = applyBaseline(result, baselineKeys, baselineArg);
      if (!quiet) {
        process.stderr.write(`[webmcp-fuzz] Baseline: ${result.baseline?.suppressed ?? 0} known finding(s) suppressed, ${result.findings.length} new\n`);
      }
    }

    if (traceOutput && result.chains) {
      const trace: ChainTraceFile = {
        format: 'webmcp-fuzz-chain-trace',
        version: 1,
        target: result.target,
        createdAt: result.finishedAt,
        scanner: `webmcp-fuzz ${result.scanner.version}`,
        chains: result.chains.runs.map((r) => r.spec),
      };
      writeFile(traceOutput, JSON.stringify(trace, null, 2) + '\n');
      if (!quiet) process.stderr.write(`[webmcp-fuzz] Chain trace written to ${traceOutput}\n`);
    }

    const width = process.stdout.columns || 140;
    if (output) {
      writeFile(output, formatReport(result, format, { color: false, width: 160 }) + '\n');
      process.stdout.write(formatTable(result, { color, width }) + '\n');
      if (!quiet) process.stderr.write(`[webmcp-fuzz] ${format.toUpperCase()} report written to ${output}\n`);
    } else {
      process.stdout.write(formatReport(result, format, { color, width }) + '\n');
    }
    if (htmlOutput) {
      writeFile(htmlOutput, formatReport(result, 'html'));
      if (!quiet) process.stderr.write(`[webmcp-fuzz] HTML report written to ${htmlOutput}\n`);
    }
    if (markdownOutput) {
      writeFile(markdownOutput, formatReport(result, 'markdown') + '\n');
      if (!quiet) process.stderr.write(`[webmcp-fuzz] Markdown report written to ${markdownOutput}\n`);
    }

    if (failOn && result.findings.some((f) => severityRank(f.severity) >= severityRank(failOn as Severity))) {
      return 1;
    }
    return 0;
  } catch (e) {
    return reportError(e, target);
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`fatal: ${err?.stack || err}\n`);
      process.exitCode = 2;
    },
  );
}
