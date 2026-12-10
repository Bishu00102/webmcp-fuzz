#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import { BaselineError, applyBaseline, loadBaseline } from './baseline';
import { REPORT_FORMATS, ReportFormat, formatReport, formatTable } from './reporters';
import { BrowserNotInstalledError, scan, scannerVersion } from './scanner';
import { SEVERITY_ORDER, Severity, severityRank } from './types';

const HELP = `webmcp-fuzz — security fuzzer for Chrome's WebMCP API (navigator.modelContext)

Usage:
  webmcp-fuzz <url> [options]

Options:
  --timeout <ms>          Navigation / page-load timeout (default 15000)
  --call-timeout <ms>     Per execute() call timeout (default 4000)
  --headers <json>        Extra HTTP headers, e.g. '{"Authorization":"Bearer …","Cookie":"sid=…"}'
  --audit-only            Enumerate tools & run static/header checks only; never call execute()
  --tools <a,b,…>         Only fuzz the named tools
  --format <fmt>          table | json | sarif | html (default table)
  --output <path>         Write the report to a file (terminal still shows the table)
  --html-output <path>    Also write a standalone HTML report from the same scan
  --headless <bool>       true | false (default true)
  --fail-on <severity>    Exit 1 if any finding >= critical|high|medium|low|info; "none" never fails (default)
  --baseline <path>       Previous JSON or SARIF report: suppress known findings, report/fail only on new ones
  --no-color              Disable ANSI colours
  -q, --quiet             No progress output on stderr
  -v, --version           Print version
  -h, --help              Show this help

Examples:
  npx webmcp-fuzz https://app.example.com
  npx webmcp-fuzz https://staging.example.com --audit-only
  npx webmcp-fuzz https://app.example.com --headers '{"Cookie":"session=abc"}' --format sarif --output webmcp.sarif
  npx webmcp-fuzz http://localhost:3000 --baseline webmcp-baseline.json --fail-on high
  npx webmcp-fuzz http://localhost:3000 --format html --output webmcp-report.html
`;

class UsageError extends Error {}

function parseBool(v: string | undefined, name: string, def: boolean): boolean {
  if (v === undefined) return def;
  if (/^(true|1|yes)$/i.test(v)) return true;
  if (/^(false|0|no)$/i.test(v)) return false;
  throw new UsageError(`--${name} expects true or false, got "${v}"`);
}

function parseIntOpt(v: string | undefined, name: string, def: number): number {
  if (v === undefined) return def;
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) throw new UsageError(`--${name} expects a positive number of milliseconds`);
  return Math.floor(n);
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

export async function main(argv: string[]): Promise<number> {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        timeout: { type: 'string' },
        'call-timeout': { type: 'string' },
        headers: { type: 'string' },
        'audit-only': { type: 'boolean', default: false },
        tools: { type: 'string' },
        format: { type: 'string', default: 'table' },
        output: { type: 'string', short: 'o' },
        'html-output': { type: 'string' },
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

  try {
    if (positionals.length !== 1) throw new UsageError('exactly one target URL is required');
    let url: URL;
    try {
      url = new URL(positionals[0]);
    } catch {
      throw new UsageError(`invalid URL: ${positionals[0]}`);
    }
    if (!/^https?:$/.test(url.protocol) && url.protocol !== 'file:') throw new UsageError('URL must be http(s):// or file://');

    const format = String(o.format) as ReportFormat;
    if (!REPORT_FORMATS.includes(format)) throw new UsageError(`--format must be one of ${REPORT_FORMATS.join(', ')}`);

    let failOn: Severity | null = null;
    if (o['fail-on'] && o['fail-on'].toLowerCase() !== 'none') {
      const s = o['fail-on'].toUpperCase() as Severity;
      if (!SEVERITY_ORDER.includes(s)) throw new UsageError(`--fail-on must be one of ${SEVERITY_ORDER.join(', ')} or none`);
      failOn = s;
    }

    // Load the baseline before scanning so a bad path fails fast.
    const baselinePath = o.baseline ? path.resolve(o.baseline) : null;
    const baselineKeys = baselinePath ? loadBaseline(baselinePath) : null;

    const color = !o['no-color'] && !process.env.NO_COLOR && !!process.stdout.isTTY;
    const quiet = !!o.quiet;
    let result = await scan({
      url: url.href,
      timeout: parseIntOpt(o.timeout, 'timeout', 15000),
      callTimeout: parseIntOpt(o['call-timeout'], 'call-timeout', 4000),
      headers: parseHeaders(o.headers),
      auditOnly: !!o['audit-only'],
      headless: parseBool(o.headless, 'headless', true),
      tools: o.tools ? o.tools.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
      onProgress: quiet ? undefined : (m) => process.stderr.write(`[webmcp-fuzz] ${m}\n`),
    });
    if (baselinePath && baselineKeys) {
      result = applyBaseline(result, baselineKeys, baselinePath);
      if (!quiet) {
        process.stderr.write(
          `[webmcp-fuzz] Baseline: ${result.baseline?.suppressed ?? 0} known finding(s) suppressed, ${result.findings.length} new\n`,
        );
      }
    }

    const width = process.stdout.columns || 140;
    if (o.output) {
      const file = path.resolve(o.output);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, formatReport(result, format, { color: false, width: 160 }) + '\n', 'utf8');
      process.stdout.write(formatTable(result, { color, width }) + '\n');
      if (!quiet) process.stderr.write(`[webmcp-fuzz] ${format.toUpperCase()} report written to ${file}\n`);
    } else {
      process.stdout.write(formatReport(result, format, { color, width }) + '\n');
    }
    if (o['html-output']) {
      const file = path.resolve(o['html-output']);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, formatReport(result, 'html'), 'utf8');
      if (!quiet) process.stderr.write(`[webmcp-fuzz] HTML report written to ${file}\n`);
    }

    if (failOn && result.findings.some((f) => severityRank(f.severity) >= severityRank(failOn as Severity))) {
      return 1;
    }
    return 0;
  } catch (e) {
    if (e instanceof UsageError) {
      process.stderr.write(`error: ${e.message}\n\nRun "webmcp-fuzz --help" for usage.\n`);
    } else if (e instanceof BrowserNotInstalledError || e instanceof BaselineError) {
      process.stderr.write(`error: ${e.message}\n`);
    } else {
      const err = e as Error;
      const msg = String(err?.message ?? e);
      const net = /net::(ERR_[A-Z_]+)/.exec(msg);
      if (net) {
        process.stderr.write(`error: could not load ${positionals[0]} (${net[1]}). Check the URL and that the site is reachable.\n`);
      } else if (/Timeout \d+ms exceeded/.test(msg)) {
        process.stderr.write(`error: ${positionals[0]} did not finish loading in time. Try a larger --timeout.\n`);
      } else {
        process.stderr.write(`error: scan failed: ${process.env.WEBMCP_FUZZ_DEBUG ? err?.stack || msg : msg.split('\n')[0]}\n`);
      }
    }
    return 2;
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
