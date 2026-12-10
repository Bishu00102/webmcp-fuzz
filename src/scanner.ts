import * as fs from 'node:fs';
import * as path from 'node:path';
import type { Browser, BrowserContext, Page, Route } from 'playwright';
import { countBySeverity } from './baseline';
import { DECLARATIVE_API_LABEL } from './config/spec-constants';
import { getHookScript } from './hooks/webmcp-hook';
import { DECLARATIVE_SCAN_CONFIG, scanDeclarativeForms } from './hooks/declarative-scan';
import { DynamicFuzzer, cookieValues } from './fuzzer/dynamic';
import { FindingSet } from './fuzzer/rules';
import { checkClobbering, checkHeaders, runStaticChecks } from './fuzzer/static-checks';
import type { CapturedRequest, ClobberEvent, DiscoveredTool, ExecutionOutcome, ScanOptions, ScanResult } from './types';
import { severityRank } from './types';

export class BrowserNotInstalledError extends Error {
  constructor(cause: string) {
    super(
      'Playwright Chromium is not installed. Run:\n\n    npx playwright install chromium\n\n' +
        `(underlying error: ${cause.split('\n')[0]})`,
    );
    this.name = 'BrowserNotInstalledError';
  }
}

export function scannerVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    return String(pkg.version || '0.0.0');
  } catch {
    return '0.0.0';
  }
}

const DEFAULTS = { timeout: 15000, callTimeout: 4000, settleMs: 800, callSettleMs: 150 };

async function launch(headless: boolean): Promise<Browser> {
  let chromium;
  try {
    ({ chromium } = await import('playwright'));
  } catch (e) {
    throw new Error(`Cannot load the "playwright" package: ${(e as Error).message}`);
  }
  try {
    return await chromium.launch({ headless });
  } catch (e) {
    const msg = (e as Error).message || String(e);
    if (/Executable doesn't exist|playwright install|browserType\.launch: .*not found/i.test(msg)) {
      throw new BrowserNotInstalledError(msg);
    }
    throw e;
  }
}

function originOf(u: string): string {
  try {
    return new URL(u).origin;
  } catch {
    return '';
  }
}

/**
 * Run a full WebMCP scan: enumerate tools, audit headers / metadata, and
 * (unless auditOnly) actively fuzz each tool's execute() handler.
 */
export async function scan(options: ScanOptions): Promise<ScanResult> {
  const started = Date.now();
  const timeout = options.timeout ?? DEFAULTS.timeout;
  const callTimeout = options.callTimeout ?? DEFAULTS.callTimeout;
  const settleMs = options.settleMs ?? DEFAULTS.settleMs;
  const progress = options.onProgress ?? (() => undefined);
  const target = new URL(options.url).href;
  const targetOrigin = originOf(target);

  const browser = await launch(options.headless !== false);
  let context: BrowserContext | undefined;
  try {
    context = await browser.newContext({
      extraHTTPHeaders: options.headers,
      userAgent: undefined,
    });
    await context.addInitScript({ content: getHookScript() });

    // Network capture. External requests are blocked (and recorded) while a
    // fuzz call runs so payloads never actually reach metadata endpoints or
    // third parties.
    let fuzzing = false;
    let captured: CapturedRequest[] | null = null;
    await context.route('**/*', async (route: Route) => {
      const req = route.request();
      const url = req.url();
      const external = originOf(url) !== targetOrigin;
      if (!fuzzing) return route.continue();
      const rec: CapturedRequest = {
        url,
        method: req.method(),
        postData: req.postData() ?? undefined,
        external,
        blocked: external,
      };
      captured?.push(rec);
      if (external) {
        return route.fulfill({
          status: 200,
          contentType: 'text/plain',
          headers: { 'access-control-allow-origin': '*' },
          body: 'webmcp-fuzz: external request intercepted',
        });
      }
      return route.continue();
    });

    const page: Page = await context.newPage();
    page.on('dialog', (d) => d.dismiss().catch(() => undefined));

    const load = async () => {
      progress(`Navigating to ${target}`);
      const resp = await page.goto(target, { waitUntil: 'load', timeout });
      await page.waitForLoadState('networkidle', { timeout: Math.min(timeout, 5000) }).catch(() => undefined);
      await page.waitForTimeout(settleMs);
      return resp;
    };

    const response = await load();
    const httpStatus = response ? response.status() : null;
    const responseHeaders = response ? await response.allHeaders() : {};

    const listTools = async (): Promise<DiscoveredTool[]> =>
      page.evaluate(() => {
        const w = window as unknown as { __WEBMCP_FUZZ_LIST__?: () => unknown[] };
        return (w.__WEBMCP_FUZZ_LIST__ ? w.__WEBMCP_FUZZ_LIST__() : []) as never;
      });
    const imperative = await listTools();
    const declarative = await page.evaluate(scanDeclarativeForms, DECLARATIVE_SCAN_CONFIG).catch((e: Error) => {
      progress(`  ! declarative form scan failed: ${e.message.split('\n')[0]}`);
      return [] as DiscoveredTool[];
    });
    // A declarative form never shadows an imperative tool of the same name.
    const tools = [...imperative, ...declarative.filter((d) => !imperative.some((t) => t.name === d.name))];
    const nativeEntryPoints = await page.evaluate(
      () =>
        (window as unknown as { __WEBMCP_FUZZ_REGISTRY__?: { nativeEntryPoints: string[] } }).__WEBMCP_FUZZ_REGISTRY__
          ?.nativeEntryPoints ?? [],
    );
    const clobberEvents = await page.evaluate(() => {
      const w = window as unknown as { __WEBMCP_FUZZ_CLOBBERS__?: () => unknown[] };
      return (w.__WEBMCP_FUZZ_CLOBBERS__ ? w.__WEBMCP_FUZZ_CLOBBERS__() : []) as never;
    }) as ClobberEvent[];
    const modelContextNative = nativeEntryPoints.length > 0;
    progress(
      `Discovered ${tools.length} WebMCP tool(s): ${imperative.length} imperative, ${declarative.length} declarative ` +
        `(native entry points: ${nativeEntryPoints.length ? nativeEntryPoints.join(', ') : 'none, polyfilled'})`,
    );
    if (clobberEvents.length) progress(`Observed ${clobberEvents.length} tool overwrite/removal event(s)`);

    const findings = new FindingSet();
    findings.addAll(checkHeaders(responseHeaders, tools.length));
    for (const t of tools) findings.addAll(runStaticChecks(t));
    findings.addAll(checkClobbering(clobberEvents, tools));

    let executed = 0;
    if (!options.auditOnly && tools.length) {
      // Snapshot current secrets (without the monitor active) to spot leaks.
      const snap = await page.evaluate(() => {
        const vals: string[] = [];
        try {
          vals.push(document.cookie);
        } catch {
          /* ignore */
        }
        for (const s of ['localStorage', 'sessionStorage'] as const) {
          try {
            const st = window[s];
            for (let i = 0; i < st.length; i++) {
              const k = st.key(i);
              if (k !== null) vals.push(st.getItem(k) ?? '');
            }
          } catch {
            /* ignore */
          }
        }
        return vals;
      });
      const cookieContext = await context.cookies(target).catch(() => []);
      const knownSecrets = [
        ...cookieValues(snap[0] ?? ''),
        ...snap.slice(1),
        ...cookieContext.map((c) => c.value),
      ];

      const runner = async (tool: DiscoveredTool, c: { inputJson: string }) => {
        captured = [];
        fuzzing = true;
        try {
          const outcome = (await page.evaluate(
            ([n, j, t, s]) =>
              (
                window as unknown as {
                  __WEBMCP_FUZZ_RUN__: (n: string, j: string, t: number, s: number) => Promise<unknown>;
                }
              ).__WEBMCP_FUZZ_RUN__(n, j, t, s),
            [tool.name, c.inputJson, callTimeout, DEFAULTS.callSettleMs] as [string, string, number, number],
          )) as ExecutionOutcome;
          return { outcome, requests: captured };
        } catch (err) {
          // A payload navigated or crashed the page: reload and continue.
          const msg = (err as Error).message || String(err);
          fuzzing = false;
          progress(`  ! page state lost while fuzzing ${tool.name} (${msg.split('\n')[0]}); reloading`);
          await load().catch(() => undefined);
          throw err;
        } finally {
          fuzzing = false;
          captured = null;
        }
      };

      const fuzzer = new DynamicFuzzer(runner, { knownSecrets, onProgress: progress });
      // Declarative forms are audited statically only: submitting them would navigate
      // the page and perform real form actions.
      const selected = tools.filter(
        (t) =>
          !t.unregistered &&
          t.api !== DECLARATIVE_API_LABEL &&
          (!options.tools || options.tools.length === 0 || options.tools.includes(t.name)),
      );
      for (const t of selected) {
        progress(`Fuzzing ${t.name}…`);
        const r = await fuzzer.fuzzTool(t, findings);
        executed += r.executed;
        findings.addAll(r.findings);
      }
    }

    const sorted = findings
      .list()
      .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.tool ?? '').localeCompare(b.tool ?? '') || a.ruleId.localeCompare(b.ruleId));
    const bySev = countBySeverity(sorted);

    const finished = Date.now();
    return {
      target,
      startedAt: new Date(started).toISOString(),
      finishedAt: new Date(finished).toISOString(),
      durationMs: finished - started,
      auditOnly: !!options.auditOnly,
      scanner: { name: 'webmcp-fuzz', version: scannerVersion() },
      httpStatus,
      responseHeaders,
      modelContextNative,
      nativeEntryPoints,
      tools,
      clobberEvents,
      findings: sorted,
      stats: { toolsDiscovered: tools.length, payloadsExecuted: executed, findingsBySeverity: bySev },
    };
  } finally {
    await context?.close().catch(() => undefined);
    await browser.close().catch(() => undefined);
  }
}
