import * as fs from 'node:fs';
import type { Browser, BrowserContext, Frame, Page, Route } from 'playwright';
import { getHookScript } from './hooks/webmcp-hook';
import { DECLARATIVE_SCAN_CONFIG, scanDeclarativeForms } from './hooks/declarative-scan';
import { cookieValues, interesting } from './fuzzer/dynamic';
import { isStateChangingMethod } from './safety/policy';
import type { CapturedRequest, ClobberEvent, DiscoveredTool, ExecutionOutcome, LifecycleEvent } from './types';

/**
 * A guarded browser context on the scan target.
 *
 * Every tool call made through `run()` happens under the network guard:
 *  - requests to other origins are answered with a stub and never leave the machine;
 *  - same-origin state-changing requests (POST/PUT/PATCH/DELETE) are blocked
 *    unless the call was made with `mayChangeState`.
 * Outside tool calls (page load) requests pass through unchanged.
 */

export class BrowserNotInstalledError extends Error {
  constructor(cause: string) {
    super(
      'Playwright Chromium is not installed. Run:\n\n    npx playwright install chromium\n\n' +
        `(underlying error: ${cause.split('\n')[0]})`,
    );
    this.name = 'BrowserNotInstalledError';
  }
}

export async function launchBrowser(headless: boolean): Promise<Browser> {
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

export function originOf(u: string): string {
  try {
    return new URL(u).origin;
  } catch {
    return '';
  }
}

/** Credentials and state for one controlled test identity (see src/config/file.ts). */
export interface SessionIdentity {
  name: string;
  headers?: Record<string, string>;
  cookies?: Array<{ name: string; value: string; path?: string }>;
  /** Path to a Playwright storageState JSON file. */
  storageState?: string;
}

export interface SessionOptions {
  target: string;
  headers?: Record<string, string>;
  identity?: SessionIdentity;
  timeout: number;
  settleMs: number;
  callTimeout: number;
  callSettleMs: number;
  onProgress?: (msg: string) => void;
}

export interface RunResult {
  outcome: ExecutionOutcome;
  requests: CapturedRequest[];
}

export interface Inventory {
  tools: DiscoveredTool[];
  imperativeCount: number;
  declarativeCount: number;
  nativeEntryPoints: string[];
  clobberEvents: ClobberEvent[];
  lifecycle: LifecycleEvent[];
}

type HookWindow = {
  __WEBMCP_FUZZ_LIST__?: () => unknown[];
  __WEBMCP_FUZZ_CLOBBERS__?: () => unknown[];
  __WEBMCP_FUZZ_LIFECYCLE__?: () => unknown[];
  __WEBMCP_FUZZ_REGISTRY__?: { nativeEntryPoints: string[] };
  __WEBMCP_FUZZ_RUN__: (n: string, j: string, t: number, s: number) => Promise<unknown>;
};

export class GuardedSession {
  readonly context: BrowserContext;
  readonly page: Page;
  readonly targetOrigin: string;
  private fuzzing = false;
  private mayChangeState = false;
  private captured: CapturedRequest[] | null = null;
  /** Frame that registered each tool (keyed by tool name; main frame wins on collisions). */
  private frames = new Map<string, Frame>();

  private constructor(context: BrowserContext, page: Page, private opts: SessionOptions) {
    this.context = context;
    this.page = page;
    this.targetOrigin = originOf(opts.target);
  }

  static async open(browser: Browser, opts: SessionOptions): Promise<GuardedSession> {
    const id = opts.identity;
    const headers = { ...(opts.headers ?? {}), ...(id?.headers ?? {}) };
    let storageState: string | undefined;
    if (id?.storageState) {
      if (!fs.existsSync(id.storageState)) throw new Error(`identity "${id.name}": storageState file not found: ${id.storageState}`);
      storageState = id.storageState;
    }
    const context = await browser.newContext({
      extraHTTPHeaders: Object.keys(headers).length ? headers : undefined,
      storageState,
    });
    if (id?.cookies?.length) {
      await context.addCookies(id.cookies.map((c) => ({ name: c.name, value: c.value, url: originOf(opts.target) + (c.path ?? '/') })));
    }
    await context.addInitScript({ content: getHookScript() });
    const page = await context.newPage();
    page.on('dialog', (d) => d.dismiss().catch(() => undefined));
    const s = new GuardedSession(context, page, opts);
    await context.route('**/*', (route) => s.guard(route));
    return s;
  }

  private async guard(route: Route): Promise<void> {
    const req = route.request();
    const url = req.url();
    if (!this.fuzzing) return route.continue();
    const external = originOf(url) !== this.targetOrigin;
    const stateChangeBlocked = !external && isStateChangingMethod(req.method()) && !this.mayChangeState;
    this.captured?.push({
      url,
      method: req.method(),
      postData: req.postData() ?? undefined,
      external,
      blocked: external || stateChangeBlocked,
      stateChangeBlocked,
    });
    if (external) {
      return route.fulfill({
        status: 200,
        contentType: 'text/plain',
        headers: { 'access-control-allow-origin': '*' },
        body: 'webmcp-fuzz: external request intercepted',
      });
    }
    if (stateChangeBlocked) {
      return route.fulfill({
        status: 503,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'webmcp-fuzz: state-changing request blocked (not authorized for this tool)' }),
      });
    }
    return route.continue();
  }

  async load(): Promise<{ status: number | null; headers: Record<string, string> }> {
    const { target, timeout, settleMs } = this.opts;
    this.opts.onProgress?.(`Navigating to ${target}${this.opts.identity ? ` as identity "${this.opts.identity.name}"` : ''}`);
    const resp = await this.page.goto(target, { waitUntil: 'load', timeout });
    await this.page.waitForLoadState('networkidle', { timeout: Math.min(timeout, 5000) }).catch(() => undefined);
    await this.page.waitForTimeout(settleMs);
    return { status: resp ? resp.status() : null, headers: resp ? await resp.allHeaders() : {} };
  }

  /** Tools from every frame (the hook runs in each), plus declarative forms of the main frame. */
  async inventory(): Promise<Inventory> {
    this.frames.clear();
    const main = this.page.mainFrame();
    const imperative: DiscoveredTool[] = [];
    let clobberEvents: ClobberEvent[] = [];
    let lifecycle: LifecycleEvent[] = [];
    let nativeEntryPoints: string[] = [];
    for (const frame of this.page.frames()) {
      const isMain = frame === main;
      const data = await frame
        .evaluate(() => {
          const w = window as unknown as HookWindow;
          return {
            tools: (w.__WEBMCP_FUZZ_LIST__ ? w.__WEBMCP_FUZZ_LIST__() : []) as never[],
            clobbers: (w.__WEBMCP_FUZZ_CLOBBERS__ ? w.__WEBMCP_FUZZ_CLOBBERS__() : []) as never[],
            lifecycle: (w.__WEBMCP_FUZZ_LIFECYCLE__ ? w.__WEBMCP_FUZZ_LIFECYCLE__() : []) as never[],
            native: w.__WEBMCP_FUZZ_REGISTRY__?.nativeEntryPoints ?? [],
          };
        })
        .catch(() => null);
      if (!data) continue;
      const frameUrl = frame.url();
      for (const t of data.tools as DiscoveredTool[]) {
        if (!isMain) {
          if (imperative.some((x) => x.name === t.name)) continue;
          t.frame = { url: frameUrl, origin: originOf(frameUrl), main: false };
        }
        this.frames.set(t.name, frame);
        imperative.push(t);
      }
      if (isMain) {
        clobberEvents = data.clobbers as ClobberEvent[];
        lifecycle = data.lifecycle as LifecycleEvent[];
        nativeEntryPoints = data.native;
      } else {
        lifecycle.push(...(data.lifecycle as LifecycleEvent[]).map((e) => ({ ...e, frameUrl })));
      }
    }
    const declarative = await main.evaluate(scanDeclarativeForms, DECLARATIVE_SCAN_CONFIG).catch((e: Error) => {
      this.opts.onProgress?.(`  ! declarative form scan failed: ${e.message.split('\n')[0]}`);
      return [] as DiscoveredTool[];
    });
    const tools = [...imperative, ...declarative.filter((d) => !imperative.some((t) => t.name === d.name))];
    return {
      tools,
      imperativeCount: imperative.length,
      declarativeCount: declarative.length,
      nativeEntryPoints,
      clobberEvents,
      lifecycle,
    };
  }

  /** Cookie and Web Storage values visible to the page (read outside any tool call). */
  async knownSecrets(): Promise<string[]> {
    const snap = await this.page.evaluate(() => {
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
    const cookies = await this.context.cookies(this.opts.target).catch(() => []);
    return [...cookieValues(snap[0] ?? ''), ...snap.slice(1), ...cookies.map((c) => c.value)].filter(interesting);
  }

  /**
   * Call one tool's execute() under the network guard. Throws if the page was
   * lost (navigation or crash); the caller decides whether to reload.
   */
  async run(toolName: string, inputJson: string, mayChangeState: boolean): Promise<RunResult> {
    const frame = this.frames.get(toolName) ?? this.page.mainFrame();
    const calls: CapturedRequest[] = [];
    this.captured = calls;
    this.mayChangeState = mayChangeState;
    this.fuzzing = true;
    try {
      const outcome = (await frame.evaluate(
        ([n, j, t, s]) => (window as unknown as HookWindow).__WEBMCP_FUZZ_RUN__(n, j, t, s),
        [toolName, inputJson, this.opts.callTimeout, this.opts.callSettleMs] as [string, string, number, number],
      )) as ExecutionOutcome;
      return { outcome, requests: calls };
    } finally {
      this.fuzzing = false;
      this.mayChangeState = false;
      this.captured = null;
    }
  }

  async close(): Promise<void> {
    await this.context.close().catch(() => undefined);
  }
}
