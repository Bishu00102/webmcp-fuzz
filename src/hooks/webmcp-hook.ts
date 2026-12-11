/* eslint-disable @typescript-eslint/no-explicit-any */
import { HOOK_CONFIG, HookConfig } from '../config/spec-constants';

/**
 * Pre-load WebMCP instrumentation hook.
 *
 * `webmcpHookMain` is serialised with Function.prototype.toString() and injected
 * through `page.addInitScript()`, so it runs in every frame BEFORE any page
 * script. It therefore must be completely self-contained: no imports, no
 * closures over Node-side values, and no TypeScript down-level helpers (we
 * compile to ES2022 so async/await and optional chaining stay native).
 *
 * Spec names (entry points, method names) arrive as the JSON `cfg` argument,
 * built from src/config/spec-constants.ts.
 *
 * What it does:
 *  - Wraps (or polyfills, if absent) every configured entry point so that
 *    registrations feed ONE normalized `window.__WEBMCP_FUZZ_REGISTRY__`,
 *    with a live reference to each tool's `execute` function:
 *      - `document.modelContext` (spec): `registerTool(tool, {signal, exposedTo})`
 *        returns a Promise; the polyfill applies the spec's validation
 *        (InvalidStateError / SecurityError), unregisters on signal abort and
 *        fires `toolchange`. A native object is wrapped method by method,
 *        calling the originals captured before wrapping.
 *      - legacy draft (`navigator.modelContext`, `unregisterTool`,
 *        `provideContext`, `clearContext`): synchronous, overwrite semantics.
 *  - Keeps a lifecycle log (`__WEBMCP_FUZZ_LIFECYCLE__`) of registrations,
 *    rejections, unregistrations, replacements and clears.
 *  - Records who made each call (document.currentScript / stack → script
 *    URL and origin) and logs every overwrite/removal of an existing tool
 *    for tool overwrite / clobbering detection.
 *  - Instruments fetch, XMLHttpRequest, sendBeacon, WebSocket,
 *    document.cookie and local/sessionStorage. Events are only recorded
 *    while a fuzz call is active, so normal page activity is not attributed
 *    to tools.
 *  - Installs a DOM-XSS canary (`window.__WEBMCP_XSS__`) and a
 *    MutationObserver that notices payload markup landing in the DOM.
 *  - Exposes `window.__WEBMCP_FUZZ_LIST__()` and
 *    `window.__WEBMCP_FUZZ_RUN__(name, inputJson, timeoutMs, settleMs)`
 *    for the Node-side scanner. RUN passes `{ signal, requestUserInteraction }`
 *    as execute's second argument (spec signal + legacy client) and aborts the
 *    signal on timeout. The scanner only calls RUN when its execution policy
 *    allows (see src/safety/policy.ts).
 */
export function webmcpHookMain(cfg: HookConfig): void {
  const w: any = window as any;
  if (w.__WEBMCP_FUZZ_REGISTRY__) return;

  const MAX = 2000;
  const now = () => Date.now();
  const clip = (v: unknown, n = MAX): string => {
    try {
      const s = typeof v === 'string' ? v : String(v);
      return s.length > n ? s.slice(0, n) + `…[+${s.length - n} chars]` : s;
    } catch {
      return '[unprintable]';
    }
  };

  // ---------------------------------------------------------------------------
  // Monitor state
  // ---------------------------------------------------------------------------
  const monitor: any = { active: false, events: [] as any[], xss: false, userInteraction: false, mutations: 0 };
  const log = (kind: string, detail: unknown, value?: unknown) => {
    if (!monitor.active) return;
    if (monitor.events.length > 500) return;
    monitor.events.push({
      kind,
      detail: clip(detail),
      value: value === undefined || value === null ? undefined : clip(value),
      ts: now(),
    });
  };

  const registry: any = {
    tools: Object.create(null) as Record<string, any>,
    native: false,
    nativeEntryPoints: [] as string[],
    clobbers: [] as any[],
    lifecycle: [] as any[],
    monitor,
  };
  Object.defineProperty(w, '__WEBMCP_FUZZ_REGISTRY__', { value: registry, enumerable: false });

  // ---------------------------------------------------------------------------
  // Caller provenance: which script made this call?
  // ---------------------------------------------------------------------------
  const originOf = (u: string | null): string | null => {
    if (!u) return null;
    try {
      return new URL(u, location.href).origin;
    } catch {
      return null;
    }
  };
  const callerInfo = () => {
    const stack = String(new Error().stack || '');
    let url: string | null = null;
    // Synchronous calls from a <script>: currentScript is exact.
    const cs: any = document.currentScript;
    if (cs) url = cs.src ? cs.src : location.href;
    if (!url) {
      // Async calls: take the first http(s)/file frame in the stack. The hook
      // itself is an init script with no URL, so it never matches.
      const m = stack.match(/(?:https?|file):\/\/[^\s)]+/);
      if (m) url = m[0].replace(/:\d+(?::\d+)?$/, '');
    }
    const origin = originOf(url);
    return {
      ts: now(),
      scriptUrl: url,
      scriptOrigin: origin,
      thirdParty: !!origin && origin !== 'null' && origin !== location.origin,
      stack: clip(stack, 1500),
    };
  };

  const summarize = (t: any) => ({
    api: t.meta.api,
    source: t.meta.source,
    description: clip(t.meta.description, 300),
    registration: t.meta.registration || null,
  });
  const recordClobber = (kind: string, name: string, api: string, method: string, by: any, prev: any, changed: boolean) => {
    if (registry.clobbers.length > 200) return;
    registry.clobbers.push({ kind, name, api, method, by, previous: summarize(prev), definitionChanged: changed });
  };

  const logLife = (kind: string, name: unknown, api: string, method: string, by: any, error?: string) => {
    if (registry.lifecycle.length > 500) return;
    registry.lifecycle.push({ kind, name: clip(typeof name === 'string' ? name : String(name), 200), api, method, ts: now(), by, error });
  };

  // ---------------------------------------------------------------------------
  // modelContext capture / polyfill (every configured entry point)
  // ---------------------------------------------------------------------------
  const capture = (def: any, source: string, api: string, by: any, extra: any = {}) => {
    if (!def || typeof def !== 'object' || typeof def.name !== 'string') return;
    let schema: any = null;
    try {
      schema = def.inputSchema === undefined ? null : JSON.parse(JSON.stringify(def.inputSchema));
    } catch {
      schema = null;
    }
    let outputSchema: any;
    try {
      outputSchema = def.outputSchema === undefined ? undefined : JSON.parse(JSON.stringify(def.outputSchema));
    } catch {
      outputSchema = undefined;
    }
    let annotations: any = {};
    try {
      annotations = def.annotations ? JSON.parse(JSON.stringify(def.annotations)) : {};
    } catch {
      annotations = {};
    }
    let src = '';
    try {
      src = typeof def.execute === 'function' ? Function.prototype.toString.call(def.execute) : '';
    } catch {
      src = '';
    }
    const meta = {
      name: def.name,
      description: typeof def.description === 'string' ? def.description : '',
      title: typeof def.title === 'string' ? def.title : undefined,
      inputSchema: schema,
      outputSchema,
      annotations,
      api,
      source,
      registration: by,
      usesUserInteraction: /requestUserInteraction/.test(src),
      executeSource: src.slice(0, 4000),
      unregistered: false,
      registeredAt: by.ts,
      apiFlavor: extra.flavor || 'legacy-draft',
      exposedTo: Array.isArray(extra.exposedTo) && extra.exposedTo.length ? extra.exposedTo.map(String) : undefined,
      hasAbortSignal: !!extra.hasAbortSignal,
    };
    const prev = registry.tools[def.name];
    if (prev && !prev.meta.unregistered) {
      const changed =
        prev.execute !== def.execute ||
        prev.meta.description !== meta.description ||
        JSON.stringify(prev.meta.inputSchema) !== JSON.stringify(schema);
      recordClobber('overwrite', def.name, api, source, by, prev, changed);
      logLife('replaced', def.name, api, source, by);
    } else {
      logLife('registered', def.name, api, source, by);
    }
    registry.tools[def.name] = { def, execute: def.execute, meta };
  };

  const markUnregistered = (name: string) => {
    const t = registry.tools[name];
    if (t) t.meta.unregistered = true;
  };

  const M = cfg.methods;
  const NAME_RE = new RegExp(cfg.toolNamePattern);
  const trustworthyOrigin = (o: string): boolean => {
    try {
      const u = new URL(o);
      if (u.protocol === 'https:' || u.protocol === 'wss:') return true;
      const h = u.hostname.replace(/^\[|\]$/g, '');
      return (u.protocol === 'http:' || u.protocol === 'ws:') && (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127\./.test(h));
    } catch {
      return false;
    }
  };

  const makeHooked = (api: string, target: any, fireChange: () => void) => {
    // Capture the browser's own methods BEFORE they are replaced: looking them up
    // on `target` at call time would find our wrappers and recurse forever.
    const orig: any = Object.create(null);
    if (target) {
      for (const k of Object.values(M)) {
        try {
          if (typeof target[k] === 'function') orig[k] = target[k];
        } catch {
          /* ignore */
        }
      }
    }
    const call = (m: string, args: any[]) => (typeof orig[m] === 'function' ? orig[m].apply(target, args) : undefined);
    const isSpec = api === cfg.specEntryPoint;

    // Spec unregistration path: aborting the registration's signal.
    const watchSignal = (def: any, signal: any) => {
      if (!signal || typeof signal.addEventListener !== 'function') return;
      signal.addEventListener(
        'abort',
        () => {
          const t = registry.tools[def.name];
          if (!t || t.def !== def || t.meta.unregistered) return;
          const by = callerInfo();
          const regOrigin = t.meta.registration && t.meta.registration.scriptOrigin;
          if (by.scriptOrigin && regOrigin && by.scriptOrigin !== regOrigin) {
            recordClobber('unregistered', def.name, api, 'signal.abort', by, t, false);
          }
          markUnregistered(def.name);
          logLife('unregistered', def.name, api, 'signal.abort', by);
          fireChange();
        },
        { once: true },
      );
    };

    /** registerTool() with the spec's validation and Promise semantics. */
    const specRegister = (def: any, options: any) => {
      const by = callerInfo();
      const name = def && def.name;
      const reject = (errName: string, msg: string, reason?: any) => {
        logLife('rejected', name, api, 'registerTool', by, errName);
        return Promise.reject(reason !== undefined ? reason : new DOMException(msg, errName));
      };
      if (!def || typeof def !== 'object') return reject('TypeError', 'tool must be an object', new TypeError('tool must be an object'));
      if (typeof def.execute !== 'function') return reject('TypeError', 'execute is required', new TypeError('execute is required'));
      if (typeof name !== 'string' || !NAME_RE.test(name)) return reject('InvalidStateError', `invalid tool name ${JSON.stringify(name)}`);
      const existing = registry.tools[name];
      if (existing && !existing.meta.unregistered) return reject('InvalidStateError', `a tool named "${name}" is already registered`);
      if (typeof def.description !== 'string' || def.description === '') return reject('InvalidStateError', 'description must not be empty');
      const signal = options && options.signal;
      if (signal && signal.aborted) return reject(signal.reason && signal.reason.name ? String(signal.reason.name) : 'AbortError', 'signal already aborted', signal.reason);
      const exposedTo = options && Array.isArray(options.exposedTo) ? options.exposedTo : [];
      for (const o of exposedTo) {
        if (!trustworthyOrigin(String(o))) return reject('SecurityError', `exposedTo origin ${String(o)} is not potentially trustworthy`);
      }
      capture(def, 'registerTool', api, by, { flavor: 'spec', exposedTo, hasAbortSignal: !!signal });
      watchSignal(def, signal);
      fireChange();
      return new Promise((resolve) => setTimeout(() => resolve(undefined), 0));
    };

    /** Native spec implementation: record what the browser accepted or rejected. */
    const nativeSpecRegister = (def: any, options: any) => {
      const by = callerInfo();
      const name = def && def.name;
      let p: any;
      try {
        p = call(M.registerTool, [def, options]);
      } catch (e: any) {
        logLife('rejected', name, api, 'registerTool', by, e && e.name ? String(e.name) : 'Error');
        throw e;
      }
      return Promise.resolve(p).then(
        (v: any) => {
          const signal = options && options.signal;
          capture(def, 'registerTool', api, by, {
            flavor: 'spec',
            exposedTo: options && Array.isArray(options.exposedTo) ? options.exposedTo : [],
            hasAbortSignal: !!signal,
          });
          watchSignal(def, signal);
          return v;
        },
        (e: any) => {
          logLife('rejected', name, api, 'registerTool', by, e && e.name ? String(e.name) : 'Error');
          throw e;
        },
      );
    };

    /** Legacy-draft registerTool(): synchronous, last registration wins, returns a handle. */
    const legacyRegister = (def: any) => {
      capture(def, 'registerTool', api, callerInfo(), { flavor: 'legacy-draft' });
      const ret: any = call(M.registerTool, [def]);
      const name = def && def.name;
      if (ret && typeof ret.unregister === 'function') {
        const u = ret.unregister.bind(ret);
        ret.unregister = () => {
          markUnregistered(name);
          logLife('unregistered', name, api, 'handle.unregister', callerInfo());
          return u();
        };
        return ret;
      }
      return ret !== undefined ? ret : { unregister: () => hooked[M.unregisterTool](name) };
    };

    const hooked: any = {
      [M.registerTool](def: any, options?: any) {
        if (!isSpec) return legacyRegister(def);
        return typeof orig[M.registerTool] === 'function' ? nativeSpecRegister(def, options) : specRegister(def, options);
      },
      [M.unregisterTool](name: string) {
        const t = registry.tools[name];
        const by = callerInfo();
        if (t && !t.meta.unregistered) {
          const regOrigin = t.meta.registration && t.meta.registration.scriptOrigin;
          if (by.scriptOrigin && regOrigin && by.scriptOrigin !== regOrigin) {
            recordClobber('unregistered', name, api, 'unregisterTool', by, t, false);
          }
          logLife('unregistered', name, api, 'unregisterTool', by);
        }
        markUnregistered(name);
        fireChange();
        return call(M.unregisterTool, [name]);
      },
      [M.provideContext](ctx: any) {
        const by = callerInfo();
        const tools = ctx && Array.isArray(ctx.tools) ? ctx.tools : [];
        const incoming = new Set(tools.map((t: any) => t && t.name));
        // provideContext replaces the previously *provided* tool set; tools
        // registered with registerTool survive unless overwritten by name.
        for (const k of Object.keys(registry.tools)) {
          const t = registry.tools[k];
          if (t.meta.source === 'provideContext' && !t.meta.unregistered && !incoming.has(k)) {
            recordClobber('removed', k, api, 'provideContext', by, t, false);
            markUnregistered(k);
            logLife('unregistered', k, api, 'provideContext', by);
          }
        }
        for (const t of tools) capture(t, 'provideContext', api, by, { flavor: 'legacy-draft' });
        fireChange();
        return call(M.provideContext, [ctx]);
      },
      [M.clearContext]() {
        const by = callerInfo();
        for (const k of Object.keys(registry.tools)) {
          const t = registry.tools[k];
          if (!t.meta.unregistered) {
            recordClobber('cleared', k, api, 'clearContext', by, t, false);
            logLife('cleared', k, api, 'clearContext', by);
          }
          markUnregistered(k);
        }
        fireChange();
        return call(M.clearContext, []);
      },
    };
    return hooked;
  };

  for (const entry of cfg.entryPoints) {
    const [hostName, prop] = entry.split('.');
    const host: any = w[hostName];
    if (!host || !prop) continue;
    let existing: any;
    try {
      existing = host[prop];
    } catch {
      existing = undefined;
    }
    if (existing) {
      registry.native = true;
      registry.nativeEntryPoints.push(entry);
      // Native objects fire their own toolchange events.
      const hooked = makeHooked(entry, existing, () => undefined);
      for (const k of Object.keys(hooked)) {
        // Only wrap methods the browser actually implements, so page feature
        // detection (e.g. `'provideContext' in document.modelContext`) is unchanged.
        if (typeof existing[k] !== 'function') continue;
        try {
          Object.defineProperty(existing, k, { value: hooked[k], configurable: true, writable: true });
        } catch {
          /* frozen object: best effort */
        }
      }
    } else {
      // Polyfill so sites that feature-detect still register their tools. It is an
      // EventTarget that fires "toolchange" like the spec's ModelContext. Legacy-draft
      // methods stay available so pages written for older drafts can be tested.
      const poly: any = new EventTarget();
      let onchange: any = null;
      Object.defineProperty(poly, 'ontoolchange', {
        get: () => onchange,
        set: (v: any) => {
          onchange = typeof v === 'function' ? v : null;
        },
        configurable: true,
      });
      const fire = () => {
        try {
          const ev = new Event('toolchange');
          poly.dispatchEvent(ev);
          if (onchange) onchange.call(poly, ev);
        } catch {
          /* listener errors are the page's problem */
        }
      };
      const hooked = makeHooked(entry, undefined, fire);
      for (const k of Object.keys(hooked)) Object.defineProperty(poly, k, { value: hooked[k], configurable: true, writable: true });
      Object.defineProperty(poly, Symbol.toStringTag, { value: 'ModelContext' });
      try {
        Object.defineProperty(Object.getPrototypeOf(host), prop, {
          get: () => poly,
          configurable: true,
          enumerable: true,
        });
      } catch {
        try {
          Object.defineProperty(host, prop, { value: poly, configurable: true });
        } catch {
          /* ignore */
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Network instrumentation
  // ---------------------------------------------------------------------------
  const abs = (u: unknown): string => {
    try {
      return new URL(String(u), location.href).href;
    } catch {
      return String(u);
    }
  };

  const origFetch = w.fetch;
  if (typeof origFetch === 'function') {
    w.fetch = function (this: any, input: any, init?: any) {
      try {
        const url = typeof input === 'string' ? input : input && input.url ? input.url : String(input);
        const method = (init && init.method) || (input && input.method) || 'GET';
        const body = init && typeof init.body === 'string' ? init.body : undefined;
        // Log the raw URL: the browser normalises "../" away before the request hits the wire.
        log('fetch', `${String(method).toUpperCase()} ${String(url)} -> ${abs(url)}`, body);
      } catch {
        /* ignore */
      }
      return origFetch.apply(this, arguments as any);
    };
  }

  const XHR = w.XMLHttpRequest;
  if (XHR && XHR.prototype) {
    const oOpen = XHR.prototype.open;
    const oSend = XHR.prototype.send;
    XHR.prototype.open = function (this: any, method: string, url: string) {
      this.__wmf = { method, url: `${String(url)} -> ${abs(url)}` };
      return oOpen.apply(this, arguments as any);
    };
    XHR.prototype.send = function (this: any, body?: any) {
      const m = this.__wmf || {};
      log('xhr', `${String(m.method || 'GET').toUpperCase()} ${m.url}`, typeof body === 'string' ? body : undefined);
      return oSend.apply(this, arguments as any);
    };
  }

  if (navigator.sendBeacon) {
    const oBeacon = navigator.sendBeacon.bind(navigator);
    try {
      (navigator as any).sendBeacon = (url: string, data?: any) => {
        log('beacon', `POST ${abs(url)}`, typeof data === 'string' ? data : undefined);
        return oBeacon(url, data);
      };
    } catch {
      /* ignore */
    }
  }

  const OWS = w.WebSocket;
  if (typeof OWS === 'function') {
    const Wrapped: any = function (this: any, url: string, protocols?: any) {
      log('websocket', `CONNECT ${abs(url)}`);
      return protocols === undefined ? new OWS(url) : new OWS(url, protocols);
    };
    Wrapped.prototype = OWS.prototype;
    for (const k of ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED']) Wrapped[k] = OWS[k];
    w.WebSocket = Wrapped;
  }

  // ---------------------------------------------------------------------------
  // Storage & cookie instrumentation
  // ---------------------------------------------------------------------------
  const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
  if (cookieDesc && cookieDesc.get && cookieDesc.set) {
    const cg = cookieDesc.get;
    const cs = cookieDesc.set;
    Object.defineProperty(Document.prototype, 'cookie', {
      configurable: true,
      enumerable: cookieDesc.enumerable,
      get(this: Document) {
        const v = cg.call(this);
        log('cookie-read', 'document.cookie', v);
        return v;
      },
      set(this: Document, v: string) {
        log('cookie-write', 'document.cookie =', v);
        cs.call(this, v);
      },
    });
  }

  const SP: any = w.Storage && w.Storage.prototype;
  const storageName = (s: any): string => {
    try {
      if (s === w.__wmfLocal) return 'localStorage';
      if (s === w.__wmfSession) return 'sessionStorage';
    } catch {
      /* ignore */
    }
    return 'storage';
  };
  if (SP) {
    const oGet = SP.getItem;
    const oSet = SP.setItem;
    const oKey = SP.key;
    SP.getItem = function (this: any, k: string) {
      const v = oGet.call(this, k);
      log('storage-read', `${storageName(this)}.getItem(${JSON.stringify(k)})`, v);
      return v;
    };
    SP.setItem = function (this: any, k: string, v: string) {
      log('storage-write', `${storageName(this)}.setItem(${JSON.stringify(k)})`, v);
      return oSet.call(this, k, v);
    };
    SP.key = function (this: any, i: number) {
      const v = oKey.call(this, i);
      log('storage-read', `${storageName(this)}.key(${i})`, v);
      return v;
    };
  }

  // Proxy property-style access (localStorage.token / localStorage['x']).
  const wrapStorage = (prop: 'localStorage' | 'sessionStorage', alias: string) => {
    const desc =
      Object.getOwnPropertyDescriptor(w, prop) || Object.getOwnPropertyDescriptor(Object.getPrototypeOf(w), prop);
    if (!desc || !desc.get) return;
    const getter = desc.get;
    let cached: any = null;
    let real: any = null;
    Object.defineProperty(w, prop, {
      configurable: true,
      enumerable: true,
      get() {
        const r = getter.call(w); // may throw SecurityError on opaque origins: let it.
        if (r !== real) {
          real = r;
          w[alias] = r;
          cached = new Proxy(r, {
            get(target: any, p: any) {
              const v = Reflect.get(target, p, target);
              if (typeof v === 'function') return v.bind(target);
              if (typeof p === 'string' && !(p in SP)) {
                log('storage-read', `${prop}.${p}`, v);
              }
              return v;
            },
            set(target: any, p: any, v: any) {
              if (typeof p === 'string') log('storage-write', `${prop}.${p} =`, v);
              return Reflect.set(target, p, v, target);
            },
            ownKeys(target: any) {
              log('storage-read', `Object.keys(${prop})`);
              return Reflect.ownKeys(target);
            },
          });
        }
        return cached;
      },
    });
  };
  try {
    wrapStorage('localStorage', '__wmfLocal');
    wrapStorage('sessionStorage', '__wmfSession');
  } catch {
    /* ignore */
  }

  // ---------------------------------------------------------------------------
  // Errors, XSS canary, DOM injection observer
  // ---------------------------------------------------------------------------
  w.addEventListener('error', (e: any) => log('error', e && e.message ? e.message : 'error event'));
  w.addEventListener('unhandledrejection', (e: any) => {
    const r = e && e.reason;
    log('unhandledrejection', r && r.message ? `${r.name || 'Error'}: ${r.message}` : String(r));
  });

  Object.defineProperty(w, '__WEBMCP_XSS__', {
    configurable: true,
    get() {
      return monitor.xss ? 1 : undefined;
    },
    set(v: unknown) {
      monitor.xss = true;
      // Record even if the call has already settled; the scanner reads monitor.xss.
      const was = monitor.active;
      monitor.active = true;
      log('dom-injection', 'XSS canary executed (window.__WEBMCP_XSS__ assigned)', v);
      monitor.active = was;
    },
  });

  try {
    const MARK = /__WEBMCP_XSS__|webmcp-fuzz-probe/;
    const mo = new MutationObserver((records) => {
      if (!monitor.active) return;
      monitor.mutations += records.length;
      for (const r of records) {
        r.addedNodes.forEach((n: any) => {
          if (n && n.nodeType === 1) {
            const html = (n as Element).outerHTML || '';
            if (MARK.test(html)) log('dom-injection', `payload markup inserted as <${n.nodeName.toLowerCase()}>`, html);
          }
        });
      }
    });
    mo.observe(document, { childList: true, subtree: true });
  } catch {
    /* ignore */
  }

  // ---------------------------------------------------------------------------
  // Scanner API
  // ---------------------------------------------------------------------------
  Object.defineProperty(w, '__WEBMCP_FUZZ_LIST__', {
    enumerable: false,
    value: () => Object.keys(registry.tools).map((k) => registry.tools[k].meta),
  });
  Object.defineProperty(w, '__WEBMCP_FUZZ_CLOBBERS__', {
    enumerable: false,
    value: () => registry.clobbers.slice(),
  });
  Object.defineProperty(w, '__WEBMCP_FUZZ_LIFECYCLE__', {
    enumerable: false,
    value: () => registry.lifecycle.slice(),
  });

  const safeStringify = (v: unknown): string => {
    if (v === undefined) return 'undefined';
    const seen = new WeakSet();
    try {
      const s = JSON.stringify(v, (_k, val) => {
        if (typeof val === 'object' && val !== null) {
          if (seen.has(val)) return '[Circular]';
          seen.add(val);
        }
        if (typeof val === 'function') return '[Function]';
        if (typeof val === 'bigint') return val.toString();
        return val;
      });
      return clip(s === undefined ? String(v) : s, 20000);
    } catch {
      return clip(String(v), 20000);
    }
  };

  Object.defineProperty(w, '__WEBMCP_FUZZ_RUN__', {
    enumerable: false,
    value: async (name: string, inputJson: string, timeoutMs: number, settleMs: number) => {
      const entry = registry.tools[name];
      const out: any = {
        ok: false,
        timedOut: false,
        durationMs: 0,
        events: [],
        xssTriggered: false,
        prototypePolluted: false,
        userInteractionRequested: false,
      };
      if (!entry || typeof entry.execute !== 'function') {
        out.errorName = 'ScannerError';
        out.errorMessage = `tool "${name}" has no callable execute()`;
        return out;
      }
      const input = inputJson === '__WEBMCP_UNDEFINED__' ? undefined : JSON.parse(inputJson);
      monitor.events = [];
      monitor.xss = false;
      monitor.userInteraction = false;
      monitor.mutations = 0;
      monitor.active = true;

      // Spec: execute(input, { signal }). Legacy drafts: execute(input, client) with
      // client.requestUserInteraction(). One object satisfies both; the signal is
      // aborted when the call times out.
      const ac = new AbortController();
      const client = {
        signal: ac.signal,
        requestUserInteraction: async (cb?: any) => {
          monitor.userInteraction = true;
          log('user-interaction', 'client.requestUserInteraction() called');
          return typeof cb === 'function' ? await cb() : undefined;
        },
      };

      const t0 = performance.now();
      let timer: any;
      const TIMEOUT = { __wmfTimeout: true };
      const timeout = new Promise((res) => {
        timer = setTimeout(() => res(TIMEOUT), timeoutMs);
      });
      try {
        const p = Promise.resolve().then(() => entry.execute.call(entry.def, input, client));
        const r = await Promise.race([p, timeout]);
        if (r === TIMEOUT) {
          out.timedOut = true;
          try {
            ac.abort(new DOMException('webmcp-fuzz call timeout', 'TimeoutError'));
          } catch {
            /* ignore */
          }
        } else {
          out.ok = true;
          out.result = safeStringify(r);
        }
      } catch (e: any) {
        out.errorName = e && e.name ? String(e.name) : typeof e;
        out.errorMessage = clip(e && e.message !== undefined ? e.message : e, 1000);
      } finally {
        clearTimeout(timer);
      }
      out.durationMs = Math.round(performance.now() - t0);

      // Let async side effects (img onerror, deferred exfil) fire. Wait the full
      // settle window only when the call touched the DOM or produced events.
      await new Promise((r) => setTimeout(r, 25));
      const busy = monitor.mutations > 0 || monitor.events.length > 0 || !out.ok;
      if (busy) await new Promise((r) => setTimeout(r, settleMs));
      monitor.active = false;

      const proto: any = Object.prototype;
      if (Object.prototype.hasOwnProperty.call(proto, 'webmcpFuzzPolluted')) {
        out.prototypePolluted = true;
        try {
          delete proto.webmcpFuzzPolluted;
        } catch {
          /* ignore */
        }
      }
      out.xssTriggered = monitor.xss;
      out.userInteractionRequested = monitor.userInteraction;
      out.events = monitor.events.slice();
      monitor.events = [];
      return out;
    },
  });
}

/** Returns the init-script source to pass to `page.addInitScript({ content })`. */
export function getHookScript(config: HookConfig = HOOK_CONFIG): string {
  return `(${webmcpHookMain.toString()})(${JSON.stringify(config)});`;
}
