/**
 * WebMCP spec surface in one place.
 *
 * The WebMCP API is still being incubated, and entry points and attribute
 * names have changed between drafts. Every name the scanner depends on lives
 * here, so following a spec change means editing this file only. These values
 * are passed into the in-page hook as JSON, so they must stay plain data.
 */

/** Imperative API entry points, as "<global>.<property>". Hooked (or polyfilled) in this order. */
export const IMPERATIVE_ENTRY_POINTS = ['document.modelContext', 'navigator.modelContext'] as const;
export type ImperativeEntryPoint = (typeof IMPERATIVE_ENTRY_POINTS)[number];

/** Methods on a ModelContext object that the hook intercepts. */
export const MODEL_CONTEXT_METHODS = {
  registerTool: 'registerTool',
  unregisterTool: 'unregisterTool',
  provideContext: 'provideContext',
  clearContext: 'clearContext',
} as const;

/** Declarative (HTML form) tool attributes. */
export const DECLARATIVE_ATTRIBUTES = {
  /** On <form>: the tool name. Its presence marks the form as a WebMCP tool. */
  toolName: 'toolname',
  /** On <form>: the tool description shown to the agent. */
  toolDescription: 'tooldescription',
  /** On <form>: lets the agent submit without a user click. */
  autoSubmit: 'toolautosubmit',
  /** On form controls: per-parameter description. */
  paramDescription: 'toolparamdescription',
  /** On form controls: per-parameter title. */
  paramTitle: 'toolparamtitle',
} as const;

/** Label used for declarative tools in reports. */
export const DECLARATIVE_API_LABEL = 'declarative-form' as const;

/**
 * Attributes on a <form> that count as an explicit human-confirmation step for
 * agent submissions (in addition to the absence of the auto-submit attribute).
 */
export const DECLARATIVE_CONFIRMATION_ATTRIBUTES = ['data-confirm', 'toolrequiresconfirmation'] as const;

/** Hidden-input names that indicate a CSRF token is present in a form. */
export const CSRF_FIELD_PATTERN = /csrf|xsrf|authenticity_token|__requestverificationtoken|anti[-_]?forgery|_token$/i;

/** Permissions-Policy feature names accepted for WebMCP tools (first one is used in remediation snippets). */
export const PERMISSIONS_POLICY_FEATURES = ['tools', 'model-context', 'webmcp'] as const;

/** Every API surface a tool can come from. */
export type ToolApi = ImperativeEntryPoint | typeof DECLARATIVE_API_LABEL;

/** Config object serialised into the in-page hook. */
export interface HookConfig {
  entryPoints: readonly string[];
  methods: typeof MODEL_CONTEXT_METHODS;
}

export const HOOK_CONFIG: HookConfig = {
  entryPoints: IMPERATIVE_ENTRY_POINTS,
  methods: MODEL_CONTEXT_METHODS,
};
