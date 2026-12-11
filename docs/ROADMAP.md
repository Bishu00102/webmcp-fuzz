# webmcp-fuzz: audit and roadmap

Status as of 2026-12-11 (v0.3.0 in the working tree, not yet released). Milestones 1–7 are implemented and tested; section 4 lists what is still missing. This file records what the audit of v0.2.1 found and the order in which the gaps are being closed. Each milestone is marked **done** only when its code, tests and docs have landed.

## 1. What v0.2.1 does well

- **Pre-load hook:** `src/hooks/webmcp-hook.ts` is injected with `addInitScript`, so it sees every registration, including who made it (script URL, origin, stack).
- **Tool overwrite detection:** clobbering events (overwrite, removal, clear) carry first-party vs third-party provenance.
- **Declarative tools:** `<form toolname>` tools are discovered and audited statically, never submitted.
- **Contained fuzzing:** schema-aware fuzz cases (XSS canary, prototype-pollution canary, traversal, URL injection, prompt-injection echo, type confusion, boundaries). External requests are intercepted and never leave the browser during a fuzz call.
- **CI-ready output:** table, JSON, SARIF 2.1.0 (fingerprints, `security-severity`) and HTML reports; `--baseline` suppression; `--fail-on` exit codes; a composite GitHub Action.
- **Tests:** 52 unit and integration tests against a vulnerable and a hardened fixture. All pass (107 s locally).

## 2. Audit findings

### Safety (highest priority)

| # | Finding | Evidence |
|---|---|---|
| S1 | **Active execution was the default.** Without `--audit-only`, every imperative tool's `execute()` ran with valid and hostile inputs against any URL, including production. Only *cross-origin* requests were intercepted; same-origin state-changing requests reached the real server. | The fixture's `transferFunds` incremented `state.transfers` during a default scan. |
| S2 | **No authorization gate.** Nothing distinguished a local test app from a third party's production site. | `src/cli.ts` accepted any http(s) URL for active fuzzing. |
| S3 | **No state-change containment.** A tool that claimed `readOnlyHint: true` but sent `POST /api/...` was executed without restriction. | `scanner.ts` routed same-origin requests with `route.continue()`. |

### Spec drift

Checked against the WebMCP draft of 10 Dec 2026 (https://webmachinelearning.github.io/webmcp/):

- **Entry point:** the spec entry point is `document.modelContext` only.
- **ModelContext IDL:** `registerTool(tool, { signal, exposedTo })` returns a Promise. Unregistration happens by aborting `signal`. `getTools()`, `executeTool()` and the `toolchange`, `toolactivated` and `toolcancel` events exist. `unregisterTool`, `provideContext` and `clearContext` are not in the spec IDL.
- **`execute` signature:** the spec signature is `execute(input, { signal })`. There is no `client.requestUserInteraction()` in the spec IDL.
- **Annotations:** the spec defines `readOnlyHint`, `untrustedContentHint`, `consequentialHint` and `debugging`. It has no `destructiveHint`, `idempotentHint` or `openWorldHint`.
- **Declarative attributes:** they are in an explainer, not the spec.

What this means for v0.2.1:

- **D1.** `WMCP-AUTH-001` required `destructiveHint: true`, so a spec-conformant tool marked `consequentialHint: true` was still flagged. That is a false positive.
- **D2.** The hook ignored `options.signal` and `options.exposedTo`. A tool withdrawn through its AbortSignal was still listed and fuzzed, and cross-origin exposure was invisible.
- **D3.** The legacy surfaces (`navigator.modelContext`, `provideContext`, `clearContext`, `unregisterTool`, `requestUserInteraction`) were presented as current. They must stay supported for early-preview sites, but be labelled as legacy.

### Evidence and accuracy

- **E1.** Findings had no ID, confidence, evidence type, origin, reproduction steps, or expected vs observed behaviour.
- **E2.** `WMCP-SSRF-001` was titled as SSRF, but it only observes a request issued *by the page in the browser*. It is a client-side request to an agent-chosen URL. Server-side SSRF is never verified.
- **E3.** Name-heuristic rules (`AUTH-001/002/003`) were reported at HIGH with no indication that they are inferred from a tool name.

### Missing capability

- **F1. Single-call fuzzing.** Each call is independent, with no multi-tool sequences and no state diffing. All cases share one page, so state left by one case can affect the next.
- **F2. Main-frame discovery only.** The hook runs in every frame, but the scanner lists tools only from the main frame, so iframe-exposed tools are not reported.
- **F3. Lifecycle.** There is no lifecycle timeline (no `toolchange`) and no inventory diff between scans.
- **F4. Fixed payloads.** There is no seed, so there is nothing to reproduce from. Missing mutation classes: missing required fields, unicode, deep nesting, encodings, oversized arrays.
- **F5. Identities.** There are no test identities, so authentication and authorization testing (IDOR, horizontal or vertical escalation) is impossible.
- **F6. Reporting gaps.** There is no Markdown report, no benchmark suite and no measured detection rates.

## 3. Milestones

### Milestone 1: safe execution, spec alignment, evidence-based findings (**done**, v0.3.0)

Shipped (code, tests and docs):

- **Passive by default.** Nothing is executed without `--active`. `--audit-only` is a deprecated alias for passive and is refused together with `--active`.
- **Risk classification** (`src/safety/policy.ts`): every tool is `read-only`, `consequential` or `unclassified`, with reasons. `--active` executes only read-only and unclassified tools.
- **State-change gate.** Consequential tools run only with `--active --allow-state-changes`. That is accepted without more confirmation only for loopback, `*.localhost`, `*.test` and `file:` targets; any other host must be typed back with `--confirm-target <host>`. Bad combinations exit 2 before a browser starts.
- **Containment.** During a call, cross-origin requests are stubbed and same-origin `POST`/`PUT`/`PATCH`/`DELETE` are blocked (503) unless the tool is consequential and state changes are authorized. A tool that is not authorized to change state but sends one is reported as `WMCP-AUTH-004` (HIGH when it claims `readOnlyHint`), with the blocked request as evidence.
- **Execution log.** `execution` in the report: mode, the reason state changes were authorized, classifications, executed and skipped tools (with reasons), blocked requests and a per-call trace.
- **Spec alignment.**
  - `consequentialHint` satisfies `WMCP-AUTH-001` (legacy `destructiveHint` still accepted).
  - `WMCP-AUTH-002` (`requestUserInteraction`) applies to legacy-draft tools only.
  - The `document.modelContext` polyfill implements spec `registerTool` validation (InvalidStateError / SecurityError), Promise results, `AbortSignal` unregistration and `toolchange`.
  - On a native implementation the hook wraps only the methods that exist and calls the originals.
  - `execute` receives `{ signal, requestUserInteraction }`.
  - Each tool is labelled `spec`, `legacy-draft` or `declarative`.
- **Lifecycle log.** Registrations, rejected registrations (with the DOMException name), unregistrations, replacements and clears.
- **Evidence model.** Every finding has a stable `id`, `confidence` (`confirmed` / `firm` / `tentative`), `evidenceType` (`static-analysis` / `header-analysis` / `browser-observation` / `confirmed-impact`), `origin`, `expected`, `observed`, `impact` and `reproduction` (mode, input, steps, CLI command). `WMCP-SSRF-001` keeps its ID and title for baseline compatibility; its `impact` states that only a browser-side request was observed and server-side SSRF is not proven. SARIF `precision` follows confidence.
- **Markdown output.** `--format markdown`.
- **GitHub Action.** New inputs `active`, `allow-state-changes`, `confirm-target`; the smoke workflow scans with `active: 'true'` and checks for `WMCP-AUTH-004`.
- **Tests.** 78 pass (36 unit, 42 integration), about 3 min locally. They include security-regression tests that prove with server-side counters that passive and `--active` scans cause no writes, a spec-only lifecycle fixture, and the hook over an emulated native `document.modelContext`.

Measured on the vulnerable fixture: the 0.2.1 default made 182 `execute()` calls and 50 real `POST /api/transfer` requests. The 0.3.0 default makes 0 calls; `--active` makes 130 calls and 0 transfers.

Not done in this milestone, moved later:

- The spec's `getTools()`, `executeTool()` and `waitForToolsUntil()` are not polyfilled, and `toolactivated` / `toolcancel` are not observed (Milestone 4).
- In-page state (DOM, storage) changed by an unclassified tool is not rolled back between cases (Milestone 2's fresh-context runs fix this).
- `untrustedContentHint` is captured but no rule uses it yet (Milestone 2, prompt injection through tool outputs).

### Milestone 2: stateful attack-chain engine (**done**)

- **Graph** (`src/chains/graph.ts`): edges from result fields to parameters, from the spec `outputSchema` and from results observed with valid input. Tools are tagged `consequential`, `returns-secret`, `external-network`, `reads-storage`, `writes-dom`, `untrusted-content` and `iframe`.
- **Generation:** bounded 2-step chains (`--max-chains`, default 20), data-linked pairs first. Kinds:
  - second-order injection: a canary carrying an HTML payload and injection text, written into free-text parameters;
  - secret flow: a returned secret bound into a sink that contacts another origin.
- **Execution** (`src/chains/engine.ts`): one fresh browser context per chain, the same execution policy and network guard as single calls. A chain is skipped as a whole when any step is not allowed.
- **Findings** need an effect the steps did not produce alone: `WMCP-CHAIN-001`, `002` and `003`. Each finding carries a reproduction with the chain ID and a `replay` regression command.
- **Replay:** `--trace-output` and `webmcp-fuzz replay` (exit 1 while it reproduces). Trace files are validated (format, version, at most 5 steps).
- **Not done:** chains longer than 2 steps are not generated (the runner and replay accept up to 5), and there is no state diffing beyond the canary, secret and DOM observations.

### Milestone 3: identities and authorization testing (**done**)

- Identities come from the config file: cookies, headers or `storageState`, plus markers, and an anonymous visitor by default.
- The tester builds per-identity tool inventories (`WMCP-AUTHZ-002`), harvests identifiers, runs a positive control on own markers, makes cross-identity calls, and reports marker leaks as `WMCP-AUTHZ-001` (CRITICAL when anonymous).
- Credentials are never written to reports; tests assert this.
- **Not done:** direct calls to privileged endpoints (vertical escalation is mapped, not exploited) and permission revocation mid-session.

### Milestone 4: lifecycle, frames and inventory diff (**done**)

- Tools are discovered in all frames; `WMCP-FRAME-001` reports cross-origin frames and `WMCP-EXPO-001` reports `exposedTo`.
- Frame lifecycle events are recorded with `frameUrl`.
- `--compare` reports added, removed and changed tools; handler source is excluded.
- **Not done:** the spec's `toolactivated` / `toolcancel` events are not observed, and `getTools()` / `executeTool()` / `waitForToolsUntil()` are not polyfilled. There is no dedicated finding for tools that change after first use within one page load; the lifecycle log shows them.

### Milestone 5: seeded mutation engine (**done**)

- mulberry32 PRNG seeded per (seed, tool name).
- Eight mutation kinds: missing-required, extra-property, deep-nesting, unicode, oversized-array, numeric-edge, encoding, duplicate-key.
- Every case label records the seed and case ID. `--seed` appears in reproduction commands.
- Determinism is unit- and integration-tested.

### Milestone 6: benchmark suite (**done**)

- `bench/manifest.json` holds the ground truth from fixture design for 9 cases, 3 of them hardened twins.
- `npm run bench` measures TP, FN, flaky detections, FP (MEDIUM+ on hardened twins), rule coverage and runtime.
- Results are written to `bench/results.json` and `bench/RESULTS.md`, and a manual GitHub workflow keeps them as an artifact.
- **Not covered by ground truth:** the rules listed at the end of `bench/RESULTS.md`.

### Milestone 7: attack-surface view and CI (**done**)

- SVG attack surface in the HTML report and a Mermaid diagram in Markdown (`src/reporters/surface.ts`), with no CLI dependency.
- Chains, authorization, inventory-diff and regression-test sections in all report formats; SARIF run properties for chains and authorization.
- Config file (`docs/CONFIG.md`).
- Action inputs `config`, `chains`, `compare`, `seed`, `job-summary`; smoke jobs for identities-from-config and chains.
- Example PR-scan and scheduled-scan workflows in `docs/ci/`.

## 4. Known gaps (next work)

1. **Longer chains and state diffing:**
   - generate 3-step chains where a middle tool transforms data;
   - snapshot DOM, storage and same-origin GET responses around each step, to report state changes no single call made.
2. **Vertical escalation:** record the endpoints privileged tools call, while running as the privileged identity, and replay them as lower identities. This needs `--allow-state-changes` for non-GET endpoints.
3. **Spec surface:**
   - observe `toolactivated` / `toolcancel`;
   - polyfill `getTools()` / `executeTool()` once the spec stabilises;
   - report tools whose definition changes after they were first listed in the same page load.
4. **Benchmark breadth:** ground truth for the rules not yet covered. Real-world-style fixtures (SPA frameworks, lazy registration after navigation).
5. **CI verification:** the GitHub Action and workflow examples have only been validated by replaying their commands locally; run them on GitHub Actions.
