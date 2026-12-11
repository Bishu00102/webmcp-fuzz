# Changelog

## 0.3.0 (unreleased)

### Breaking changes

- **Scans are passive by default.** Without flags, `webmcp-fuzz` discovers and audits tools but never calls `execute()`. Add `--active` to fuzz handlers (the 0.2.x default). In the GitHub Action, set `active: 'true'`.
- **Consequential tools are no longer executed by `--active`.** Tools that are annotated `consequentialHint`/`destructiveHint`, have a state-changing verb in their name, or are `POST` forms are skipped unless `--allow-state-changes` is also given. On a host other than loopback, `*.localhost`, `*.test` or `file:`, that also needs `--confirm-target <host>`.
- **Same-origin writes are blocked during fuzzing.** `POST`/`PUT`/`PATCH`/`DELETE` to the page's own origin are answered with a 503 and never reach the server, unless the calling tool is consequential and state changes are authorized.
- **`WMCP-AUTH-001` follows the spec:** it asks for `consequentialHint: true` (legacy `destructiveHint` is still accepted). **`WMCP-AUTH-002` applies only to legacy-draft tools**, because the spec has no `requestUserInteraction()`.
- `--audit-only` is deprecated (it equals the default) and cannot be combined with `--active`.
- The `--allow-state-changes` flag without `--active`, `--confirm-target` without `--allow-state-changes`, and a mismatched `--confirm-target` exit with code 2.

Baselines recorded with 0.2.x still match: finding fingerprints (rule, tool, parameter) are unchanged.

### Added

- **Attack chains** (`--chains`, `--max-chains`, `--trace-output`, `webmcp-fuzz replay`): a tool graph from result fields to parameters, bounded 2-step chains run in isolated browser contexts under the execution policy, and new rules `WMCP-CHAIN-001` (stored XSS across tools), `WMCP-CHAIN-002` (secret reaches another origin through a second tool) and `WMCP-CHAIN-003` (stored text returned without `untrustedContentHint`).
- **Authorization testing with controlled test identities** (config file `identities`, plus an anonymous visitor): identifier harvesting, cross-identity calls, marker-based leak detection (`WMCP-AUTHZ-001`) and a per-identity tool map (`WMCP-AUTHZ-002`).
- **Config file** (`--config`) with strict validation and `${ENV}` expansion.
- **Frames:** tools registered in iframes are discovered (`WMCP-FRAME-001` for cross-origin frames); `exposedTo` registrations are listed (`WMCP-EXPO-001`).
- **Inventory comparison** (`--compare`): added, removed and changed tools (`WMCP-INV-001`, `WMCP-INV-002`).
- **Seeded mutation engine** (`--seed`, `--mutations`): eight schema-aware mutation kinds, deterministic per seed and tool, recorded in traces and reproduction commands.
- **`regressionTest`** on every finding: a command that fails while the finding is present.
- **Attack-surface view:** SVG graph in the HTML report (trust boundaries, data edges, chains with findings) and a Mermaid diagram in Markdown.
- `--markdown-output`; Action inputs `config`, `chains`, `compare`, `seed`, `job-summary` (Markdown report in the job summary); `url` is optional with a config file.
- Example workflows for PR scanning and scheduled scans (`docs/ci/`), a benchmark (`npm run bench`, `bench/`) and a manual benchmark workflow.
- The hook captures the spec's `title` and `outputSchema`.
- `--active`, `--allow-state-changes`, `--confirm-target`, and Action inputs `active`, `allow-state-changes`, `confirm-target`.
- Tool risk classes (`read-only`, `consequential`, `unclassified`) with reasons, and an `execution` section in every report: mode, authorization reason, executed and skipped tools, blocked requests, per-call trace.
- `WMCP-AUTH-004`: a tool not declared consequential sent a same-origin state-changing request (blocked).
- Evidence fields on every finding: stable `id`, `confidence`, `evidenceType`, `origin`, `expected`, `observed`, `impact`, `reproduction`. SARIF `precision` follows confidence.
- `--format markdown`.
- Spec semantics in the `document.modelContext` polyfill: Promise `registerTool`, InvalidStateError/SecurityError validation, `AbortSignal` unregistration, `exposedTo`, `toolchange`. Tools are labelled `spec`, `legacy-draft` or `declarative`.
- A `lifecycle` log of registrations, rejected registrations, unregistrations, replacements and clears.

### Changed

- `WMCP-PI-003` is not reported for tools that declare `untrustedContentHint`.
- Internals: browser handling moved to a reusable guarded session (`src/session.ts`).

### Fixed

- `WMCP-SSRF-001` false positive: an SSRF payload carried URL-encoded in the query string or path of a request to the app's own origin no longer counts; the payload must choose the request's host. Found by the new benchmark on two hardened fixtures.
- Wrapping a native `document.modelContext` could recurse into the hook's own wrapper; the hook now calls the browser's original methods.
- `WMCP-SSRF-001` and other observation-based findings no longer imply server-side impact; their `impact` says what was and was not proven.
