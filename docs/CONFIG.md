# Config file

`webmcp-fuzz --config webmcp-fuzz.config.json` reads every scan option from a JSON file. Flags given on the command line override the file. A full example is in [examples/webmcp-fuzz.config.json](../examples/webmcp-fuzz.config.json).

The loader is strict:

- **Unknown keys are an error**, so a typo such as `allowStateChange` cannot silently drop a setting.
- **`${NAME}` is replaced by the environment variable `NAME`**, so credentials can come from CI secrets instead of the file. A variable that is not set is an error, never an empty string.
- **Relative paths** (`output`, `htmlOutput`, `markdownOutput`, `baseline`, `compare`, `traceOutput`, `storageState`) are resolved against the config file's folder.
- **Keys `$schema` and `//`** are ignored, so they can be used for comments.

The safety rules are the same as on the command line:

- `active`, `allowStateChanges` and `confirmTarget` follow the [execution policy](../README.md#safe-execution).
- `identities` and `chains` need `active: true`.
- On a host other than loopback, `*.localhost`, `*.test` or `file:`, `allowStateChanges` also needs `confirmTarget`.

## Keys

| Key | Type | CLI flag |
| --- | --- | --- |
| `url` | string | positional argument |
| `active` | boolean | `--active` |
| `allowStateChanges` | boolean | `--allow-state-changes` |
| `confirmTarget` | string | `--confirm-target` |
| `chains` | boolean | `--chains` |
| `maxChains` | number | `--max-chains` |
| `traceOutput` | path | `--trace-output` |
| `seed` | number | `--seed` |
| `mutations` | number | `--mutations` |
| `identities` | array (see below) | config only |
| `anonymous` | boolean (default `true` when identities are set) | config only |
| `headers` | object of strings | `--headers` |
| `tools` | array of strings | `--tools` |
| `timeout`, `callTimeout` | number (ms) | `--timeout`, `--call-timeout` |
| `format` | `table`, `json`, `sarif`, `html`, `markdown` | `--format` |
| `output`, `htmlOutput`, `markdownOutput` | path | `--output`, `--html-output`, `--markdown-output` |
| `failOn` | `critical` … `info`, `none` | `--fail-on` |
| `baseline` | path | `--baseline` |
| `compare` | path | `--compare` |
| `headless` | boolean | `--headless` |

## Test identities

Authorization testing uses only the identities you declare. Use dedicated test accounts on a test system, never real users.

```json
"identities": [
  {
    "name": "alice",
    "cookies": [{ "name": "session", "value": "${ALICE_SESSION}" }],
    "markers": ["alice@example.test", "ACCT-ALICE-PRIVATE"]
  },
  {
    "name": "bob",
    "headers": { "Authorization": "Bearer ${BOB_TOKEN}" },
    "markers": ["bob@example.test"]
  },
  {
    "name": "admin",
    "storageState": "auth/admin.json",
    "markers": ["admin-only-report-2026"]
  }
]
```

| Field | Meaning |
| --- | --- |
| `name` | 1–40 characters `[A-Za-z0-9_.-]`. `anonymous` is reserved. |
| `cookies` | Cookies set on the target origin for this identity. |
| `headers` | Extra request headers for this identity. |
| `storageState` | A Playwright [storage state](https://playwright.dev/docs/auth) file (cookies and localStorage), e.g. saved after a scripted login. |
| `markers` | **Required.** Strings (4+ characters) that occur only in this identity's private data: its email address, a unique note, an account label. They are not identifiers; identifiers are harvested automatically from tool results. |

Every identity needs at least one of `cookies`, `headers` or `storageState`. Credentials are used only to build each identity's browser context. They are never written to any report.

### How the test works

1. **Load and inventory.** The page is loaded once per identity, and once with no credentials unless `anonymous` is `false`, each in its own browser context. Tools are listed per identity. A tool that some identities do not see is reported as `WMCP-AUTHZ-002` (informational): it maps privileged tools.
2. **Harvest identifiers.** Each identity calls every tool the execution policy allows, with valid input. Identifiers (`id`, `…Id`, `…_id`, `uuid`, `key`, `number` fields) are collected from the results.
3. **Positive control.** If an identity never sees its own markers, the report warns. Leaks of that identity's data cannot be detected without them.
4. **Cross-identity calls.** Every identity, and the anonymous visitor, calls each tool that takes an identifier parameter with the identifiers harvested from the other identities.
5. **Finding.** A result containing another identity's marker, which was not part of the input, is `WMCP-AUTHZ-001`: HIGH, or CRITICAL when the caller had no credentials, with confidence `confirmed`.

### Limits

- **Consequential tools** are only called with `allowStateChanges`, as in any active scan.
- **Ownership is proven only through markers.** A tool that leaks data without returning one of the markers is not detected.
- **Endpoint-level escalation is not attempted.** A privileged tool's server endpoint is not called directly from a lower-privileged identity; `WMCP-AUTHZ-002` lists those tools for manual testing.
- **Mid-session permission revocation** is not tested.
