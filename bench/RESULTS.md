# Benchmark results

Measured by `npm run bench` (3 runs per case) on 2026-12-11: webmcp-fuzz 0.3.0, Node v24.19.0, Windows_NT 10.0.26300 x64, 13th Gen Intel(R) Core(TM) i7-13650HX.
Ground truth is in [manifest.json](manifest.json), written from each fixture's documented design. These are intentionally vulnerable test fixtures, not real applications: the numbers measure whether the scanner finds what the fixtures were built to contain, and whether it stays quiet on their hardened twins. They do not predict detection rates on real sites.

| Metric | Value |
|---|---|
| Expected vulnerabilities found in every run (true positives) | 45 / 45 (100.0%) |
| Expected vulnerabilities never found (false negatives) | 0 |
| Found in some runs only (flaky) | 0 |
| MEDIUM+ findings on 3 hardened twins (false positives) | 0 |
| Rules with at least one ground-truth case | 36 / 38 |

| Case | Mode | Expected found | Missed | Flaky | False positives | Other findings (unlisted) | Runtime mean (min–max) | execute() calls |
|---|---|---|---|---|---|---|---|---|
| vulnerable (legacy API mix) (`/vulnerable`) | active + state changes | 13/13 | 0 | 0 | – | 19 | 48.7 s (48.7–48.8) | 280 |
| hardened twin (`/safe`) | active + state changes | – | 0 | 0 | 0 | 0 | 17.8 s (17.2–19.0) | 76 |
| multi-tool chains (`/chains`) | active + state changes + chains | 7/7 | 0 | 0 | – | 5 | 51.0 s (51.0–51.0) | 235 |
| multi-tool chains, hardened twin (`/chains-safe`) | active + state changes + chains | – | 0 | 0 | 0 | 5 | 42.7 s (42.5–42.9) | 233 |
| authorization (IDOR, missing authentication) (`/authz`) | active + identities | 4/4 | 0 | 0 | – | 1 | 31.6 s (31.6–31.7) | 118 |
| authorization, hardened twin (`/authz-safe`) | active + identities | – | 0 | 0 | 0 | 2 | 31.7 s (31.6–31.8) | 118 |
| spec API lifecycle (`/spec`) | active | 1/1 | 0 | 0 | – | 0 | 3.5 s (3.4–3.5) | 38 |
| one tool per vulnerability class (`/classes`) | active | 16/16 | 0 | 0 | – | 7 | 95.8 s (95.7–95.8) | 337 |
| frames and exposedTo (passive) (`/frames`) | passive | 4/4 | 0 | 0 | – | 0 | 2.4 s (2.3–2.4) | 0 |

"Other findings" are findings not in the ground truth for that fixture (for example schema hardening advice, or ROB-001 crashes on malformed input). They are listed in results.json for review and are not counted as false positives; on hardened twins every MEDIUM+ finding is counted as a false positive.

Rules not covered by any ground-truth case: WMCP-INV-001, WMCP-INV-002.
