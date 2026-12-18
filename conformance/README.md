# Phase 6 Black-Box Conformance Suite (`ipab-conformance`)

Black-box conformance tests organized into **7 test groups** against the seven normative acceptance rows in `spec/kernel-abi-1.0.md` (§9) and `docs/test-plans/phase-6-conformance.md`. The groups do not renumber the ABI rows: sessions/SSE share row 4, trust spans rows 5–6, and isolation/TID/argv span several groups.

`ipab-conformance` depends **only** on `ipab-protocol` (wire types) and never imports `ipab-store`, `ipab-trust`, `ipab-session`, or `ipab-kernel` internals. Every test spawns the real compiled `ipab-kernel` binary as an external OS child process and communicates exclusively over the ABI §2.1 deterministic local IPC endpoint (HTTP/1.1 + SSE).

## Conformance Test Groups (`conformance/tests/`)

1. **`suite1_ipc_http_streaming.rs`** — Deterministic endpoint derivation, `0700`/`0600` hardening, exclusive lock & symlink alias rejection, multi-instance isolation, strict HTTP/1.1 framing errors (`400`/`404`/`405`/`413`/`415`/`431`), fragmented writes, truncated uploads, and 8 MiB streamed digest equality with parallel ping (plus opt-in 10 GiB transfer test; neither measures daemon RSS).
2. **`suite2_unixfs_bundle_car_range.rs`** — UnixFS v1 & Bundle/TID golden vectors (`spec/golden-vectors/unixfs-v1.json`, `bundle-tid.json`, including `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`), independent CARv1 export/import verification, `content.probe`, `content.list`, and HTTP `Range` `206`/`416`/`400`.
3. **`suite3_cas_gc_crash_recovery.rs`** — Two-writer CAS `expectedHead` `409` conflict, atomic batch rollback, deduplication across HEAD replacement, concurrent uploads/probes/commits, and real `SIGKILL` daemon crash + restart recovery.
4. **`suite4_sessions_ndjson_logs.rs`** — Real supervised Node `.mjs` Bundles, read-only materialization check, original `argv` preservation, concurrent out-of-order `session.request` replies, `session.notify`, binary non-UTF-8 `stderr` ring truncation, exit tombstones, and Unix process-group descendant reaping.
5. **`suite5_sse_events_watermarks.rs`** — `GET /v1/events` live delivery, `Last-Event-ID` replay, pre-open `409 events.invalidCursor` (ahead/old-boot), `events.checkpoint` safe watermarks without advancing sequence (`EVT-06`), `topics`/`sessions` filtering, slow-subscriber disconnect, and snapshot-event watermark consistency.
6. **`suite6_trust_convergence.rs`** — Offline two-tier Ed25519 trust over HTTP, `(1,1) -> (2,1) -> (3,1) -> (4,4) -> (5,4)` expansion/jump/epoch-reset contraction with 30 seeded approvals & `u64::MAX` removed key, causal revocation barrier `B(G, L)` across all **120 (`5!`) delivery order permutations**, and corrupt trust DB fail-closed `503 trust.unavailable` while content stays healthy.
7. **`suite7_budgets_and_isolation.rs`** — Per-plane concurrency budgets (`503 kernel.busy` on subscription saturation while reserved `kernel.ping` and data plane stay responsive) and graceful `SIGTERM` daemon shutdown reaping active child sessions and removing socket/lock.

## Acceptance Status

Independent macOS arm64 QA: **22 passed, 0 failed, 1 ignored** across all seven groups; **EVT-06 PASS**. Tests currently require Unix and real Node on PATH; Windows executes zero conformance cases. Native Linux/Windows evidence, the opt-in 10 GiB run, measured RSS/forced GC and remaining normative scenarios are pending. The trust-corruption case is external deployment fault injection into the isolated `trust/` files, not a wire-only scenario.

See [Phase 6 QA handoff](../docs/handoffs/phase-6-conformance.md) for exact gates, counts and acceptance limits. Passing these tests is not a claim of complete cross-platform ABI certification.

## Running the Conformance Suite

Build the `ipab-kernel` binary first, then run all 7 suites:

```bash
cargo build -p ipab-kernel
cargo test -p ipab-conformance
```

Run a single suite (example: Suite 6 Trust Convergence):

```bash
cargo test -p ipab-conformance --test suite6_trust_convergence
```

Run the opt-in **10 GiB** ABI §9.1 streaming stress test (requires ≥ 12 GiB free disk space):

```bash
cargo test -p ipab-conformance --test suite1_ipc_http_streaming -- --ignored ipc_10_opt_in_10_gib_stress_transfer
```

Override the binary under test with `IPAB_KERNEL_BIN`:

```bash
IPAB_KERNEL_BIN=/path/to/ipab-kernel cargo test -p ipab-conformance
```
