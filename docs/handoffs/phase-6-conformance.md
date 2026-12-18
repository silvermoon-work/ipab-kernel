# Phase 6 handoff — Black-box conformance

**2026-12-19 · Independent QA: local implementation milestone accepted;
full cross-platform ABI conformance remains pending.**

## Boundary and suite results

`conformance/Cargo.toml` depends on **only `ipab-protocol` among workspace
crates**, for wire types. `cargo tree -p ipab-conformance --edges normal,build,dev
--depth 1` confirms no dependency on `ipab-store`, `ipab-trust`, `ipab-session`
or `ipab-kernel`. Tests launch the compiled daemon as an external OS process
and use raw HTTP/1.1 and SSE over its independently derived Unix socket.
Golden CIDs, CAR decoding, signing fixtures and barriers are independently
checked rather than obtained through implementation APIs.

The seven files group the ABI §9 obligations by concern; they do **not**
renumber its seven normative rows (sessions/SSE share row 4, trust spans
rows 5–6, and isolation/TID/argv span multiple files).

| File in `conformance/tests/` | Locally verified behavior | Passed | Ignored |
|---|---|---:|---:|
| `suite1_ipc_http_streaming.rs` | Endpoint derivation, permissions, exclusive/alias locks, two-instance isolation, framing/status errors, fragmented and truncated uploads, 8 MiB streamed byte/digest equality with parallel ping | 4 | 1 |
| `suite2_unixfs_bundle_car_range.rs` | Small-file UnixFS golden vectors, Bundle/manifest/TID vectors including omitted versus explicit true schema, independently decoded CAR round trips and defects, probe/list and cross-leaf Range statuses/bytes | 4 | 0 |
| `suite3_cas_gc_crash_recovery.rs` | Racing CAS, late-batch rollback, zero-retransmission rebind, concurrent uploads/probes/commits, acknowledged HEAD and block survival after real SIGKILL/restart | 3 | 0 |
| `suite4_sessions_ndjson_logs.rs` | Real Node Bundles, exact argv, read-only materialization, caller-specific out-of-order replies, notify, tombstones, binary log truncation and descendant cleanup | 2 | 0 |
| `suite5_sse_events_watermarks.rs` | Live/replay events, malformed/ahead/old-boot cursor rejection, checkpoint safe IDs without sequence allocation, topic filtering, slow-subscriber eviction, snapshot watermarks | 4 | 0 |
| `suite6_trust_convergence.rs` | Roster `(1,1) → (2,1) → (3,1) → (4,4) → (5,4)`, 30 approvals, removed U64-max key, new-key counter 1, restart persistence, all 120 decision delivery permutations and trust failure isolation | 3 | 0 |
| `suite7_budgets_and_isolation.rs` | 32-subscription saturation/recovery, reserved ping/data progress and SIGTERM cleanup with immediate lock reacquisition | 2 | 0 |
| **Conformance total** | **All seven test binaries pass** | **22** | **1** |

The 120 permutations are scenarios within one test, not 120 additional
Rust test cases. The workspace total is **319 passed, 0 failed, 1 ignored**
(297 existing tests plus 22 conformance tests); doc-test targets pass with
zero cases. QA corrected the truncated-upload test to inspect its original
connection, not an unrelated new connection.

**EVT-06: PASS.** Initial checkpoint `id: <boot>:0` leaves the first commit
at sequence 1; fully filtered replay checkpoints report `<boot>:2` and leave
the next commit at sequence 3. The existing kernel event tests also pass,
including periodic checkpoint watermark coverage. This closes the earlier
Phase 5 checkpoint-ID deviation fixed by commit `d3a0691`.

## Reproduction and quality gates

Local environment: **macOS arm64**, Rust **1.100.1**, Node **v26.15.0**;
pinned Rust **1.85.0** is installed for the compatibility gate. Node must
be available on PATH. Build the daemon before running the external tests:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p ipab-kernel && cargo test --workspace
cargo +1.85.0 check --workspace --all-targets
```

**All four gates independently executed: PASS.** The workspace test run was
repeated to capture exact per-suite counts and passed again.

```sh
cargo build -p ipab-kernel && cargo test -p ipab-conformance
cargo test -p ipab-conformance --test suite5_sse_events_watermarks
IPAB_KERNEL_BIN=/absolute/path/to/ipab-kernel cargo test -p ipab-conformance
```

The opt-in **10 GiB transfer was not run** (requires ≥12 GiB free disk):

```sh
cargo build -p ipab-kernel
cargo test -p ipab-conformance --test suite1_ipc_http_streaming -- --ignored ipc_10_opt_in_10_gib_stress_transfer
```

## Honest acceptance limits and next steps

- No native Linux or Windows runner was executed by this QA review. All
  seven conformance files are `cfg(unix)`; Windows currently executes **zero**
  conformance cases. A green Windows build/test job alone is not Windows ABI
  acceptance: add the native Named Pipe adapter and corresponding cases.
- Before triggering the existing native `ubuntu-latest` / `macos-latest` /
  `windows-latest` and Linux Rust 1.85.0 CI jobs, ensure CI explicitly runs
  `cargo build -p ipab-kernel` before `cargo test --workspace`; clean CI cannot
  rely on a previously built daemon. The workflow currently triggers pushes
  to `main` or pull requests. No push or remote CI run was performed here.
- The streamed 8 MiB equality check does **not** measure daemon RSS. The
  opt-in 10 GiB test alone also does not establish throttled transfer under
  parallel SSE and forced GC, or a bounded-memory envelope. Those normative
  resource/GC runs remain pending.
- No externally forced GC overlap, one-hour staging/15-minute grace run,
  precisely evidenced pre-/post-publication crash windows, different-user
  peer checks, full HAMT/174-chunk boundary sweep, or two independent non-Rust
  client interoperability run is established by these passing tests.
- The roster test seeds 30 approvals after expansion and checks one verdict
  after reset; it does not establish preservation of all approvals and
  revocations through both jump and sequential installation. Full row 6,
  imported-credential inertness, and App callback/argv-event isolation
  coverage remain pending against the approved Phase 6 test plan.
- Trust corruption is an **external deployment fault-injection** scenario
  targeting the isolated `trust/` files, not a wire-only test. It does not
  read SQLite internals or use private crate APIs; its storage-location
  assumption should be kept distinct from portable ABI evidence.

QA accepts the reproducible **local Phases 0–6 implementation milestone**
and closes EVT-06, without claiming that every normative acceptance scenario
or production distribution prerequisite is complete. Owner decisions before
Phase 7 are summarized in [the morning review](../decisions-for-owner-review.md).
