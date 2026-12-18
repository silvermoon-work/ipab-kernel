# Phase 4 handoff — `ipab-session`

**2026-12-19 · Implementation review, not acceptance.** Scope:
[ABI §§2, 5, 6, 8](../../spec/kernel-abi-1.0.md) and
[Phase 4 test plan](../test-plans/phase-4-ipab-session.md).
Independent QA and native cross-platform evidence are still required.

## Integration contract

- Construct one `SessionManager::new(config, materializer, authorizer, events)`
  per instance, using `SessionConfig::new` with an installation-selected
  absolute Node path, private workspace parent and this instance's endpoint.
  Share the manager, not a new manager per client. The eight async methods
  are `start`, `inspect`, `list`, `stop`, `kill`, `request`, `notify` and
  `read_logs`. Pass the corresponding `ipab_protocol` request types. Use
  `SessionError::{http_status,into_failure}` for ABI errors; adapters must
  supply safe messages, not paths, secrets, payloads or raw OS diagnostics.
- `ProgramMaterializer::prepare_program` must verify and pin the requested
  immutable Bundle, returning `PreparedProgram` with exact `app_cid`,
  relative `.mjs` entry, entries and a `ClosureGuard`. Preserve content and
  storage errors. CID equality is not a substitute for verifying the bytes.
  Keep the closure pinned through workspace preparation and tree cleanup.
- `LaunchTrustAuthorizer::precheck` checks the exact CID and local device
  before preparation. `authorize_launch` must acquire the same serialization
  gate used by `trust.apply` and `trust.install`, recheck while holding it,
  and return the owned `LaunchTrustGuard`. The manager drops the guard only
  after OS creation succeeds or fails, or if launch is abandoned. A prior
  trust verdict alone is insufficient. Denial is 403; unavailable trust is 503.
- `SessionEventSink::publish` synchronously appends `StateChanged(Process)`,
  `Message` or `Log` and returns its global cursor. `current_cursor` reads
  that same sequence. Calls can hold the session table or log lock: do not
  re-enter the manager, block on subscribers or panic. Phase 5 owns the
  shared bounded publisher, SSE, endpoint identity, worker budgets and
  integration with the real store/trust adapters. The only workspace
  dependency here is `ipab-protocol`.

## Runtime behavior and review changes

- Admission counts pending starts, running and stopping sessions (128 by
  default). A reservation now precedes even the trust precheck. Shutdown
  closes admission, cancels pending adapter waits, waits for reservations
  before taking its active snapshot, then kills and waits for supervisors.
  A blocking preparation retains its pin and reservation on client cancellation.
  Await `shutdown_all` before dropping the runtime; keep polling or cancel
  outstanding start futures. Do not retry a lost start automatically.
- Reject mismatched prepared CIDs before materialization. Validate paths,
  links, reserved names and `.mjs` before writing. NFC/lowercase comparisons
  now include implicit directory prefixes. Unix workspaces request `0700`
  at creation, then lock files to `0444` and directories to `0500`.
  Workspace ownership covers population and spawn errors; `Drop` attempts
  removal on unwinding. Cleanup errors in `Drop` are best effort.
- Spawn directly with `node -- <entry> …argv`, cleared environment,
  `IPAB_KERNEL_ENDPOINT` and Windows `SYSTEMROOT` where applicable. Unix
  uses `setpgid(0,0)` before exec, Rust's exec-error reporting, and group
  SIGKILL. `running` is published before I/O starts. Stop reserves a frame,
  closes stdin and allows five seconds; kill bypasses grace. After main
  exit, clean the tree and drain both readers against one one-second
  deadline. Aborted readers are now joined before `exited`, preventing
  late publication. Exit-order tombstones retain logs for 60 seconds or
  256 entries; expiry is checked lazily on table operations.
- NDJSON uses bounded 8 KiB reads with a 128 KiB frame limit including LF,
  64 KiB payloads, a single writer, 1 MiB queue plus stop, and RAII waiter
  limits of 32/session and 256/manager. Requests now observe output failure
  while still writing: channel failure is 502, deadline expiry 504, new
  requests after stopping 409 and absent IDs 404. Cancellation releases
  quota, not already-delivered effects. Writer shutdown uses a stored wakeup.
- Binary stderr uses a 256 KiB ring. Publication is capped at 16 KiB even
  with larger configured slices. Only bytes with a representable exclusive
  U64 end are retained; ABI 1.0 defines no post-exhaustion lifecycle.
  A stale offset clamps to `first`, `first > offset` identifies loss,
  `offset == end` returns empty and a future offset returns 422.

## Evidence and acceptance limits

macOS arm64, Node v26.15.0, stable Rust 1.100.1. All four commands passed:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo +1.85.0 check --workspace --all-targets
```

`cargo test -p ipab-session` also passed **65 tests**. In
[`crates/ipab-session/tests`](../../crates/ipab-session/tests):

- `program_validation_and_trust.rs` (13, PV-01–12): includes new CID
  mismatch/pin-release and implicit directory collision cases.
- `process_lifecycle.rs` (18, PL-01–18): real Node startup failure,
  immediate crash, group cleanup, stop escalation, tombstones and snapshots.
- `ndjson_channel.rs` (14, CH-01–13): includes partial write + stdout EOF
  returning 502 and releasing the global permit.
- `log_ring.rs` (10, LG-01–10): includes oversized configured event slices,
  binary wraparound and the last representable offset.
- `concurrency_and_shutdown.rs` (10, CR-01–09): includes shutdown with
  preparation gated indefinitely, descendant cleanup and instance isolation.

These tests use mocks and some shortened deadlines/reduced capacities.
Row labels indicate exercised areas, not complete matrix sign-off.
This was a correctness review, not an independent security assessment.
Do not claim full Phase 4 acceptance:

- Native Linux and Windows process tests were not run. Windows uses a
  shared Job handle with `KILL_ON_JOB_CLOSE` and explicit termination;
  suspended creation, assignment **before** execution, confirmed Job drain
  and directory ACL enforcement still require implementation and evidence.
- Unix probes group disappearance for up to 500 ms; this is not proof of
  descendant reaping or PID-reuse safety. Verify these separately. Abrupt
  Unix supervisor loss and deliberate same-user group escape are not
  guaranteed by the ABI.
- Require separate evidence for protected path ancestry, dependency lookup
  isolation, OS handle inheritance and cleanup under filesystem failures.
  The current path checks and permission bits are not a sandbox.
- Phase 5 must demonstrate actual trust transaction serialization, bounded
  store preparation and cross-domain publication under backpressure.
  Phase 6 owns end-to-end ABI §9 verification.

## QA Acceptance

Independent QA (`gpt-6.1-sol`), 2026-12-19: **PASS for the macOS local
quality gates and existing tests; full Phase 4 acceptance is WITHHELD.**
Verified on Darwin arm64, Node v26.15.0, Rust 1.100.1 and Rust 1.85.0:

- `cargo fmt --all -- --check` — PASS.
- `cargo clippy --workspace --all-targets -- -D warnings` — PASS.
- `cargo test --workspace` — PASS: **262 passed, 0 failed, 0 ignored**.
- `cargo +1.85.0 check --workspace --all-targets` — PASS.
- Independent `cargo test -p ipab-session --quiet` — PASS: **65 passed,
  0 failed, 0 ignored**.
- Cargo metadata confirms `ipab-protocol` is the **only workspace-crate
  dependency**, including development and target-specific dependencies.
  Program preparation, launch authorization and publication use traits.

All **62 matrix row IDs** have passing, non-ignored integration tests:

| Matrix rows | Tests | Local execution |
|---|---:|---|
| PV-01–12 | 13 | PASS |
| PL-01–18 | 18 | PASS |
| CH-01–13 | 14 | PASS |
| LG-01–10 | 10 | PASS |
| CR-01–09 | 10 | PASS |

This establishes row traceability, **not every required outcome**. Native
Linux and Windows CI results remain pending, not verified by macOS gates.
Windows still lacks pre-execution suspended Job assignment, confirmed Job
drain and read-only directory ACL enforcement (PV-06, PL-07–08, PL-17,
CR-06–07); these are implementation blockers, not merely missing CI.
Tests also lack complete default-boundary evidence (CH-06 write timeout,
CH-11 aggregate 256/257 waiters and 1 MiB queue, PL-13 60-second/256-entry
retention, CR-01 128-session admission) and deterministic coverage of both
PV-10 serialized orders. The preceding review's ancestry, dependency
fallback, handle-inheritance and cleanup limitations remain unresolved.
No architect-approved deferral for these Phase 4 obligations was verified.

The requested completion commit preserves this local evidence and the
implementation, but does **not** certify the test plan's full exit criteria.
Phase 5 adapter wiring and Phase 6 conformance remain separately required.
