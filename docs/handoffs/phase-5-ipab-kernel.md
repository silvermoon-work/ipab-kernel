# Phase 5 handoff — `ipab-kernel`

**2026-12-19 · Implementation review, not QA acceptance.** References:
[Kernel ABI 1.0 §§1–3, 6, 8](../../spec/kernel-abi-1.0.md) and
[Phase 5 test plan](../test-plans/phase-5-ipab-kernel.md).

## Running an instance

```sh
ipab-kernel --state-dir /absolute/workbench \
  --trust-root /installation/owner-public.jwk \
  --node-path /installation/bin/node
```

`--state-dir` is required; the other two flags are optional. Use an absolute
Node binary path. Without a trust root, trust and new launches fail closed;
ping and content still work. The Ed25519 public JWK is installation input,
not an IPC argument. `RUST_LOG=info` enables readiness logging. Stop with
Ctrl-C or Unix SIGTERM. Embedders should await `RunningKernel::shutdown()`.
The CLI sets Unix `umask 077` before starting worker threads; library callers
manage their own process-wide umask.

The state hash is the first 32 lowercase hex characters of SHA-256 over the
canonical path's UTF-8 bytes, without Unicode normalization or a trailing NUL.
Unix resolves existing aliases; Windows uses the normalized volume-GUID path.
Clients derive the endpoint from the same existing directory:

- macOS: `/private/tmp/ipab-<euid>/<stateHash>.sock`.
- Linux: `/run/user/<euid>/ipab/<stateHash>.sock`; only an absent user
  runtime directory permits `/tmp/ipab-<euid>/<stateHash>.sock`.
- Windows: `\\.\pipe\ipab-<sidHash>-<stateHash>`, with the full lowercase
  SHA-256 hex digest of the canonical SID string. Open with identification
  QoS and verify the server's user SID before sending requests.

There is no port, discovery file, bearer credential, DNS or TCP fallback.
The persisted `device_id` is independent of the per-boot event UUID.
`trust.initialized` records prior successful initialization, not discovery
information. Loss of the isolated trust database requires recovery, not
deleting this marker or reissuing prior decisions.

## Admission and wiring

- Defaults: 32 unclassified connections, 64 short controls, 32 slow operations
  (commit, start, session request, trust install/apply), 16 file/CAR streams,
  32 SSE subscriptions. Ping can fall back to a separate slot and never
  consults storage. Saturation returns `503 kernel.busy` where safe.
- Header deadline 5 s, idle control timeout 30 s, stream no-progress timeout
  60 s. Control JSON requires a length and is capped at 2 MiB; JSON success
  and error caps are 4 MiB and 16 KiB. The combined request line and headers
  are capped at 32 KiB. File and CAR use bounded channels, 256 KiB writer
  chunks and the store's shared 128 MiB block budget. Downloads pin the
  resolved snapshot. File success uses exact lengths, CID headers, ETag and
  `Accept-Ranges`; partial results add `Content-Range`, and unsatisfied
  ranges use `bytes */N`. CAR and SSE use chunked responses.
- One `EventBusSink` serves content and session publication. The store
  retains its database lock across durable HEAD switch and publication;
  session state/log mutations and snapshot reads use their corresponding
  locks. No subscriber I/O runs under the event mutex. Ring bounds are
  32 MiB, 32,768 events or 120 s. Validate resume cursors before SSE headers;
  malformed syntax is 400, wrong boot/ahead/evicted is 409 with bounds.
  Replay and live reads share the ring, applying topic and session filters.
- `TrustGate` serializes install/apply with the final authorization guard,
  held through OS process creation. The earlier precheck is not a launch
  permit. The store pins the verified Bundle before traversal; the prepared
  program transfers the guard to session materialization and supervision.
  The manager passes this instance's endpoint to its children.

## Review fixes and regression evidence

- **IPC-03–10:** Unix private directories request `0700` on creation; check
  ownership and apply permissions via an opened directory. Refuse linked
  lock files and internal state symlinks. Match the lock to the endpoint
  before stale cleanup, require a same-owner refused socket, and check
  device/inode before unlinking at shutdown. Server checks `peer_cred()` UID.
  Windows now uses protected user-only DACLs, rejects remote clients, reserves
  the first pipe instance and replenishes the listener. After the first byte,
  it captures the thread token and calls `RevertToSelf` synchronously before
  comparing SIDs or awaiting anything. See `ipc_and_security` and the
  Windows-only `windows_pipe` test.
- **HTTP-03, 05–11:** Every sequential control request goes through the raw
  precheck, not just the first. Added absolute header and control-body
  deadlines, idle reclamation, write-stall cancellation, content-encoding
  and trailer rejection, and explicit framed upload EOF separate from channel
  cancellation. `http_framing` covers reuse, timeout, chunked uploads and
  probe admission with zero short slots.
- **EVT-03, 06–07:** Preserve the subscription-time watermark when a publish
  races the initial poll. Business traffic no longer resets the checkpoint
  interval (default 15 s). Evict even a single oversized ring entry. Reserve
  one pending SSE frame before reading the ring; reject frames larger than
  the configured pending limit (default 256 KiB). `events_sse` exercises
  replay, filters, expiry and the subscription race.
- **Checkpoint contract requires QA disposition:** Per the explicit review
  request, HTTP checkpoints have `event: events.checkpoint`, `data: {}` and
  **no `id:` line**, including first, caught-up and periodic frames. Business
  events retain `<boot>:<seq>`. The internal checkpoint still tracks a safe
  watermark. This differs from EVT-06 and the protocol formatter's watermark
  ID convention. A filtered client cannot advance its saved ID from an
  ID-less checkpoint and may need to resnapshot sooner. No frozen spec or
  protocol crate was changed.
- **LIFE-03, 05–08:** Guard against silent trust reinitialization on restart.
  The accept loop owns the lock, reaps completed connections and cancels
  outstanding ones on shutdown. Close the event bus, reap sessions, wait for
  blocking HTTP workers, then clean up the listener and release ownership.
  `lifecycle_and_isolation` tests missing/corrupt trust, live Node cleanup,
  interrupted upload, idle control shutdown and immediate restart.

## Verification and outstanding evidence

macOS arm64, Rust 1.100.1 stable, Node v26.15.0, default test runner.
Shortened 150 ms test timers use generous client deadlines; shutdown of the
incomplete upload is bounded by 3 s in the regression, not an ABI latency SLA.

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo test --workspace` — **297 passed, 0 failed, 0 ignored**. Kernel:
  6 control/data, 8 event, 11 HTTP, 6 IPC, 4 lifecycle (35 total).
- `cargo +1.85.0 check --workspace --all-targets` — passed on macOS.
- `cargo run --quiet -p ipab-kernel -- --help` — verified CLI options.
- `LIBSQLITE3_SYS_USE_PKG_CONFIG=1 cargo check --target x86_64-pc-windows-gnu -p ipab-kernel --all-targets`
  — Rust type-check passed, with two existing `ipab-session` warnings.
  Bundled SQLite cross-compilation lacked MinGW GCC. This is **not** a linked
  Windows build or native pipe test.

ABI §9 evidence map, not a full conformance claim:

1. IPC, framing, admission and cancellation: Unix integration here. Native
   Linux/Windows, different-user checks, remote refusal, transfer-size/RSS
   sweep under GC and the Phase 6 throttled 10 GiB run remain outstanding.
2. Range/file/CAR: `control_and_data_planes` plus store tests. Cross-language
   CID and malformed/incremental CAR vectors still need black-box runs.
3. CAS/persistence: daemon commit paths plus store tests; repeat concurrent
   writers and crash boundaries against independent daemon processes.
4. Session lifecycle/events: real Node, replay and shutdown tests; sustained
   slow-reader eviction, race stress and native process-tree proof remain.
5. Approval/revocation: daemon trust lifecycle and trust crate tests; repeat
   delivery permutations and content/trust separation through external clients.
6. Epoch/roster: trust crate coverage, not a full end-to-end 30-approval
   migration and restart demonstration.
7. Isolation: two workbenches, alias lock and device persistence locally;
   repeat app callbacks and deep-path isolation across platforms. Protocol
   vectors are not a substitute for independent client interoperability.

Acceptance remains open pending these matrix obligations, the checkpoint
decision, native CI (including Linux MSRV), and independent QA.

## QA Acceptance

**2026-12-19 · Independent QA: local quality gates PASS; full Phase 5
acceptance BLOCKED.** Verified on macOS arm64 with Rust 1.100.1 and Node
v26.15.0; no Linux or Windows native execution was performed by QA.

- `cargo fmt --all -- --check` — PASS.
- `cargo clippy --workspace --all-targets -- -D warnings` — PASS.
- `cargo test --workspace` — PASS: **297 passed, 0 failed, 0 ignored**.
  Kernel integration suites: 6 control/data, 8 events, 11 HTTP, 6 IPC and
  4 lifecycle (**35 total**). The Windows-only suite runs zero tests here;
  zero ignored tests does not establish Windows coverage.
- `cargo +1.85.0 check --workspace --all-targets` — PASS locally.
- `cargo build -p ipab-kernel`, `target/debug/ipab-kernel --help` and
  `target/debug/ipab-kernel --version` — PASS, exit status 0; version
  reports `ipab-kernel 0.1.0`.
- **EVT-06 verdict: FAIL / unresolved ABI deviation.** ABI §6 requires
  initial, caught-up and periodic checkpoints at safe watermarks, followed
  by clients saving the frame's `id` for reconnection. EVT-06 explicitly
  requires the safe watermark ID. The HTTP writer instead emits
  `event: events.checkpoint` and `data: {}` without `id:`; integration
  assertions currently require that omission. Internal watermark tracking
  does not transmit the cursor or advance a filtered client's saved ID.
  “Checkpoints allocate no new sequence” means reuse the safe sequence,
  not omit its ID. The review-requested behavior is therefore not accepted
  as ABI-conformant; restore checkpoint IDs or obtain an explicit contract
  amendment before closing acceptance.

QA signs off on the independently reproduced local build/test evidence,
not full conformance. Native Linux/Windows stable CI, Linux MSRV and the
remaining matrix/stress obligations above are pending. Recording and
committing this implementation does not waive EVT-06 or those obligations.

### Post-QA Fix Note (`EVT-06`)

- **Fixed (2026-12-19):** Removed the `events.checkpoint` ID-stripping special
  case in `crates/ipab-kernel/src/http.rs` so initial, caught-up (including
  fully filtered replay) and periodic `events.checkpoint` frames format via
  `SseFrame::format()` with the exact ABI §6 safe-watermark `id: <boot>:<seq>`
  cursor without allocating or advancing sequence numbers. Updated
  `crates/ipab-kernel/tests/events_sse.rs` to assert both `id:` watermark
  presence and non-advancing sequence numbers across checkpoint frames.
