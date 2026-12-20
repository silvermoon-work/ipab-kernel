# PMO Hardening Ledger

This ledger tracks **Kernel Hardening & Integration Readiness** against the frozen
ABI: zero network, one content tree, no new kernel functionality. A closed round
is acceptance of its stated invariant, not blanket hardening or release approval.

## Iteration protocol

Each round selects one falsifiable invariant and records its ABI clauses,
pre-state, controlled fault points, expected observations, reproducible command
and seeds. Independent testing preserves counterexamples before classifying them
as implementation defects, test assumptions, upper-layer problems or specification
gaps. Only confirmed defects receive an authorized minimal production fix;
rerun the original counterexample before regression. Specification ambiguity goes
to architecture review, never to weakened assertions. Independent QA records the
commit baseline, platform, observed results, disposition and uncovered boundaries.
Keep deterministic short regressions in daily CI; run long stress separately.
Close on evidence when no defect is found, without manufacturing production changes.

## Round 1 — P0-1a: `trust.changed` commit-boundary interruption

### Identity and scope

- **Date:** 2026-12-20.
- **Baseline:** `v0.3.0`, commit `82f597b873fbd9896e6decb3c738e0dc4261b0e9`
  (`82f597b`; the tag's peeled commit, not its annotated-tag object).
- **Owners:** PMO records closure; implementation/fault-injection thread supplies
  the harness; Chief Architect reviews validity; independent QA reruns acceptance.
- **Closure commit subject:** `test(hardening): close Round 1 (P0-1a) trust.changed commit-boundary fault injection`.
  The commit containing this entry identifies the accepted harness and evidence.
- **Artifact:** `crates/ipab-kernel/tests/hardening_p0_1a.rs`.
- **Platform tested:** macOS 27.0.1 (26A434), arm64 / `aarch64-apple-darwin`.
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, LLVM 23.1.5;
  separate all-target MSRV check with Rust 1.85.0.
- **Node:** v26.15.1 for actual bundle/session launch checks.

### Falsifiable invariant and specification

At a quiescent approved state with revision **R = 2**, interrupt a fresh
revocation at a controlled boundary. Caller loss cannot retract a durable mutation
or suppress its publication in a surviving boot. A process crash after commit
must preserve revision **R+1 = 3** and deny subsequent launch after restart, without
promising old-boot event replay. A pre-commit crash must preserve **R**, the approval
and successful launch, with no fictitious `trust.changed`.

Applicable clauses in [ABI 1.0](../../spec/kernel-abi-1.0.md):
§2 (caller cancellation cannot retract committed effects), §6 (durability before
unified-ring publication, shared serialization lock, checkpoint watermarks,
per-boot cursors and reconciliation), §7 (durable trust state and final launch
authorization), and §8 (`403 trust.untrusted`, `409 events.invalidCursor`).
Related [test-plan](../test-plans/trust-changed-sse.md) cases: TRU-06,
KER-01/03/04/07 and CON-07, scoped to the observations below.

### Pre-state, fault controls and observed results

Each path uses an isolated state directory, a signed initial roster containing the
local device, an uploaded Node bundle and a committed approval. Public trust
queries establish R = 2 and a trusted verdict; a healthy SSE checkpoint establishes
the old-boot watermark. Fixed signing seeds are **41 / 42 / 43** for A / B / C.
Hooks pause immediately before `TrustStore::apply_with_outcome`, or immediately
after its changed transaction returns and before `EventBus::publish`.

| Path | Controlled fault and expected observation | Independently observed |
| --- | --- | --- |
| A (seed 41) | Drop caller HTTP/UDS connection at post-commit/pre-publish; resume surviving worker. | **PASS:** boundary hit once; paused fresh SSE checkpoint unchanged; exactly one `trust.changed` at next sequence, revision 3, epoch/generation 1; subsequent checkpoint fences that sequence; inspect/list/evaluate agree; launch denied with `403 trust.untrusted`. |
| B (seed 42) | Real child-process SIGKILL at post-commit/pre-publish; restart exact same state directory. | **PASS:** signal confirmed SIGKILL; old SSE reaches EOF without trust event; durable revision 3 and revoked verdict survive; launch denied; boot changes; old cursor rejected with `409 events.invalidCursor`; fresh checkpoint has new boot, sequence 0, no cross-boot replay. |
| C (seed 43, control) | Real child-process SIGKILL before the revocation transaction begins; restart same directory. | **PASS:** pre-commit boundary and unchanged live checkpoint observed; no trust event before EOF; revision remains 2, one approval record and trusted verdict survive; actual session launch succeeds. |

**Exact reproduction command:**

```sh
cargo test -p ipab-kernel --test hardening_p0_1a -- --nocapture
```

Observed: **3 passed, 0 failed, 1 ignored**, in **0.77 s**; Paths A/B/C:
**3/3 PASS**. The ignored entry is the child-daemon runner, explicitly invoked
with `--ignored --exact` by B and C, not an unexecuted acceptance path.
No failing counterexample was observed.

### Independent acceptance gates

All commands below exited **0** on the platform above:

| Exact command | Observed result |
| --- | --- |
| `cargo test -p ipab-kernel --test hardening_p0_1a -- --nocapture` | 3 passed, 0 failed, 1 child helper ignored. |
| `cargo fmt --all -- --check` | PASS. |
| `cargo check --workspace` | PASS with default production features; no `fault-injection` flag. |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, no warnings. |
| `cargo build -p ipab-kernel && cargo test --workspace` | Build PASS; **348 passed, 0 failed, 2 ignored**, including all seven native conformance suites (4/4/3/2/7/3/2). Ignored entries: the opt-in 10 GiB stress test and the spawned child helper. |
| `cargo +1.85.0 check --workspace --all-targets` | PASS. |

`git diff --check` also passed. The full workspace run independently repeated
Paths A/B/C: 3 passed, 0 failed, 1 helper ignored, in 0.80 s.

### Classification and disposition

**CLOSED — NO PRODUCTION DEFECT.** No production fix or production behavior
change was necessary: **zero production code changes** in the default-feature
build. Source additions are feature-gated test instrumentation only;
`fault-injection` is non-default and enabled by the self dev-dependency for tests.
The manifest-coupled `Cargo.lock` update records that dev-dependency.
The deterministic short regression is retained by the existing CI
`cargo test --workspace` on Unix; no long stress test was added to daily CI.

### Uncovered boundaries and queue

- This QA evidence is **native macOS arm64 only**. New CI is triggered by the
  closure push; Linux/Windows results are not claimed here.
- `hardening_p0_1a.rs` is `#![cfg(unix)]`: native Windows `TerminateProcess`
  commit-boundary fault injection remains an **explicit uncovered boundary**.
  Windows CI compilation or a zero-test run does not close it.
- Path A proves caller transport loss, **not forced cancellation of the handler
  future**: the bounded HTTP reader masks post-body EOF and the independent
  blocking worker resumes. The assertions are not weakened to claim cancellation.
- Path C kills before transaction entry; it does not inject failure inside SQLite
  commit, fsync, disk exhaustion, corruption, power loss or storage-controller loss.
- This round covers `trust.apply` revocation, not matching `trust.install` roster
  boundaries, all lock interleavings or sustained subscriber backpressure.
- **Next queued P0 items:** **P0-1b** (deterministic revocation/roster-contraction
  versus launch orderings), **P0-1c** (slow trust subscribers), then **P0-2**
  (content/receipt multi-path CAS, crash and concurrent-GC closure preservation).
  Dedicated 10 GiB stress remains separate and budget-dependent.

## Round 2 (P0-1b) — deterministic trust/launch orderings

### Identity and scope

- **Date:** 2026-12-20.
- **Baseline:** commit `2220a310d62e6cf0c8efd097c3b09b9590081e56`
  (`2220a31`, accepted Round 1), on `main`.
- **Acceptance:** independent QA reran every gate below and inspected the
  final authorization guard through the production OS-spawn call.
- **Closure commit subject:** `test(hardening): close Round 2 (P0-1b) deterministic trust/launch orderings`.
  The commit containing this entry identifies the accepted harness and evidence.
- **Artifact:** `crates/ipab-kernel/tests/hardening_p0_1b.rs`.
- **Platform tested:** macOS 27.0.1 (26A434), arm64 / `aarch64-apple-darwin`.
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)`; separate all-target
  MSRV check with Rust 1.85.0.
- **Node:** v26.15.1 for real supervised session launches.

### Falsifiable invariant and deterministic controls

Starting at an installed roster and committed approval, revision **R = 2**,
`trust.apply` revocation or `trust.install` roster contraction must serialize
against the final `session.start` authorization and OS child creation on the
same `TrustGate` lock. If mutation wins, a racing launch that already passed
precheck and materialization must fail with **403 `trust.untrusted`**, create
no session and emit no `session.stateChanged`. If launch wins, the authorized
child may run; the waiting mutation then commits exactly once at **R+1 = 3**,
and a subsequent launch must fail with the same trust error.

Applicable clauses in [ABI 1.0](../../spec/kernel-abi-1.0.md): §6 (durability
before unified-ring publication and checkpoint watermarks), §7 (durable trust
and final serialized launch authorization), and §8 (`403 trust.untrusted`).

Each path uses an isolated state directory, a signed roster containing the local
device, an uploaded Node bundle and a quiescent SSE checkpoint. Revocation keeps
epoch/generation **1/1**; contraction removes the local device while retaining
a peer and advances epoch/generation to **2/2**. Fixed signing seeds are
**51/52/53/54**, with peer seeds **153/154** for contraction.

Feature-gated hooks pause launch immediately before acquiring the final lock,
or after successful authorization while holding it; mutation can pause after
durable commit and before publication while holding that same lock.
The losing operation's actual lock-acquisition future is polled and observed
pending, then kept queued, rather than relying on sleeps or a separate
`try_lock` probe. Every path confirms a single boundary hit and an unchanged
ring head while paused, then checks the raw SSE transcript through an
authoritative final checkpoint.

### Independently observed results

| Path | Forced ordering | Observed result |
| --- | --- | --- |
| 1 (seed 51) | Revocation wins; racing final launch acquisition contends. | **PASS:** mutation succeeds; racing launch returns `403 trust.untrusted`; session list is empty and verdict untrusted; exactly one `trust.changed` at R+1, epoch/generation 1/1, zero session events, fenced checkpoint at initial sequence +1. |
| 2 (seed 52) | Launch authorizes while holding the lock; revocation acquisition contends. | **PASS:** launch returns a Running session; revocation succeeds; subsequent launch returns `403 trust.untrusted`; exactly one Running event for the winning session and one `trust.changed` at R+1, epoch/generation 1/1, fenced checkpoint at initial sequence +2; winning child is stopped and exit awaited. |
| 3 (seed 53; peer 153) | Roster contraction wins; racing final launch acquisition contends. | **PASS:** install returns epoch/generation 2/2; racing launch returns `403 trust.untrusted`; session list is empty and verdict untrusted; exactly one `trust.changed` at R+1, epoch/generation 2/2, zero session events, fenced checkpoint at initial sequence +1. |
| 4 (seed 54; peer 154) | Launch authorizes while holding the lock; contraction acquisition contends. | **PASS:** launch returns a Running session; install returns epoch/generation 2/2; subsequent launch returns `403 trust.untrusted`; exactly one Running event for the winning session and one `trust.changed` at R+1, epoch/generation 2/2, fenced checkpoint at initial sequence +2; winning child is stopped and exit awaited. |

**Exact reproduction command:**

```sh
cargo test -p ipab-kernel --test hardening_p0_1b -- --nocapture
```

Observed: **4 passed, 0 failed, 0 ignored**, in **0.79 s**:
**4/4 PASS**. No failing counterexample was observed.

### Independent acceptance gates

All commands below exited **0** on the platform above:

| Exact command | Observed result |
| --- | --- |
| `cargo test -p ipab-kernel --test hardening_p0_1b -- --nocapture` | 4 passed, 0 failed, 0 ignored; all four forced orderings PASS. |
| `cargo fmt --all -- --check` | PASS. |
| `cargo check --workspace` | PASS with default production features; no `fault-injection` flag. |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, no warnings. |
| `cargo build -p ipab-kernel && cargo test --workspace` | Build PASS; **352 passed, 0 failed, 2 ignored**, including all seven native conformance suites (4/4/3/2/7/3/2). Ignored entries remain the opt-in 10 GiB stress test and Round 1 child helper. |
| `cargo +1.85.0 check --workspace --all-targets` | PASS. |

`git diff --check` also passed. The full workspace run independently repeated
Round 2: **4 passed, 0 failed, 0 ignored**, in **0.75 s**, and Round 1:
**3 passed, 0 failed, 1 child helper ignored**.

### Classification and disposition

**CLOSED — NO PRODUCTION DEFECT.** No production fix or default-feature
production behavior change was necessary. The `lib.rs` and `wiring.rs` additions
are non-default `fault-injection` instrumentation only, enabled for tests by
the existing self dev-dependency. No ABI, dependency, or release-version change
was required. The deterministic short regression is retained by the existing
Unix `cargo test --workspace` CI.

### Uncovered boundaries and queue

- Evidence is native macOS arm64 only; Linux/Windows runtime results are not
  claimed. The test is `#![cfg(unix)]`; a Windows zero-test run does not close
  the corresponding native Windows ordering boundary.
- The harness observes actual lock contention and real Running sessions, but
  **spawn itself is verified by code inspection, not OS-level instrumentation**:
  `SessionManager::start` holds `trust_guard` across
  `SupervisedProcess::spawn`, which calls `cmd.spawn()`, and drops the guard
  only after that call succeeds or fails. There is no instrumented OS-spawn
  boundary or OS audit proving the precise child-creation instant.
- The lock protects authorization through spawn, not Running-event publication.
  Launch-winning transcripts require contiguous shared-ring sequences and a
  final fence, not a fixed relative order between Running and `trust.changed`.
- This closes the four selected deterministic orderings, not every scheduler
  interleaving, spawn failure/cancellation boundary, concurrent shutdown,
  sustained load, subscriber backpressure or crash/storage-failure scenario.
- **Next queued P0 items:** **P0-1c** (slow trust subscribers), then **P0-2**
  (content/receipt multi-path CAS, crash and concurrent-GC closure preservation).
  Dedicated 10 GiB stress remains separate and budget-dependent.

## Round 3 (P0-1c) — `trust.changed` slow-subscriber eviction

### Identity and scope

- **Date:** 2026-12-20.
- **Baseline:** commit `d4be668e2b32c1106d1decbd4380e9d7889317cd`
  (`d4be668`, accepted Round 2), on `main`.
- **Acceptance:** independent QA inspected the harness and reran every gate below.
- **Closure commit subject:** `test(hardening): close Round 3 (P0-1c) trust.changed slow-subscriber eviction`.
  The commit containing this entry identifies the accepted harness and evidence.
- **Artifact:** `crates/ipab-kernel/tests/hardening_p0_1c.rs`.
- **Platform tested:** macOS 27.0.1 (26A434), arm64 / `aarch64-apple-darwin`.
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)`; separate all-target
  MSRV check with Rust 1.85.0.
- **Node:** v26.15.1 for real supervised session launches.

### Falsifiable invariant and controls

Under real `trust.apply` and `trust.install` bursts, a subscriber that stops
reading after its initial checkpoint must be evicted, reach finite EOF with
an incomplete event prefix and release its subscription permit **before the
client resumes reading or closes its socket**. Eviction must not block durable
trust mutations, a healthy subscriber receiving every revision monotonically,
or bounded concurrent control requests and launch authorization.

Applicable clauses in [ABI 1.0](../../spec/kernel-abi-1.0.md): §6 (unified-ring
publication, checkpoints, slow-subscriber eviction and subscription limits),
§7 (trust and final launch authorization), and §8 (`503 kernel.busy` and
`403 trust.untrusted`).

Each path uses an isolated state directory, a signed initial roster and two
subscription permits: one stalled stream and one continuously drained healthy
stream. A third connection initially returns **503 `kernel.busy`**. Ring limits
are **64** events for apply and **48** for install; subscriber write timeout is
**400 ms** and checkpoint interval **250 ms**. Signing seeds are **111/112**.
Requests have **5 s** deadlines. After the burst, a replacement must connect
within **3 s** while the stalled socket remains unread; another connection
must again return `kernel.busy`. The healthy stream reaches the replacement's
checkpoint watermark without trailing duplicates, and the stalled stream is
then drained to EOF with contiguous revisions and a nonempty incomplete prefix.

### Independently observed results

| Path | Burst and concurrent probes | Observed result |
| --- | --- | --- |
| Apply (seed 111) | 600 alternating approvals/revocations, followed by one final approval; 30 write-bracketed concurrent ping/inspect/launch probe rounds. | **PASS:** all **601** mutations changed state; healthy received **601/601** `trust.changed` events, revisions **3–603**, epoch/generation **1/1**, zero drops; stalled reached EOF after **65** events; permit saturation/reclamation checks passed; unapproved/revoked launches returned `403 trust.untrusted`, approved launches succeeded. The 600-step burst took **989.871167 ms**. |
| Install (seed 112) | 600 signed roster rotations; concurrent ping/inspect probes every 25 steps. | **PASS:** all **600** installs succeeded; healthy received **600/600** `trust.changed` events, revision/epoch/generation **2–601**, zero drops; stalled reached EOF after **64** events; permit saturation/reclamation and bounded control probes passed. |

**Exact reproduction command:**

```sh
cargo test -p ipab-kernel --test hardening_p0_1c -- --nocapture
```

Observed: **2 passed, 0 failed, 0 ignored**, in **1.73 s**: **2/2 PASS**.
Both daemons shut down cleanly; no failing counterexample was observed.

### Independent acceptance gates

All commands below exited **0** on the platform above:

| Exact command | Observed result |
| --- | --- |
| `cargo test -p ipab-kernel --test hardening_p0_1c -- --nocapture` | 2 passed, 0 failed, 0 ignored; apply/install eviction paths PASS. |
| `cargo fmt --all -- --check` | PASS. |
| `cargo check --workspace` | PASS with default production features; no `fault-injection` flag. |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, no warnings. |
| `cargo build -p ipab-kernel && cargo test --workspace` | Build PASS; **354 passed, 0 failed, 2 ignored**, including all seven native conformance suites (4/4/3/2/7/3/2). Ignored entries remain the opt-in 10 GiB stress test and Round 1 child helper. |
| `cargo +1.85.0 check --workspace --all-targets` | PASS. |

`git diff --check` also passed. The full workspace run independently repeated
Round 3: **2 passed, 0 failed, 0 ignored**, in **1.44 s**.

### Classification and disposition

**CLOSED — NO PRODUCTION DEFECT.** **0 production changes**: this closure adds
only the acceptance test and this ledger entry. No production fix, instrumentation,
ABI, dependency or release-version change was required. The short regression is
retained by the existing Unix `cargo test --workspace` CI.

### Uncovered boundaries and queue

- Evidence is native macOS arm64 only. The test is Unix-gated
  (`#![cfg(unix)]`); **Windows Named Pipe slow-subscriber eviction is not directly
  exercised here**. A Windows zero-test run or compilation does not close it;
  Linux runtime results are not claimed.
- The harness accepts either ring-lag eviction or subscriber write timeout;
  it does not separately force or distinguish those internal eviction mechanisms.
- These bounded bursts do not cover every scheduler interleaving, prolonged
  stress, reconnect/replay boundary, shutdown race, crash or storage failure.
- **Next queued P0 item:** **P0-2** (content/receipt multi-path CAS, crash and
  concurrent-GC closure preservation). Dedicated 10 GiB stress remains separate
  and budget-dependent.

## Round 4 (P0-2) — multi-path CAS, concurrent GC and crash recovery

### Identity and scope

- **Date:** 2026-12-20.
- **Baseline:** commit `0c30033a5be5141721fd3665d2f9eb3f4e33e8d0`
  (`0c30033`, accepted Round 3), on `main`.
- **Acceptance:** independent QA inspected the complete harness and feature-gated
  instrumentation, then reran all six local acceptance commands.
- **Closure commit subject:** `test(hardening): close Round 4 (P0-2) multi-path CAS, concurrent GC, and crash recovery`.
  The commit containing this entry identifies the accepted harness and evidence.
- **Artifact:** `crates/ipab-kernel/tests/hardening_p0_2.rs`.
- **Platform tested:** macOS 27.0.1 (26A434), arm64 /
  `aarch64-apple-darwin`.
- **Rust:** `rustc 1.100.1 (20ddd0171 2026-11-25)`; separate all-target
  MSRV check with Rust 1.85.0. **Node:** v26.15.1.
- **Interrupted-run consistency:** initial status contained the harness, kernel
  hooks, store hooks and their feature manifests, plus a previous workspace log.
  All source changes belong to the same test-instrumentation dependency set;
  scratch logs are excluded from the closure commit.

### Falsifiable invariant and deterministic controls

A successful multi-path `content.commit` must publish one atomic HEAD and retain
its entire DAG closure when publication overlaps active GC, including an expired
staging root absent from the initial mark. A real process crash after publication
and GC logical deletion must preserve that HEAD and readable content on restart.
Plain CID text inside receipt bytes is not a DAG retention edge. Two competing
multi-path CAS requests with the same expected HEAD must produce one winner and
one `409 content.headConflict`, with no partial loser bindings.

Applicable clauses in [ABI 1.0](../../spec/kernel-abi-1.0.md): §2 (committed effects
and retention boundaries), §3 (`content.commit`, file/CAR/probe semantics) and
§8 (`content.headConflict` and `content.notFound`).

Each scenario uses an isolated state directory and actual HTTP over Unix-domain
sockets. Scenario 1 uses a manual clock, staging TTL **60 s**, old-HEAD grace
**30 s**, and sweep batch size **1**. Advancing **120 s** expires staging without
sleeps. Hooks expose the initial mark and drained write-barrier roots, pause before
the first sweep, and pause after a named victim's logical deletion but before
physical unlink. Scenario 3 uses a two-party rendezvous immediately before the
actual commit-lock acquisition; both HTTP requests reach this boundary before
either proceeds. Scenarios 1 and 3 spawn a real daemon child, assert termination
by **SIGKILL**, and reopen the identical state directory with a fresh boot ID.

### Independently observed results

| Scenario | Controlled boundary | Observed result |
| --- | --- | --- |
| 1 — multi-path CAS + concurrent GC + crash | Publish `/work/b.bin`, updated `/receipt.json` and `/closures/keep` while GC is paused after initial mark; drain barrier, logically delete one victim, then SIGKILL. | **PASS:** expired multi-chunk keep closure is absent from initial mark; drained roots contain keep and the new HEAD, end with the publication pair new/old HEAD, and mark every keep block. Restart preserves committed HEAD and exact bytes for all four paths; complete CAR exports/imports into a fresh store. Exactly one of three victims is initially Missing; resumed GC reclaims the rest while HEAD and bound content remain Complete. |
| 2 — receipt CID-text non-retention | Bind receipt containing an unlinked CID as JSON text; expire staging and run GC. | **PASS:** unlinked block becomes Missing and direct download returns `404 content.notFound`; live multi-chunk content and receipt remain byte-exact and export as a complete CAR. Restart preserves both retention and non-retention observations. |
| 3 — competing CAS + crash control | Rendezvous two multi-path requests using the same expected HEAD, then SIGKILL after responses. | **PASS:** exactly one `200` winner and one `409 content.headConflict` loser; conflict detail identifies winner HEAD. Restart preserves winner HEAD, all four winner paths and complete CAR closure; loser's exclusive path returns `404 content.notFound`. |

**Exact reproduction command:**

```sh
cargo test -p ipab-kernel --test hardening_p0_2 -- --nocapture
```

Observed: **3 passed, 0 failed, 1 ignored**, in **2.78 s**:
**3/3 PASS**. The ignored entry is the child-daemon runner, explicitly executed
with `--ignored --exact` by Scenarios 1 and 3, not an untested acceptance path.
No failing counterexample was observed.

### Independent acceptance gates

All commands below independently exited **0** on the platform above:

| Exact command | Observed result |
| --- | --- |
| `cargo test -p ipab-kernel --test hardening_p0_2 -- --nocapture` | 3 passed, 0 failed, 1 child helper ignored; **3/3 PASS**. |
| `cargo fmt --all -- --check` | PASS. |
| `cargo check --workspace` | PASS with default production features; no `fault-injection` flag. |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS, no warnings. |
| `cargo build -p ipab-kernel && cargo test --workspace` | Build PASS; **357 passed, 0 failed, 3 ignored**, including all seven native conformance suites (4/4/3/2/7/3/2). Ignored entries: opt-in 10 GiB stress and Round 1/Round 4 spawned child helpers. |
| `cargo +1.85.0 check --workspace --all-targets` | PASS. |

`git diff --check` also passed. The full workspace run independently repeated
Round 4: **3 passed, 0 failed, 1 child helper ignored**, in **2.80 s**.
The closure push triggers the existing CI's MSRV job plus Linux, macOS and
Windows jobs; remote results are verified separately against this closure commit.

### Classification and disposition

**CLOSED — NO PRODUCTION DEFECT.** No production fix or default-feature
production behavior change was necessary. Kernel clock/config/store access and
store initial-mark, barrier-drain and pre-commit-lock hooks are non-default
`fault-injection` instrumentation only. The kernel feature forwards to the store
feature; both manifests and store hook files are part of the required harness
dependency set. No ABI, dependency-version or release-version change was required.
The deterministic short regression remains in existing Unix workspace-test CI.

### Uncovered boundaries

- Local acceptance evidence is native macOS arm64. This test is **Unix-gated**
  (`#![cfg(unix)]`); native Windows **`TerminateProcess` + GC composition** remains
  uncovered. A green Windows build or zero-test harness execution does not close
  that boundary; Linux runtime acceptance depends on the closure CI run.
- These cases force selected mark/barrier/sweep and competing-CAS boundaries,
  not every scheduler interleaving, every GC phase or failure during SQLite commit,
  fsync, disk exhaustion, corruption, power loss or storage-controller loss.
- The receipt is ordinary file content, not an upper-layer semantic retention
  manifest; plain CID text intentionally does not keep unlinked artifacts alive.
- The **opt-in 10 GiB stress test** remains ignored in daily CI and was not run.
  Long-duration stress and native Windows crash/GC coverage remain separate work.

## P0 Summary — selected hardening rounds

| Round | Selected invariant | Disposition |
| --- | --- | --- |
| 1 (P0-1a) | `trust.changed` commit-boundary interruption | **CLOSED — NO PRODUCTION DEFECT** |
| 2 (P0-1b) | Deterministic trust/launch orderings | **CLOSED — NO PRODUCTION DEFECT** |
| 3 (P0-1c) | `trust.changed` slow-subscriber eviction | **CLOSED — NO PRODUCTION DEFECT** |
| 4 (P0-2) | Multi-path CAS, concurrent GC and crash recovery | **CLOSED — NO PRODUCTION DEFECT** |

All four selected P0 rounds are closed on their stated evidence, not blanket
release approval. Their documented platform, crash and stress boundaries remain.

## Windows Round 1 (WIN-01) — TerminateProcess trust commit-boundary recovery

### Identity, authorization and disposition

- **CLOSED — NO PRODUCTION DEFECT.** Independent step ⑥ acceptance:
  **6/6 PASS**, no failing counterexample and no production fix.
- Authorization/report date: **2026-12-20**; actual independent execution:
  **2026-12-21, UTC+08:00**. QA: Sol (`gpt-6.1-sol` designated role).
  Astra issued **APPROVED FOR QA** for the existing harness (task authorization).
- Pre-QA HEAD: `60aef973b6fb0810e8e0963a7286203959c51d6d`, branch
  `agents/ipab-kernel-sync-pmo-setup`. The approved working-tree tests and CI
  changes were independently run, then preserved without editing in acceptance
  commit **`c17972d74947a00d1f9711e129194fb521b6f793`**.
- Platform: **Windows 11 x64**, Microsoft Windows 11 Enterprise Insider Preview
  **10.0.26320**; native Named Pipe, not WSL. Rust **1.88.0
  (6b00bc388 2025-06-23)**, separate MSRV **1.85.0** check;
  Node **v26.13.1**, npm **11.20.0**.
- Harness: `crates/ipab-kernel/tests/hardening_win_01.rs`;
  [signed Test Plan](../test-plans/win-hardening-round1-terminate-process.md).
  The plan's NOT RUN wording records its historical step ① state; this entry
  and the [independent QA handoff](p1-class-a-and-win01-qa-2026-12-20.md)
  supply the subsequent execution result.

### Selected invariant and observed paths

As the native Windows counterpart of Unix **P0-1a**, legally submitted
`trust.apply` revocation / `trust.install` roster contraction cannot be partially
recovered or silently rolled back after a proven durable commit. Caller
disconnect must not suppress publication in a surviving boot. A kill before
transaction entry must retain the complete old state. Applicable frozen ABI:
§§2.1–2.2, 6, 7 and 8.

Each path establishes its own S0: revision **R=3** (roster install plus two
approvals), epoch/generation **1/1**, exact signed credentials, complete paginated
trust snapshots, a real successful launch, and a separate control workbench.
AP targets a new revocation; IN removes a third member while retaining local
device and issuer, advancing epoch/generation to **2/2**.

| Case / signing seed (control seed) | Controlled fault | Independent result |
| --- | --- | --- |
| WIN-01-AP-01 / 1 (101) | F1: caller disconnect after durable commit, resume live publication, then TerminateProcess | **PASS:** one fenced `trust.changed`, revision 4, epoch/generation 1/1; S1-AP survives restart and new launch is denied. |
| WIN-01-AP-02 / 2 (102) | F2: TerminateProcess after commit, before publish/response | **PASS:** no corresponding old-boot event before EOF; full S1-AP, revision 4 and launch denial survive. |
| WIN-01-AP-03 / 3 (103) | F3: TerminateProcess before transaction entry | **PASS:** unchanged checkpoint/no mutation event; full S0, revision 3, original approval/barrier and successful launch survive. |
| WIN-01-IN-01 / 4 (104) | F1: caller disconnect after contraction commit, resume publication, then TerminateProcess | **PASS:** one fenced `trust.changed`, revision 4, epoch/generation 2/2; full new roster/current-epoch empty decision namespace and launch denial survive. |
| WIN-01-IN-02 / 5 (105) | F2: TerminateProcess after contraction commit, before publish/response | **PASS:** no corresponding old-boot event before EOF; full S1-IN, revision 4, epoch/generation 2/2 survive without old-decision resurrection. |
| WIN-01-IN-03 / 6 (106) | F3: TerminateProcess before contraction transaction entry | **PASS:** full old signed roster, decisions/barriers, revision 3 and successful launch survive; no fictitious switch. |

Boundaries are correlated child markers, not sleep-based guesses:
AP call **3**, IN call **2**, `after_commit_before_publish` for F1/F2 and
`before_commit` for F3. The owned child is terminated through its process handle;
Win32 acceptance and actual OS exit with **0xDEAD0001** are checked separately.
For F1, the live event occupies exactly C0 sequence +1 and the following
checkpoint fences it with zero duplicates before the later kill.

### BR-1 / BR-2 and common recovery evidence

All six passing paths execute `verify_recovery_and_second_restart`:

- **BR-1:** B1 differs from B0; a fresh stream observes **B1:0** before business
  operations. Original C0 and paired **B0:0** receive pre-stream
  **409 `events.invalidCursor`**; identical topic/session parameters with
  **B1:0** open successfully and produce that checkpoint. A new cursorless
  subscription after read-only reconciliation still observes **B1:0**,
  proving queries did not invent `trust.changed`. Equal sequence-zero controls
  exclude rejection solely because an old sequence was ahead.
- **BR-2:** first restart retains the exact state directory and Named Pipe
  endpoint without manual lock deletion, ACL changes, repair or stale-lock TTL.
  Windows Restart Manager identifies the new host PID as the **sole
  `kernel.lock` holder**. A raw sharing probe fails specifically with
  **ERROR_SHARING_VIOLATION (32)**; independent `StateDirLock::acquire` yields
  **AlreadyLocked**. Pipe-server PID, second-writer rejection and live control
  requests are checked separately, not used as a substitute for lock proof.
- Full paginated signed-state/epoch/revision/barrier/verdict reconciliation,
  physical Trust/content/root isolation and unchanged control workbench are
  asserted before real launch acceptance/denial. No automatic mutation resend.
  B1 is hosted in the test runner PID, not a second external child executable;
  the original faulted B0 is a real child process. A normal B2 restart repeats
  persistent-state reconciliation; B1 shutdown releases the lock immediately.
  Owned child/control instances are cleaned up by the harness.

### Exact independent acceptance command and counts

```powershell
cargo test -p ipab-kernel --features fault-injection --test hardening_win_01 -- --nocapture
```

Runner result: **6 passed, 0 failed, 1 ignored, 0 measured, 0 filtered out**,
**13.22 s**, exit **0**. The ignored `win_01_child_daemon_runner` is invoked by
each acceptance path with exact helper selection; it is not a missing seventh
acceptance case or the 10 GiB stress test.

All eight ordered independent gates passed; exact commands/counts are in the
[QA handoff](p1-class-a-and-win01-qa-2026-12-20.md). No `crates/*/src/` change,
ABI change or release-version change was made.

### Honest remaining boundaries

- **Only WIN-01 is closed. WIN-02..05 remain NOT RUN / uncovered**:
  native Windows trust/launch orderings, slow-subscriber backpressure,
  multi-path CAS + active GC crash recovery, and Job/descendant-tree faults.
  The corresponding Unix `cfg(unix)` suites are not Windows evidence.
- TerminateProcess is not power loss. Transaction-internal faults, real disk
  exhaustion, fsync dishonesty, SQLite corruption and controller/media/power
  faults remain uncovered. F3 is before transaction entry, not mid-commit.
- F1 is caller transport loss, not forced handler-future cancellation.
  First-install/expansion/invalid-signature variants, every lock interleaving,
  sustained load and repeated high-load kills are not claimed.
- P1 suite8 closes only its selected Class A black-box contracts; malformed-frame
  resume-watermark behavior uses **`SimulatedTrustSseResumeConsumer`**.
  Real `ipab` Step 4 Host/Gateway **Class B integration remains uncovered**.
- `ipab-sync` **M2-GC-A01–A09 remain BLOCKED / NOT RUN**, per Astra's feasibility
  decision; the frozen ABI is not reopened. No 10 GiB or long stress run occurred.
