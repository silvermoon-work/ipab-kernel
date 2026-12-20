# Phase 6.5 & Phase 7 — Distribution and TypeScript Client Test Plan

**Status:** **APPROVED FOR TDD** — see [Architect Review Sign-Off](#architect-review-sign-off).
**Baseline:** ABI 1.0.0; owner decisions approved on 2026-12-19.
**Purpose:** Define what must be tested and the evidence required for 0.3.0 acceptance, not how to implement it.

## 1. Scope & Out-of-Scope

### Authoritative references

- [All nine owner-approved decisions](../decisions-for-owner-review.md#owner-sign-off-decisions-pre-phase-7-interview--2026-12-19).
- [Engineering plan](../architecture/engineering-plan.md), §§2, 6 and 8–10: workspace, quality gates and Phase 6.5/7 contracts.
- [Kernel ABI 1.0, §§1–9](../../spec/kernel-abi-1.0.md), the normative wire and behavioral contract.
- [HANDOFF Phase 7](../../HANDOFF.md#phase-7分发与-typescript-访问层集成), the distribution and client deliverables.
- [Phase 6 evidence and limits](../handoffs/phase-6-conformance.md), the existing local baseline, not cross-platform certification.

| Work boundary | In scope |
|---|---|
| Phase 6.5 hardening | Full Windows process-tree parity; native Named Pipe conformance; cold-root provisioning/recovery; deterministic Node discovery; directly related protocol, durability and trust regressions |
| Phase 7 distribution | `@ipab/kernel`, six optional-dependency binary packages, GitHub Release assets/checksums, npm provenance, native CI and six-target release validation |
| Phase 7 client | In-repository `@ipab/kernel-client`, endpoint parity, all control methods/errors, file/CAR streaming, SSE, real-binary and real Node Bundle integration |
| Release carry-forward | Close remaining ABI §9 evidence gaps explicitly identified by Phase 6; passing new packaging tests cannot waive them |

**Out of scope:** macOS notarization/Apple code signing and Windows Authenticode (explicitly deferred beyond 0.3.0); browser/Gateway hosting, CORS/authentication, network discovery, TCP fallback, remote services, automatic runtime downloads, new executable profiles, a new ABI, and implementation of downstream CLI/MCP/Gateway features. No actual publishing, pushing, or release mutation is required to validate this plan.

### Owner-decision traceability

| Decision | Required coverage |
|---|---|
| 1 — Bundled SQLite and physically isolated trust | Verify `rusqlite` with bundled SQLite, WAL and `synchronous=FULL` for both databases; T04–T08 cover separation, persistence and launch rejection on trust failure |
| 2 — Five protocol/durability rulings | Exact integral `UInt`; canonical string `U64`; general UUID cursor syntax and 400/409 layering; decimal Range clipping; credential syntax versus authority verification; durable versioned immutable blocks before HEAD publication |
| 3 — npm scope and zero `postinstall` scripts | Exact package names, six platform packages, optional dependency selection and no `postinstall` in any of the eight packages |
| 4 — Release policy | Release assets, `SHA256SUMS`, OIDC provenance; no OS signing requirement or step |
| 5 — Client ownership | SDK located and tested in this repository, aligned with the same ABI and release version as the binaries |
| 6 — Windows parity | Suspended launch, Job Object lifetime containment, all seven native conformance groups with positive executed counts |
| 7 — Native CI authorization | Owner authorized branch push / PR to trigger CI after adding the explicit daemon build before workspace tests; require three native runners and Rust 1.85.0 compatibility |
| 8 — Cold-root operations | Read-only external public JWK, explicit initialization, fail-closed recovery, explicit offline rotation with a new Roster epoch |
| 9 — Node policy | Node.js >= 22 (22 LTS baseline), deterministic discovery, validated executable/version, actionable failure and zero silent downloads |

### Evidence rules

Each matrix row requires a positive case, its specified boundary/rejection cases, and recorded platform-specific results. Record executed, passed, failed, skipped and ignored counts separately. Static inspection, simulated selection, cross-compilation and native execution are distinct evidence classes.

The Phase 6 macOS arm64 result (319 workspace passes, including 22 conformance passes; one ignored stress test) is historical evidence only. Windows previously executed zero conformance tests. No section below claims that planned tests have already run.

## 2. Phase 6.5 — Windows 0.3.0 Parity Matrix

### Process containment

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| W01 | Suspended creation and assignment ordering, including a Bundle that immediately creates descendants | Child created with `CREATE_SUSPENDED` is assigned to a non-breakaway Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before `ResumeThread`. No application instruction or descendant creation precedes containment |
| W02 | Job creation, configuration, assignment and resume failures | Launch fails without unsupervised retry; any suspended child is terminated and reaped, handles closed, no orphan remains, and no session record or event is published |
| W03 | Parent, child and grandchild lifetimes under `kill`, graceful `stop`, stop timeout and parent exit | Entire managed tree is reaped; repeated stop does not extend the five-second grace period; kill can upgrade stop; terminal publication follows OS-confirmed cleanup |
| W04 | Normal daemon shutdown, abrupt daemon termination and Job handle closure | Job-close cleanup leaves no managed descendant alive; instance lock/endpoint can be reacquired safely afterward |
| W05 | Immediate App exit, early output and channel failure | Successful execution is distinguished from launch failure; successful immediate exit has a tombstone; early output is not lost or exposed before `running`; broken channels settle waiters and reap the tree |
| W06 | Parallel sessions and two independent workbenches | Killing one Job does not affect another; endpoints, callbacks, trust, logs and argv remain instance/session-specific |

Process-tree cases must inspect actual OS liveness after bounded cleanup, not infer success from a daemon response or a dropped handle. Repeat immediate-descendant launch/kill races. Windows x64 and arm64 artifacts require platform-specific smoke evidence; a cross-build is not native process-containment evidence.

### Native Named Pipe conformance

The native Windows Named Pipe adapter must run the same seven `conformance/` suites as Unix UDS against the external compiled daemon, including streaming SSE over HTTP/1.1, not TCP, Unix emulation, or private workspace APIs. Arbitrary fragmentation and upload completion must work without EOF/half-close assumptions.

| ABI §9 group | Required Windows coverage |
|---|---|
| 1 — IPC, framing and resource bounds | Same-user success, different-user rejection, SID/DACL and remote-client rejection, first-instance/endpoint collision, stale ownership handling, fragmented/truncated HTTP; throttled 10 GiB transfer with concurrent ping, SSE and forced GC, with measured bounded memory |
| 2 — Content interoperability | Empty/whole-block and 174/175-block boundaries, HAMT threshold on both sides, golden CIDs, CAR reordered/duplicate/missing/bad-hash/header-only imports, randomized cross-block, suffix, empty-file and `416` Range cases |
| 3 — CAS, GC and crash recovery | Same-name/different-name races, batch-last rejection without partial publication, uploads beyond staging TTL, dedup/rebind and conflict without retransmission; crashes after durable blocks and after HEAD switch yield only complete old/new roots. External immutable block bytes and final directory entries must be durable before publication on each platform; delayed GC cannot delete a reinserted CID with a new storage identity |
| 4 — Sessions and events | Two callers with out-of-order replies, failed/immediate-exit launches, forced tree cleanup, binary log overwrite, filtered watermarks, slow-reader disconnect and old-boot rejection |
| 5 — Trust convergence | Enumerate delivery orders of global approval, targeted revocation, concurrent offline approval, global revocation and explicit reapproval; no resurrection of old signatures, device-scoped isolation, imported credentials remain inert |
| 6 — Roster epochs | `(1,1)` → `(2,1)` → `(3,1)` and direct expansion preserve all 30 approvals and all revocations; remove U64-max-counter key at `(4,4)` then expand to `(5,4)` or jump directly to `(5,4)`. Both reject old decisions, accept new-key counter 1, reject same-epoch member replacement and persist across restart |
| 7 — Isolation, TID and argv | Deep-directory independent instances, alias writer rejection, App callback/trust isolation, exact TID vectors and omitted versus explicit true Schema, unchanged argv in snapshots/events |

**Gate:** `windows-latest` must report a non-zero executed count for each of the seven conformance groups/test binaries, and exercise the required scenarios. Reject green zero-test passes, blanket platform exclusions, all-ignored suites and replacement with build-only evidence. A positive count alone does not prove scenario completeness. Privilege-requiring peer checks and long stress runs need recorded dedicated evidence rather than silent skips.

## 3. Phase 6.5 — Trust Cold-Root Provisioning & Node >= 22 Discovery Matrix

### Cold-root provisioning, recovery and separation

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| T01 | Explicit first-time initialization with `--trust-root <path>` and a valid read-only external public JWK | Only explicit initialization of a fresh instance may create the isolated trust DB. Normal startup opens existing state without creation, even with a valid root. Reinitialization cannot reset existing or damaged state. Fresh authority has no Roster/approval and cannot launch Apps until valid credentials are installed |
| T02 | Strict Ed25519 JWK validation | Accept only public `kty=OKP`, `crv=Ed25519`, canonical unpadded base64url `x` of exactly 32 bytes. Reject private key material, wrong curve/type, extra fields, duplicate keys, malformed JSON, invalid Unicode and invalid encodings |
| T03 | Missing argument/config, missing file, unreadable file, corrupt file and unsafe permissions | Fail closed with actionable provisioning/permission/repair guidance; never generate a root, install a default root, silently choose another root or reset trust |
| T04 | Existing trust DB missing, unreadable, corrupt or unable to persist; damaged/missing WAL-related state | New launches fail closed; never auto-create an empty replacement or lose revocation history. Remediation distinguishes explicit initialization from recovery of an existing installation |
| T05 | Read-only root outside content state and repeated restarts | Accept restricted user ACLs / Unix `0400`; kernel never edits the root file; root identity, Roster generation/epoch and decisions persist |
| T06 | Content rollback, CAR import/export, GC and content-storage faults | None modifies root configuration or effective trust. Trust/content directories, ACLs, connections, transactions and sidecars remain physically separate; content rollback cannot restore old approval |
| T07 | Explicit offline root replacement paired with a new signed Roster epoch | No online root replacement. Partial rotation blocks launches until the new root and signed Roster pair validates; wrong-root/old-epoch credentials cannot authorize launch. Restart preserves the new pair; only fresh valid approval restores authorization |
| T08 | Failure while validating authority, persisting revocation or racing final launch authorization | No launch proceeds from unreliable trust or stale authorization; verification/update/final launch preserve the ABI serialization boundary |
| T09 | Operational and wire diagnostics | Local remediation is actionable without exposing private material; ABI `Failure` messages do not disclose host paths, keys or raw credentials |

A faulted trust store may leave unrelated content operations available where safe; no test should demand weakening launch authorization to keep the daemon usable. Root rotation is an operational acceptance scenario, not a new trust-control method.

### Node discovery and executable profile

Binding discovery order per engineering plan §9: `--node-bin` → `IPAB_NODE_BIN` → managed install path → `node` on `PATH`. Discovery may advance past absent sources, not an invalid selected executable. Only the daemon selects the App runtime; no client request can override it.

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| N01 | Valid CLI override, environment override, managed path and PATH candidate, each with distinguishable runtimes | Highest-priority candidate is selected deterministically; the App runs under the exact verified executable in the selected instance |
| N02 | Both overrides; absent higher-priority sources; invalid explicit override with valid lower-priority candidates | Documented precedence holds. Absent sources permit discovery at the next tier; an invalid configured override fails explicitly rather than silently bypassing operator intent |
| N03 | Node 21 and older, minimum Node 22, later supported versions; version output with malformed/missing components, whitespace and misleading substrings | Executable and actual version are validated before App launch; accept Node >= 22 under the approved policy, reject below 22 and unparseable output; never infer version from filename |
| N04 | Missing/non-executable binary, directory in place of binary, denied access, wrong-format/architecture executable, version probe failure | Clear installation/selection guidance and no session creation; no shell execution, silent runtime substitution, download or install |
| N05 | Paths containing spaces/non-ASCII characters; distinct working directories/environment PATHs; platform path conventions | Selected executable is used exactly, without shell interpretation, accidental PATH reselection or loss of arguments |
| N06 | Missing/unsupported runtime while using ping, content, events and trust APIs | Node failure blocks JS App launches, not unrelated kernel modules; daemon has no Node service dependency |
| N07 | Real `.mjs` Bundle, package-local dependencies and unrecognized/ambiguous entry profiles | `node -- <controlled entry> …argv` preserves option-like arguments as data. No inherited preload, dependency lookup from writable parents, guessed interpreter or online install; unsupported profiles fail |
| N08 | Runtime disappears or becomes unusable between discovery and launch | Launch failure is reported cleanly; no unmanaged process or false `running` record remains |

Cover Unix executability and Windows executable/access semantics separately. Inspect launch/discovery activity for **zero silent downloads**; offline operation is a required positive case.

## 4. Phase 7 — `@ipab/kernel` & Six Platform Optional-Dependency Packages Matrix

### Exact metadata contract

| Package name | `os` | `cpu` | `libc` | Binary contract |
|---|---|---|---|---|
| `@ipab/kernel` | No restriction excluding a supported host | No restriction excluding a supported host | No restriction excluding a supported host | Launcher resolves exactly one matching optional dependency |
| `@ipab/kernel-darwin-arm64` | `darwin` | `arm64` | Absent | Packaged macOS arm64 kernel |
| `@ipab/kernel-darwin-x64` | `darwin` | `x64` | Absent | Packaged macOS x64 kernel |
| `@ipab/kernel-linux-x64-gnu` | `linux` | `x64` | `glibc` | Packaged Linux x64 GNU kernel |
| `@ipab/kernel-linux-arm64-gnu` | `linux` | `arm64` | `glibc` | Packaged Linux arm64 GNU kernel |
| `@ipab/kernel-win32-x64-msvc` | `win32` | `x64` | Absent | Packaged Windows x64 MSVC `.exe` |
| `@ipab/kernel-win32-arm64-msvc` | `win32` | `arm64` | Absent | Packaged Windows arm64 MSVC `.exe` |

`gnu` is a package-name suffix; npm's Linux libc value is `glibc`. Non-Linux packages must not acquire an irrelevant libc filter.

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| P01 | Packed manifests and tarballs for launcher, six binaries and SDK | Exact names and release version, one native binary per platform package, no development-tree-only dependency; zero `postinstall` scripts across all eight packages |
| P02 | Meta-package `optionalDependencies` | Exactly the six approved platform packages pinned to the exact launcher version (no ranges); independently packed platform directories are not mandatory workspace installs |
| P03 | Fresh installation and binary resolution on each supported OS/CPU/libc combination | Launcher finds the packaged binary independent of working directory; Unix execute permissions and Windows `.exe` handling are correct; no install-time fetch/build/script is needed |
| P04 | Unsupported OS, CPU or musl Linux | Clear unsupported-platform error; no GNU/musl confusion, arbitrary binary selection, TCP fallback or silent download |
| P05 | Optional dependencies omitted, selected package absent, binary missing/corrupt/not executable or wrong architecture | Actionable error naming the expected platform package/remedy, not an opaque module error; no fallback to an unrelated system kernel |
| P06 | Thin JS launcher argument, stdio, exit and signal behavior | Kernel receives exact state directory and other approved startup arguments; stdin/stdout/stderr and exit status propagate; shutdown does not strand the daemon or managed Apps |
| P07 | Simultaneous workbenches and optional client-driven daemon start | Explicit instance is preserved end-to-end; live endpoint/lock collisions fail safely, never switch to a default/random instance or steal a listener |
| P08 | Release asset and npm binary identity | Each target's packaged executable matches the corresponding release artifact/checksum; local smoke uses the packed artifact, not a workspace binary |

All six targets require artifact inspection and executable smoke evidence on compatible native hosts. Three CI runner labels do not automatically certify six architecture variants; report unavailable native targets as open release gates.

## 5. Phase 7 — `@ipab/kernel-client` TypeScript SDK Matrix

### Endpoint and transport boundaries

Verify the in-repository pure TypeScript SDK (`packages/kernel-client`) uses `node:http` with `socketPath`; optional daemon startup goes through `@ipab/kernel`. Compare both default and explicit `--state-dir` selections with Rust `crates/ipab-kernel/src/ipc.rs`; startup paths are never ABI request fields.

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| C01 | Independently derived endpoints compared byte-for-byte with Rust on Linux, macOS and Windows | Canonical directory UTF-8 SHA-256 lowercase first 32 hex characters match; no discovery file, token, port, DNS or network request |
| C02 | Unix realpath, relative/deep paths, symlink aliases, non-ASCII paths, root and trailing separators | Exact ABI canonicalization, no case folding/Unicode normalization/NUL; aliases yield the same identity; failed/lossy canonicalization rejects |
| C03 | Linux user-runtime directory present versus absent; macOS temporary endpoint | `<stateHash>.sock` under Linux `/run/user/<euid>/ipab/` (only if user runtime directory absent: `/tmp/ipab-<euid>/`) or macOS `/private/tmp/ipab-<euid>/`; inaccessible is not absent. Respect ABI endpoint length limits |
| C04 | Windows directory-handle canonical path, actual casing, volume GUID, separators, aliases and current SID | `GetFinalPathNameByHandleW` normalized volume-GUID identity; retain trailing separator only at volume root. `\\.\pipe\ipab-<sidHash>-<stateHash>` uses **full** lowercase SHA-256 hex of the canonical SID string in UTF-8, unlike truncated `stateHash` |
| C05 | Existing directory requirement, missing endpoint, busy pipe, wrong peer UID/SID and unsafe ownership/permissions | Verify peer UID on Unix and server SID with identification-level pipe access on Windows; short backoff for busy pipe. Reject unverifiable peers and unsafe endpoints; no TCP/default-instance fallback, impersonation downgrade or takeover |
| C06 | HTTP framing and concurrent short/slow/data/event operations | Correct local HTTP/1.1 routes, media and `no-store`; one outstanding request per connection, sequential control reuse allowed, no pipelining; dedicated stream connections; disabled proxies/redirects/DNS; independent progress and clean cancellation |

### All 19 control methods

For each method, test valid typed request/result, exact route and closed wire shape, rejection envelope, and its relevant state transition. Empty requests are `{}`; nullable fields are explicit `null`, not omitted. Type-level acceptance/rejection and runtime wire validation are separate requirements.

Check `POST /v1/<domain>/<action>` with bare JSON, not an RPC wrapper. At and just over ABI §2.2 limits, distinguish headers/request line (32 KiB), control request (2 MiB), successful JSON (4 MiB) and error (16 KiB). Reject ambiguous lengths and truncated bodies. For credentials, test that a structurally valid but invalidly signed compact JWS passes syntax checks unchanged yet fails kernel trust verification; SDK parsing never confers authority.

| Methods | Behavioral coverage |
|---|---|
| `kernel.ping`, `kernel.inspect` (2) | Empty ping; ABI/implementation versions, persistent device ID, non-null initial HEAD and atomic HEAD/cursor snapshot; ping availability under storage/stream pressure |
| `content.inspect`, `content.list`, `content.probe`, `content.commit` (4) | Node variants/Bundle view, captured root, UTF-8 ordering and fixed-snapshot pagination, equal-order probe states/protection, atomic CAS/path conditions, first conflict and no partial publication |
| `session.start`, `session.inspect`, `session.list`, `session.stop`, `session.kill`, `session.request`, `session.notify`, `session.readLogs` (8) | Exact argv and new-session semantics, running/stopping/exited snapshots, tombstones, full-tree cleanup, caller-specific binary messages, timeout/late reply handling, notification acknowledgment, binary log offsets/truncation and cursor |
| `trust.inspect`, `trust.install`, `trust.evaluate`, `trust.apply`, `trust.list` (5) | No-Roster authority, signature/root/member/epoch validation, original compact JWS preservation, verdict/barrier, changed versus idempotent apply, issuer pagination/revision and fail-closed launch authorization |

### Strict JSON and typed failures

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| C07 | Request and response strict JSON | Reject duplicate/unknown/missing keys, wrong types, invalid UTF-8/Unicode/BOM, non-finite or unsafe numeric values; no coercion, precision loss or permissive wrapper |
| C08 | Primitive and owner-approved boundaries | Exact integral `UInt` accepts equivalent integral values such as `1.0`/`1e0` within bounds; `U64` stays a canonical decimal string through max value; validate Id, general-UUID Cursor, Time, CID, Bytes and Path without normalization |
| C09 | `Failure` and every `Detail` variant | Preserve typed `code`, diagnostic message and nullable detail; validate field/head/path/missing/cursor/authority shapes; error remains separate from success |
| C10 | All 35 ABI ErrorCodes and status mappings | Exhaustive typed coverage and wire fixtures for the table below, plus representative real-daemon errors; no code/status remapping or fabricated success |
| C11 | Unknown error code, malformed error/success JSON, oversized body, wrong media, truncated response and unexpected status | Explicit protocol/transport failure distinct from a valid typed kernel `Failure`; bounded handling, no raw JSON leakage into typed success |
| C12 | Connection loss after possible side effect | No automatic retry of start/notify/business request or blind commit retry. Expose unknown outcome; callers can inspect state/probe or retry fixed-CID reads |

| HTTP | Required ErrorCodes |
|---|---|
| 400 | `protocol.invalidRequest`, `protocol.invalidRange` |
| 403 | `trust.invalidSignature`, `trust.untrusted` |
| 404 | `protocol.unknownRoute`, `content.notFound`, `session.notFound` |
| 405 | `protocol.wrongMethod` (including `Allow`) |
| 408 | `protocol.timeout` |
| 409 | `content.headConflict`, `content.pathConflict`, `content.incomplete`, `session.notRunning`, `events.invalidCursor`, `trust.generationConflict`, `trust.epochConflict`, `trust.counterConflict` |
| 413 | `protocol.tooLarge` |
| 415 | `protocol.unsupportedMedia` |
| 416 | `content.unsatisfiedRange` |
| 422 | `content.wrongKind`, `content.invalidGraph`, `content.digestMismatch`, `session.invalidProgram`, `session.invalidOffset`, `trust.invalidCredential` |
| 431 | `protocol.headersTooLarge` |
| 500 | `kernel.internalError`, `storage.failure` |
| 502 | `session.startFailed`, `session.channelFailed` |
| 503 | `kernel.busy`, `trust.unavailable` |
| 504 | `session.timeout` |
| 507 | `storage.full` |

### Streaming files and CAR

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| D01 | `uploadFile` / `downloadFile`: empty, binary, chunk-boundary and large throttled streams | Byte/digest equality, correct Receipt and CID, upload does not publish HEAD; bounded client memory and backpressure independent of total size |
| D02 | Full file/raw-block download and metadata | Exact content length, ETag, range support, root/node CID headers; safe one-time query encoding with `+` not treated as space |
| D03 | Range `206`: closed, open-ended, suffix, cross-leaf and very large decimal end/suffix | Correct bytes and Content-Range; excessive end/suffix clips; HTTP decimal positions are not restricted to wire `U64` |
| D04 | Range `416`: start beyond end, empty file, zero suffix | Typed `content.unsatisfiedRange` and `Content-Range: bytes */N`; no fabricated empty-success stream |
| D05 | Range `400`: malformed, reversed and multiple ranges | Typed `protocol.invalidRange`; malformed syntax stays distinct from unsatisfied valid syntax |
| D06 | `uploadCar` / `downloadCar`: file/directory/Bundle/raw roots, incremental imports and header-only import with local dependencies | CARv1 single-root semantics, deterministic export order and independently verified bytes/closure; Receipt only after complete closure; upload never changes HEAD |
| D07 | CAR bad hash, invalid graph/varint/header/record size, missing dependency, duplicate/reordered records and unrelated blocks | Valid reorder/dedup accepted; invalid/incomplete input rejected; unrelated blocks not published; no false success on truncation |
| D08 | Abort, consumer disconnect, fragmented reads and post-success-header interruption | Close only the affected connection; reject incomplete file length or absent CAR termination/closure; never mistake EOF for success or expect late JSON inside a stream |
| D09 | Concurrent streams, ping, control and SSE; interrupted and long incremental uploads | Bounded memory/progress and no head-of-line blocking; re-probe skipped dependencies before protection expires and verified content after interruption rather than resuming an old byte stream; committed effects are not undone by cancellation |

### SSE `subscribeEvents`

| ID | What to test | Acceptance / rejection invariant |
|---|---|---|
| E01 | Required `topics` / `sessions`, wildcard/domain/exact filters, union/intersection and 128-item boundaries | Correct filtering; sessions restrict only session events; empty/unknown/duplicate query parameters and invalid IDs reject |
| E02 | Split UTF-8/lines/frames and multiple frames per read | Deliver only complete validated frames; no assumption that one network read is one SSE event; typed business payloads and binary log/message fidelity |
| E03 | Initial subscription and `events.checkpoint` watermark | Initial current checkpoint and catch-up/15-second checkpoints are exposed as stream-control watermarks; checkpoint allocates no sequence, survives filters, and never skips unprocessed eligible events |
| E04 | `Last-Event-ID` resume and duplicate-safe handling | Replay strictly after last fully processed frame then follow live on the same sequence; skipped filtered IDs are legal; do not advance the saved cursor from an incomplete frame |
| E05 | Malformed cursor versus valid unavailable cursor: wrong boot, ahead or strictly before the greatest evicted sequence | Syntax fails 400; earliest resumable watermark itself succeeds. Unavailable position yields typed 409 `events.invalidCursor` with earliest/current detail **before stream open**, not an empty successful subscription |
| E06 | Snapshot recovery, changed filters and ring overflow | Reconcile kernel/session/log snapshots using same-boot minimum watermark and per-object deduplication; gap/restart requires fresh snapshots, not silent replay loss |
| E07 | Slow subscriber, abort signal, caller disconnect and abrupt server close | Clean stream/socket/listener teardown, no retained subscription resources or blocked publisher; interrupted stream is observable; no automatic unsafe recovery or unbounded reconnect loop |

### Real-binary end-to-end acceptance

| ID | What to test | Required evidence |
|---|---|---|
| I01 | Built/packed SDK against the actual compiled `ipab-kernel` on Linux/macOS/Windows | Local UDS/Named Pipe traffic and all 19 methods; no mocked daemon or private crate API substitute |
| I02 | Upload a real `.mjs` Bundle, publish it, install valid Roster/Decision, start with discovered Node >= 22, request/notify, observe SSE/logs, stop/kill | Full content → explicit trust → process lifecycle through the SDK; exact argv, real binary responses, App dependency loading, caller isolation and descendant cleanup |
| I03 | Two independent instances, real App callback to its selected instance and two concurrent requesters | No callback, reply, HEAD, trust, log or event cross-talk; no default-instance fallback |
| I04 | Denied/untrusted launch, revoked-during-launch race, missing runtime, corrupt trust state and daemon restart | Correct failures, no false session creation/orphans; persistent trust/device state, fresh event boot and no restored process table |
| I05 | Packed launcher + packed client + packaged binary in a clean consumer environment | Distribution artifacts actually interoperate lockstep, not only workspace source builds |

Real-binary coverage is required alongside SDK fixture/type tests. The [Phase 6 plan](phase-6-conformance.md) requires the TypeScript client and another independent non-Rust client to share ABI §9 cases; existing Rust black-box tests alone do not meet that project gate.

## 6. Phase 7 — CI & Release Workflow Matrix

### `.github/workflows/ci.yml`

| ID | What to test | Acceptance invariant |
|---|---|---|
| CI01 | Clean native `ubuntu-latest`, `macos-latest`, `windows-latest` stable Rust jobs | Each runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, then `cargo build -p ipab-kernel && cargo test --workspace` in order; no dependency on a previously cached daemon executable |
| CI02 | Separate Ubuntu MSRV gate | Pinned Rust `1.85.0` passes `cargo check --workspace --all-targets`; stable results cannot substitute |
| CI03 | TypeScript client build/test and real-daemon integration on each of the three native runners | Node.js 22, `npm ci` from the committed root lockfile and private npm workspace (`packages/kernel`, `packages/kernel-client`), strict `tsc` and `node --test`; require SDK build, type/runtime tests and real `.mjs` sessions against that OS's compiled daemon over native IPC |
| CI04 | Native conformance and job result accounting | All seven groups execute on all three OSes; reject zero-test Windows green, blanket skips and hidden ignored normative tests |
| CI05 | Fresh checkout, isolated state, concurrent jobs and failure reporting | No shared instance collisions or stale local artifacts; daemon/session cleanup occurs on failure/cancel; failed/skipped scenarios and platform gaps are visible |

### `.github/workflows/publish-npm.yaml` — static / dry-run validation

| Platform package suffix | Required Rust target |
|---|---|
| `darwin-arm64` | `aarch64-apple-darwin` |
| `darwin-x64` | `x86_64-apple-darwin` |
| `linux-x64-gnu` | `x86_64-unknown-linux-gnu` |
| `linux-arm64-gnu` | `aarch64-unknown-linux-gnu` |
| `win32-x64-msvc` | `x86_64-pc-windows-msvc` |
| `win32-arm64-msvc` | `aarch64-pc-windows-msvc` |

| ID | What to test | Acceptance invariant |
|---|---|---|
| R01 | Version-tag trigger, native build/smoke matrix, artifact names and package mapping | Exactly six targets built and smoke-tested on matching native OS/architecture; correct target/OS/CPU/libc/extension correspondence; all expected assets accounted for once |
| R02 | Version/tag/package/ABI consistency and assembled tarballs | Kernel, launcher, optional dependencies and client versions align; ABI version remains independently meaningful; no partial/mismatched release |
| R03 | `SHA256SUMS` generation and independent verification | Every distributed binary/archive asset has the correct digest and unambiguous filename; a modified/missing/duplicated asset fails validation; checksum file accompanies GitHub Release assets |
| R04 | npm publish ordering and OIDC trusted publishing | All six binaries publish successfully before either `@ipab/kernel` or `@ipab/kernel-client`; a failed prerequisite blocks both. Require `id-token: write` and provenance attestations for **all eight** same-version packages matching package identity, repository and tag; no unprovenanced fallback |
| R05 | 0.3.0 signing boundary | No macOS notarization or Windows Authenticode step, secret requirement or acceptance gate; checksums/provenance are not represented as OS signing |
| R06 | Non-publishing rehearsal and failure paths | Dry-run/static checks validate pack contents, checksums and workflow permissions without creating releases or publishing npm packages; missing target/checksum/version mismatch stops acceptance |

Static/dry-run success establishes workflow readiness, not that npm has issued an attestation. Actual release acceptance must subsequently record published package provenance and verify downloadable asset checksums; this plan does not authorize remote mutation.

## 7. Exit Criteria for 0.3.0 Release Acceptance

1. **Approval:** Chief Architect approves this plan before TDD starts; any clarified override/recovery boundary is recorded explicitly without altering the frozen ABI.
2. **Hardening:** All Phase 6.5 rows pass, including Job-before-resume ordering, descendant cleanup, explicit cold-root initialization/recovery, trustworthy persistence, Node discovery/rejection and zero downloads.
3. **Native parity:** Linux, macOS and Windows CI are green with the explicit daemon build, positive counts for all seven conformance groups and recorded Rust 1.85.0 compatibility. No zero-test, skipped or cross-built result is presented as native conformance.
4. **Distribution:** Exact launcher/six platform packages and client are validated from packed artifacts; zero `postinstall` scripts; all six binaries have compatible-host smoke evidence; unsupported/missing-binary behavior is actionable.
5. **SDK:** Endpoint byte parity on Unix/Windows; all 19 methods, all 35 ErrorCodes, strict wire types, streaming/Range/CAR and SSE resume/checkpoints pass. Real compiled-kernel and real `.mjs` Bundle end-to-end tests pass across native OSes.
6. **Normative carry-forward:** Close every Phase 6 §9 gap: throttled 10 GiB with measured bounded daemon/client memory under parallel SSE/ping/forced GC; one-hour staging and 15-minute grace; forced GC overlap; pre/post-publication crash durability and reinserted-CID safety; different-user IPC; complete 174/HAMT sweeps; full approval/revocation preservation for jump/sequential Rosters; inert imported credentials; callback/argv-event isolation; two independent non-Rust clients.
7. **Release readiness and final verification:** Six-target workflow/dry-run, SHA256SUMS and OIDC configuration pass; final published assets and npm provenance are verified before declaring the release accepted. OS code signing remains explicitly out of scope.
8. **Honest sign-off:** Attach commit/artifact identity, OS/architecture/tool versions, per-suite counts, scenario evidence and resource measurements. Every pending/ignored/skipped normative obligation is a release blocker until resolved or the owner explicitly changes scope; local historical passes are never sufficient by themselves.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect, 2026-12-19. Reviewed against all nine signed owner decisions, the Phase 6.5 and 7 engineering contracts, and frozen Kernel ABI 1.0.0 §§1–9. This approves the test plan only. Implementation, native execution evidence and release acceptance remain outstanding.
