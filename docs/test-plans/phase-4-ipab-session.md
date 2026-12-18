# Phase 4 Test Plan — `ipab-session`

**Status:** **APPROVED FOR TDD** — Phase 4 test design and implementation may proceed. This is not implementation acceptance.

**Purpose:** Define what must be demonstrated before accepting the Phase 4 session subsystem, without prescribing implementation or test-harness design.

**Authority:** [Kernel ABI 1.0](../../spec/kernel-abi-1.0.md), especially §§2, 3, 4.5, 5, 6, and 8; [engineering plan](../architecture/engineering-plan.md) §§3–4; [HANDOFF](../../HANDOFF.md) Phase 4. The frozen ABI takes precedence over roadmap wording.

## 1. Scope & Out-of-Scope

### In scope

- Local execution of an immutable, structurally valid Bundle with a `.mjs` entry and dependencies supplied within the Bundle, using the installation-selected local Node runtime.
- Trait-decoupled contracts with the program source, launch authorizer, and event publisher. `ipab-session` must not depend directly on sibling `ipab-store` or `ipab-trust` crates.
- Closure protection, safe private read-only materialization, exact-CID authorization for the local device, and final authorization serialized with process creation and trust changes.
- Process-tree supervision, public lifecycle observations, short-lived exit tombstones, transparent NDJSON messages, binary stderr logs, concurrency limits, and cleanup.
- Linux, macOS, and Windows behavior, including Unix process-group and Windows Job Object descendant containment.
- Session-side event publication and snapshot consistency at the event-publisher boundary.

### Out of scope

- Store algorithms, Bundle/type normalization algorithms, CAR/UnixFS interoperability, GC implementation, signature verification, roster persistence, and trust synchronization. Their session-facing outcomes remain in scope.
- Other executable profiles, interpreter guessing, shell execution, package installation, online dependency resolution, UI readiness checks, and business-payload interpretation.
- Full daemon HTTP/IPC hardening, routing, scheduling, SSE replay/filtering/checkpoints, and subscription-ring implementation; these are Phase 5 responsibilities. Session contracts required by that integration are covered here.
- An application sandbox against malicious same-user code, arbitrary host filesystem isolation, or containment of deliberate POSIX process-group escape. The OS user is the ABI security boundary.
- Persistent process recovery, durable logs, reliable message mailboxes, and exactly-once execution.

### Resolved contract clarifications

- **Graceful stop / SIGTERM:** ABI §5.1 specifies a stop frame followed by stdin closure and a five-second grace period; it does not require `session.stop` to send SIGTERM. Test graceful application exit and Unix signal-exit reporting, including SIGTERM where applicable, without substituting SIGTERM for the normative stop contract.
- **`truncated` / dropped prefix:** ABI `LogWindow` has no `truncated` or dropped-byte-count field. Test truncation through `first`, the requested offset, and returned bytes; do not add fields to the closed response.
- **Host-path protection:** The kernel must not interpret caller arguments as host paths or expose unsafe materialization paths. This is not a claim that the launched Node application cannot access resources available to its OS user.

### Matrix conventions

Each row defines required observable outcomes, including negative and boundary cases. Exercise the stated defaults; fixed ABI limits are not tunable defaults. For failures, verify the ABI error code and assigned HTTP status at the subsystem/integration boundary, not a new Phase 4 HTTP server.

Apply §3 closed wire types throughout: required fields, explicit `null` where allowed, lowercase UUIDv4 IDs, UTC millisecond timestamps, canonical unpadded base64url `Bytes`, and `<boot UUID>:<U64>` cursors. Reject missing, duplicate or extra fields, BOM, invalid Unicode and invalid numbers. Distinguish caller validation failures from malformed child output.

## 2. Program Validation, Read-Only Materialization & Launch Trust Serialization Matrix

| ID | What to test | Required outcome |
|---|---|---|
| PV-01 | Valid `.mjs` Bundle, nested safe entry, bundled dependencies, empty and nonempty argv | Launch the exact requested CID directly as `node -- <controlled entry> …argv` with the installation-fixed Node, not a PATH lookup. No shell, interpreter guessing, dependency search through writable parents, or online installation. Successful launch does not imply application readiness. |
| PV-02 | Ordinary file/directory, invalid Bundle, missing or non-file entry, non-`.mjs` entry, unknown or ambiguous executable profile | Non-executable program fails with `session.invalidProgram` / 422; no process, session record, or lifecycle event is created. Structural content failures retain their specific ABI errors rather than being relabeled indiscriminately. |
| PV-03 | Missing root, missing linked blocks, invalid graph, corrupt bytes, storage failure or quota exhaustion | Verify the protected closure before execution. Preserve applicable `content.notFound` / 404, `content.incomplete` / 409 with `missing` (first 64 CIDs at most), `content.invalidGraph` or `content.digestMismatch` / 422, `storage.failure` / 500 or `storage.full` / 507. No partial execution; release reservations, protection and partial workspaces. A missing JS import in an otherwise complete graph is not a missing block. |
| PV-04 | HEAD changes, content replacement at another tree name, and GC pressure during preparation and execution | Execution and authorization remain tied to the exact immutable `appCid`, never a later HEAD resolution. The closure remains protected until preparation fails or the supervised process tree has exited; a surviving descendant keeps it protected. |
| PV-05 | Absolute/host paths, traversal, symlink or link-like entries, unsafe pre-existing workspace paths, reserved names, case and Unicode-folding collisions | Reject unsafe materialization before launch. No overwrite, read-through, dependency loading, or directory escape into host locations; no silent renaming or collision-dependent execution. Exercise platform-specific name rules. |
| PV-06 | Read, modify, replace, delete, or add Bundle content in the runtime workspace; attempted writable-parent dependency fallback | Valid content is readable, materialized Bundle content is read-only under the supported OS protection model, and writable-parent fallback is forbidden. The source content and unrelated host files remain unchanged. |
| PV-07 | Caller-supplied environment, working directory, runtime override, and inherited environment/handles | Unsupported request fields are rejected with `protocol.invalidRequest` / 400. The installed runtime and local-instance endpoint cannot be overridden; inherited secrets, preload options, and unnecessary handles are not exposed. |
| PV-08 | No roster, local device outside roster, approval for another CID/device, revoked or stale approval | Deny untrusted launches before materialization and recheck authorized launches at creation. A negative decision yields `trust.untrusted` / 403; unavailable, unreadable or non-persistable trust state yields `trust.unavailable` / 503, never an empty-trust fallback. No pre-launch record or event. |
| PV-09 | Approval followed by revocation or roster contraction during slow materialization | A stale preliminary approval cannot authorize OS creation. A trust change completed before the final launch boundary is reflected in final authorization and can abort with `trust.untrusted` / 403. |
| PV-10 | Concurrent final launch and `trust.apply` / `trust.install`; many launches contending with changes | Each observed result admits one serialized order covering final authorization and OS creation. No interval permits a completed revocation to slip between the final check and creation. Test both change-first denial and launch-first success. |
| PV-11 | Trust changes after successful creation; unrelated changes and pure roster expansion | Revocation blocks subsequent launches but does not automatically kill a running process. Unrelated changes do not incorrectly deny an otherwise authorized exact CID; pure expansion preserves applicable approvals. |
| PV-12 | Failure or cancellation at preparation, final authorization, and creation boundaries | All resources reach a bounded terminal disposition, without partial executable trees or stale authorization reuse. Client disconnect never retroactively rolls back a completed launch. |

## 3. Process Supervision, Lifecycle & Tombstone Matrix

| ID | What to test | Required outcome |
|---|---|---|
| PL-01 | Repeated `session.start` with identical CID and argv; simultaneous starts | Every successful start creates a distinct lowercase UUIDv4 session ID. No implicit reuse. `appCid` and the original argv array are preserved in snapshots and events, without Node/entry prefixes or argument reordering. |
| PL-02 | `session.inspect` and `session.list` during running, stopping, and exited states | Observe coherent process snapshots and matching publication watermarks. List includes retained tombstones and sorts by start time then ID ascending, including equal-time cases. Queries do not reserve or lock a session for later use. |
| PL-03 | Missing/inaccessible runtime, OS creation or execution failure, containment failure | `session.startFailed` / 502; complete cleanup, no record, and no `running` event. Missing Node does not disable unrelated kernel modules. |
| PL-04 | Immediate success exit, immediate crash, output or exit before start returns | Successful execution under supervision first publishes `running`; early messages/logs and exit follow that boundary. Start returns that publication snapshot even if the process has since exited. Execution-then-crash is distinguishable from failure to execute and leaves a tombstone. |
| PL-05 | `session.stop` on a running process that cooperates with graceful shutdown | Publish `stopping`, reject new messages, send `{"kind":"stop"}` plus LF, then close stdin. Allow application/descendant cleanup and exit without requiring SIGTERM. Both stop and kill acknowledge acceptance with a `Snapshot`, not proof of OS termination. |
| PL-06 | Uncooperative shutdown, repeated stops, full data-write queue, stop racing with exit | Force termination after the five-second grace period; repeated stop does not extend the deadline. Reserved stop capacity remains available under message saturation. Races produce a coherent terminal record, not duplicate terminal transitions. |
| PL-07 | `session.kill` while running or stopping, repeated kill, kill racing with natural exit | Bypass grace and upgrade an existing stop. Both kill and grace expiry force termination by SIGKILL to the entire Unix group or termination of the Windows Job. Publish `exited` only after OS-confirmed termination and required cleanup; repeated stop/kill on a tombstone return its original snapshot. |
| PL-08 | Child/grandchild survival attempts during stop, kill, main-process exit, and launch failure | Unix process-group members and Windows Job Object members are reaped, not just the initial process. Windows breakaway is disallowed. No normal supervised descendant outlives terminal publication. Deliberate POSIX escape remains outside the promised sandbox boundary. |
| PL-09 | Main process exits with descendants or open pipes; pending requests and final stderr | Clean remaining members, bound pipe draining to one second, and settle waiters before publishing terminal state. No indefinite delay from inherited pipe handles. |
| PL-10 | Normal exit code, Unix signal exit including independently delivered SIGTERM, forced kill, unavailable exit information | Report `state:{kind:"exited",endedAt,exit}` with the applicable closed `exit` variant: `code` with UInt code, `signal` with UInt signal, `killed` or `unknown` without numeric fields. Never invent an exit code. |
| PL-11 | Unknown, evicted, expired, or previous-boot session IDs | Inspect/list membership, stop, kill, request, notify, and readLogs agree on retention; operations on absent IDs return `session.notFound` / 404. Malformed identifiers retain protocol-validation errors. |
| PL-12 | Request/notify after stopping or on retained exited sessions; stop/kill on tombstones | New messages return `session.notRunning` / 409. Stop/kill return the retained original snapshot, rather than restarting shutdown or changing exit metadata. |
| PL-13 | Tombstone retention just before/after 60 seconds; more than 256 exits; tied exit times | Retain short-lived exited snapshots and logs, then remove them on expiry or capacity pressure in exit order. Eviction releases associated resources; active sessions are not evicted as tombstones. |
| PL-14 | Restart and client disconnect | Restart restores neither active records nor tombstones/logs. Disconnect alone does not stop a supervised process. Lost start responses leave an unknown result, not an automatic retry or duplicate suppression promise. |
| PL-15 | Argv count 0/256/257; aggregate UTF-8 length below/at/above 8 KiB; compact JSON below/at/above 9 KiB; NUL and escape-heavy Unicode | Accept only arrays satisfying all limits. Reject NUL or invalid wire data with `protocol.invalidRequest` / 400 and size excess with `protocol.tooLarge` / 413. Measure byte/encoded limits, not character counts; preserve accepted empty strings, flags, punctuation, and Unicode exactly. |
| PL-16 | Arguments resembling shell operators, Node options, URLs, host paths, or endpoint overrides | Pass as literal application arguments only. No shell interpolation, kernel host-path access, runtime-option injection, or caller override of the instance endpoint. |
| PL-17 | Containment at first execution, including immediate descendant creation | Unix: independent process group and exec-error pipe distinguish failed exec from immediate exit. Windows: suspended creation, membership in a non-breakaway `KILL_ON_JOB_CLOSE` Job before resume. Failure at any pre-publication stage leaves no running tree, record or event. |
| PL-18 | State transitions interleaved with logs, messages, unrelated publications and queries | Each visible transition publishes `session.stateChanged` with the full `Process`, not a `Snapshot`. Visibility, event append and query watermarks share one order. Check `{process,cursor}` and `{processes,cursor}` against that order, not session-local counters. Tombstone disappearance is reconciled by query, not a new event type. |

## 4. Transparent NDJSON Channel Matrix

| ID | What to test | Required outcome |
|---|---|---|
| CH-01 | Requests from concurrent clients to one/many sessions; reverse-order replies; identical-looking payloads | Correlate by session and kernel-generated random UUIDv4 request ID. Only the originating request receives the response `Payload`, never a broadcast. No cross-client/session leakage. |
| CH-02 | Empty, binary, non-UTF-8, and business-error payload bytes; decoded payload at/above 64 KiB | Valid payload bytes pass unchanged; the kernel interprets only the envelope. Oversized caller payloads return `protocol.tooLarge` / 413; malformed caller envelopes return `protocol.invalidRequest` / 400, without blaming the child channel. |
| CH-03 | Arbitrary byte-stream splitting/coalescing, partial Unicode, multiple frames, frame at/above 128 KiB including LF | Accept valid LF-delimited UTF-8 JSON objects independent of I/O boundaries. Never interleave concurrent writes or treat one read as one frame. Enforce frame bounds before unbounded accumulation. |
| CH-04 | Child malformed JSON, invalid Unicode, non-object/unknown-kind envelope, duplicate or unknown fields, invalid ID/base64url, oversized frame/payload, EOF with incomplete frame | Fail with `session.channelFailed` / 502, settle outstanding requests, and clean the supervised tree. Do not forward malformed output as a business message or continue at an unsafe framing boundary. |
| CH-05 | Unsolicited valid messages, including messages before/after outstanding replies | Emit exactly the accepted `session.message` payload and session ID through the shared publisher; no request is consumed to deliver an unsolicited message. |
| CH-06 | `session.notify` delivery, slow writes, application that does not process notifications | Confirm only after the entire line is written, not when enqueued and not on application processing. Enforce the five-second write bound; stalled/damaged channels fail and clean up. |
| CH-07 | Request timeouts 1/120000 ms, 0/120001 ms, queue delay consuming the timeout | Valid requests measure the deadline from queue entry, not completed write. Deadline expiry returns `session.timeout` / 504 and releases the waiter; invalid bounds return `protocol.invalidRequest` / 400. Timeout alone does not kill a healthy session. |
| CH-08 | Late, unknown, repeated, wrong-session, or already-cancelled reply IDs | Discard syntactically valid unmatched replies without broadcasts, revived waiters, or completion of another request. Repeated payloads are not treated as new business requests. |
| CH-09 | Client cancellation/disconnect before queueing, during write, and after delivery | Release waiters and quota. Once a frame starts, finish it or close the channel before any next frame; never splice frames. A delivered side effect cannot be undone and is not automatically retried. |
| CH-10 | Clean stdout/stdin closure, child exit with pending requests, writes to a closed pipe | Settle pending requests with the applicable `session.channelFailed` / 502; no hangs or successful partial writes. After lifecycle transition, reject new messages with `session.notRunning` / 409; after eviction, use `session.notFound` / 404. |
| CH-11 | One session at 32/33 waiters, aggregate at 256/257, 1 MiB write-queue boundary | Enforce independent finite limits with `kernel.busy` / 503 on exhausted capacity; preserve stop capacity. Completion, timeout, rejection, cancellation, and channel failure all restore quota. |
| CH-12 | Message publication racing with state changes, snapshots, and publisher pressure | Preserve accepted event payloads and the shared publication order; no message/log event predates successful `running` or follows final drained `exited`. Session activity cannot create an unbounded event backlog or bypass publisher bounds. |
| CH-13 | Exact frame direction, fields and payload nesting | Stdin: `request` with `id,payload`, `notify` with `payload`, `stop` with neither. Stdout: `response` with `id,payload`, `message` with `payload`. Each has a `kind` discriminator; `payload` is exactly `{data:Bytes}`. Reject wrong-direction frames as in CH-04. Notify returns `{}`; `session.message` carries exactly `{sessionId,payload}`. |

## 5. Bounded Binary Stderr Ring Buffer & `session.readLogs` Matrix

| ID | What to test | Required outcome |
|---|---|---|
| LG-01 | Empty stderr, arbitrary binary/NUL/invalid UTF-8, no LF, high-rate output | Drain continuously without newline or UTF-8 assumptions. Log storage is a bounded 256 KiB in-memory window per retained session, not proportional to lifetime output. |
| LG-02 | Less than/exactly/more than ring capacity; repeated wraparound and oversized incoming output | Preserve the newest suffix in exact byte order. `first` advances only as prefixes are dropped; `end` counts all accepted stderr bytes from zero and never resets at wraparound. |
| LG-03 | Event slices and readLogs overlapping the same output | Each `session.log` is exactly `{sessionId,offset,data}` with at most 16 KiB of original bytes and the matching absolute starting offset. Consecutive slices reconstruct stderr without gaps or duplication at publication, including across ring wraparound. |
| LG-04 | `offset:null`, offset at first, in the retained window, and exactly at end | Null starts at `first`; reads return at most the requested byte limit. At end return empty data and `next = end`. Always satisfy `first ≤ next ≤ end` and exact byte-length/next-offset correspondence from the effective start. |
| LG-05 | Requested offset older than first after prefix loss | Clamp to `first`, return retained bytes, and expose the gap through `first > requested offset`. This is the normative truncated/dropped-prefix indication; do not invent a `truncated` field or zero-fill missing data. |
| LG-06 | Offset greater than end, malformed/noncanonical U64, values beyond U64 range | Future valid offsets return `session.invalidOffset` / 422. Invalid wire offsets return `protocol.invalidRequest` / 400. No wrapping, signed conversion, or floating-point precision loss. |
| LG-07 | Offset arithmetic crossing 32-bit and JSON-safe-integer boundaries, up to U64 maximum | Offsets remain exact canonical U64 decimal strings with no wrap, corruption or reuse. Test through the last representable offset. ABI 1.0 defines no post-exhaustion behavior; do not prescribe an error code or lifecycle transition beyond that range. |
| LG-08 | Limit 1/262144, 0/262145, fractional/negative values; repeated small reads | Accept the inclusive byte range only; reject invalid limits with `protocol.invalidRequest` / 400. Return contiguous retained ranges without character-boundary trimming; use `next` for continuation. |
| LG-09 | Concurrent appends, overwrites, reads, and final drain | `LogWindow` contains exactly `{first,next,end,data,cursor}` at one publication watermark. `end` is exclusive and `next` equals the effective start plus decoded byte count. Later appends do not alter returned data; callers can identify intervening prefix loss on subsequent reads. |
| LG-10 | Retained exited sessions, tombstone expiry/eviction, restart, resource inspection | Logs remain readable with tombstones, then disappear with them. Never persist stderr to disk, the content tree, or a secondary unbounded cache. Session materialization must not become a log archive. |

## 6. Concurrency, Resource Bounds & Shutdown Matrix

| ID | What to test | Required outcome |
|---|---|---|
| CR-01 | Default 128 active sessions, concurrent starts at the boundary, many blocked preparations | No over-admission or hidden unbounded pending starts. Exhaustion returns `kernel.busy` / 503; stopping processes remain active until reaped. Failed/rejected starts and completed exits restore capacity. |
| CR-02 | Active cap, tombstone cap, waiter caps, write queues, logs, and publisher pressure simultaneously | Budgets are independently enforced; repeated churn, malicious stderr, or slow readers do not grow memory with total historical traffic. One saturated session does not corrupt or indefinitely stall unrelated sessions or shutdown. |
| CR-03 | Concurrent stop/kill/inspect/list/request/readLogs, natural exit, and tombstone expiry | Results admit coherent lifecycle/publication ordering. No duplicate exit events, use-after-eviction observations, lost quota, or success after a known rejection boundary. A snapshot is not a future liveness guarantee. |
| CR-04 | Slow materialization and authorization while unrelated sessions exchange messages and exit | Session-side blocking work does not indefinitely starve I/O, deadlines, cleanup, or independent publisher progress. Kernel-wide pool and ping-slot behavior is reserved for Phase 5 integration. |
| CR-05 | Graceful kernel shutdown with running/stopping sessions, descendants, full queues, and in-flight starts | Stop admitting launches, settle or reject outstanding starts, terminate all supervised trees within bounded grace/cleanup windows, and release all reservations, waiters, program protection, and runtime directories. A racing launch cannot escape shutdown accounting. |
| CR-06 | Every launch failure, channel failure, normal exit, force kill, and shutdown path | No orphan supervised child/grandchild, unreaped process, leaked pipe/handle, retained quota, or leaked temporary materialization directory. Cleanup must be observable on all supported OSes. |
| CR-07 | Daemon termination and restart; platform-supported supervisor-loss behavior | Closing the last Windows Job handle terminates remaining members. Unix group cleanup on normal shutdown is mandatory; abrupt supervisor-loss cleanup is not guaranteed by §5.1. Verify any additional Unix guarantee separately, without requiring a watchdog. |
| CR-08 | Multiple isolated manager/instance boundaries with identical Bundle and argv | Session IDs, local endpoint configuration, authorization, messages, events, logs, and runtime directories do not cross instances. No default-instance fallback by a launched application. Full endpoint/lock alias testing remains Phase 5. |
| CR-09 | Error paths under capacity/storage/authorization/process failures | Preserve the specific ABI error/status, closed failure shape, and null detail where none is specified. Diagnostics contain no host paths, keys, or raw application payloads. Overload permits explicit caller backoff, not automatic replay of start/notify/request. |

## 7. Exit Criteria for Phase 4 Acceptance

1. **Approval before TDD:** Satisfied by the sign-off below. Tests must respect the resolved clarifications and the ABI boundaries in LG-07 and CR-07.
2. **Traceable coverage:** Every matrix row has recorded verification evidence or an explicit architect-approved deferral with the owning phase. No required Phase 4 behavior is silently excluded.
3. **Real process evidence:** Linux/macOS process-group and Windows Job Object scenarios demonstrate launch-failure distinction, immediate-exit tombstones, graceful stop escalation, force kill, main-exit descendant cleanup, binary logs, and concurrent out-of-order replies. Boundary-only evidence does not replace OS supervision evidence.
4. **Race and failure evidence:** Both serialized trust/launch orders, lifecycle/cancellation races, saturated budgets, partial frames, and preparation/channel failures demonstrate correct rejection and complete resource recovery.
5. **Security and resource acceptance:** Exact-CID/local-device authorization fails closed; unsafe materialization and runtime overrides cannot launch; all declared limits remain finite; no supervised orphans, leaked workspaces, persistent stderr, or cross-instance leakage remain.
6. **Boundary compliance:** `ipab-session` depends on `ipab-protocol`, not sibling Layer 1 crates, and provides testable program-source, authorization, and event-publication contracts. Final trust/creation serialization and snapshot/event ordering requirements are explicitly handed to Phase 5 wiring.
7. **Quality gates at implementation acceptance:** Workspace formatting, warning-free workspace clippy, workspace tests, and the Rust 1.85.0 MSRV check pass; required process behavior is verified on Linux, macOS, and Windows. This documentation-only planning task does not run or create those tests.
8. **Persistent handoff:** The Phase 4 completion handoff records exercised cases/platforms, commands/results, residual risks, and Phase 5 integration obligations. Acceptance has no unresolved critical correctness, containment, or cleanup defects.

**Deferred integration acceptance:** Phase 5 must verify the real store/trust adapters, final-launch serialization against actual trust transactions, global scheduling, and authoritative snapshot/SSE publication. Phase 6 must exercise the relevant ABI §9 black-box suites, especially concurrent gateways, immediate crashes, descendant cleanup, binary-log overwrite, and multi-instance isolation. Phase 4 approval alone is not full daemon conformance.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`), 2026-12-19.

Reviewed against frozen ABI §§2–6 and 8, engineering plan §§3–4 and HANDOFF Phase 4. Graceful stop uses the stop frame, stdin closure and five-second grace, not a required SIGTERM. Log gaps are indicated by `first > requested offset` for non-null offsets, not a `truncated` field. Phase 4 verifies the program-source, launch-authorization and event-publication contracts; Phase 5 owns their cross-subsystem wiring.
