# Phase 5 Test Plan — `crates/ipab-kernel`

**Status:** **APPROVED FOR TDD** — see Architect Review Sign-Off.
**Target:** IPAB ABI 1.0.0 local microkernel daemon.
**Purpose:** Define what must be tested and the observable acceptance criteria, not implementation design.

## 1. Scope & Out-of-Scope

### Authority and phase boundary

The frozen [ABI specification](../../spec/kernel-abi-1.0.md) is normative, followed by [HANDOFF.md](../../HANDOFF.md) and the [engineering plan](../architecture/engineering-plan.md). Primary coverage is ABI §§1, 2, 3, 6, 8 and 9; §§4, 5 and 7 define the subsystem behavior that must remain correct through daemon orchestration.

Phase 5 owns:

- Daemon startup, instance isolation, deterministic local IPC, exclusive ownership and mutual OS-peer authentication.
- Strict HTTP/1.1 dispatch, framing, validation, error translation, bounded scheduling and cancellation.
- End-to-end wiring of `ipab-protocol`, `ipab-store`, `ipab-trust` and `ipab-session`: all control routes, file/CAR streams, launch authorization, content protection and unified events.
- Snapshot/publication consistency, SSE replay and resource bounds.
- Readiness, graceful shutdown, failure isolation and restart behavior.

The evidence tiers are daemon contract tests, daemon/subsystem integration tests and native OS IPC/lifecycle tests. Actual transport boundaries and actual supervised processes must be exercised where their behavior is the acceptance subject; a simulated subsystem alone does not establish that boundary.

Out of scope:

- Reimplementing or exhaustively retesting Phase 1–4 parsing, cryptography, UnixFS, GC or process-supervisor algorithms. Reuse their established fixtures and test the integration contracts that Phase 5 can break.
- Phase 6's independently exercised, cross-language, real-binary black-box conformance suite and its full stress/delivery-order enumeration. Phase 5 prepares and verifies its daemon prerequisites; it does not claim Phase 6 completion.
- Network listeners/clients, HTTP/browser gateways, static hosting, browser authentication, synchronization, team authorization, packaging and TypeScript access-layer delivery.
- App business readiness, business payload semantics or sandboxing hostile programs with the same OS identity.

### ABI §9 acceptance ownership

**Ruling: seven mandatory black-box groups, not five.** The counts in [conformance/README.md](../../conformance/README.md) and HANDOFF Phase 6 are stale. The frozen ABI §9 enumeration governs, consistent with engineering plan §6. Phase 5 checks daemon behavior using representative integration cases; Phase 6 independently exercises **all seven** groups against the real binary across languages. The right column summarizes, not replaces, §9.

| §9 | Phase 5 daemon evidence | Phase 6 black-box obligation |
|---|---|---|
| 1 | IPC-01–10, HTTP-07–11, DATA-05–08 | Native identity, endpoint collisions, fragmented I/O and truncation; throttled 10 GiB transfer with concurrent ping, subscription and forced GC, without linear memory growth. |
| 2 | CTRL-03–04, DATA-01–03 | Compare empty, exact-block, 174-block boundary and HAMT threshold CIDs; CAR disorder, duplicates, missing blocks, bad hashes and header-only imports; randomized ranges, suffixes, empty files and 416. |
| 3 | CTRL-05–06, DATA-04, LIFE-07 | Two-writer CAS, late batch failure, uploads beyond staging expiry, deduplication and conflict retries without retransmission; crashes after block persistence and after root switch. |
| 4 | CTRL-07–14, EVT-01–08, LIFE-05–06 | Two gateways with reordered replies, failed start versus immediate crash, forced tree cleanup, binary log overwrite, filtered checkpoints, slow disconnect and old-boot rejection. |
| 5 | CTRL-15–19, LIFE-03–04 | Enumerate deliveries of global approval, targeted revocation, offline approval, global revocation and explicit reapproval; check stale signatures, unaffected devices and inert imported credentials. |
| 6 | CTRL-07, CTRL-16–19, LIFE-06 | Direct and stepwise `(1,1) → (2,1) → (3,1)` preserve 30 approvals and all revocations. Remove the U64-max key at `(4,4)`, expand to `(5,4)`; direct jump also rejects old decisions, new key starts at 1. Reject same-epoch substitution and restart rollback. |
| 7 | IPC-01–05, IPC-11, CTRL-03, CTRL-07–09, EVT-01 | Concurrent deep same-user workbenches, aliases, isolated locks/trees/App callbacks/trust; §4.1 TID vector, omitted schema versus explicit `true`, original argv in snapshots and events. |

### Coverage conventions

Each matrix row is an acceptance obligation. For bounded inputs/resources, cover below, at and above the bound; for races, cover both observable orderings and contention. Defaults below are the normative baseline: deployments may adjust budgets only while retaining finite upper bounds. Record the tested configuration, OS, outcomes, resource high-water marks and residual resources. Security rejection must precede dispatch or side effects.

## 2. State Directory, Deterministic Endpoint, Lock & Peer Auth Matrix

| ID | What to test | Acceptance criteria |
|---|---|---|
| IPC-01 | Explicit/default state directory; relative paths, dot segments, trailing separators, aliases and deep paths | Daemon and client independently obtain the same canonical identity. Relative paths are resolved from their respective working directories. Equivalent aliases select one instance; different canonical directories remain distinct. Request fields cannot override the chosen instance. |
| IPC-02 | Canonicalization rules and failure | Unix identity uses the absolute resolved path. Windows identity uses the normalized actual-case local path with volume GUID and backslashes. Remove a trailing separator only for a non-volume-root path; do not case-fold, Unicode-normalize or append NUL. Non-lossless UTF-8, inaccessible/invalid directories or normalization failure produce startup/connection failure, not an alternate endpoint. Clients do not create missing state directories. |
| IPC-03 | State-directory creation and ownership/permission hardening | The daemon creates the directory securely and verifies ownership and ACLs on the opened directory before acquiring its in-directory lock. Unsafe ownership/ACLs or substitution cannot redirect the lock or writes. State, trust and runtime data retain their required private protection. |
| IPC-04 | Exclusive lock: simultaneous starts, aliases, restart, startup failure | Exactly one writer owns each canonical state directory. A loser cannot alter state or disturb the winner. Ownership lasts until cleanup/exit; failed startup releases resources it acquired. Alias-based starts cannot bypass the lock. |
| IPC-05 | Deterministic endpoint derivation | The state hash is the first 32 lowercase hex characters of SHA-256 over canonical-path UTF-8. Linux selects `/run/user/<euid>/ipab/<stateHash>.sock`, falling back to `/tmp/ipab-<euid>/<stateHash>.sock` only for an absent user runtime directory, never an unsafe or inaccessible one. macOS selects `/private/tmp/ipab-<euid>/<stateHash>.sock`. Windows selects `\\.\pipe\ipab-<sidHash>-<stateHash>` with the full lowercase hex SHA-256 of the canonical SID string in UTF-8. Independent derivations match known expected endpoints. |
| IPC-06 | Unix endpoint path hardening | Endpoint-directory components reject symlinks, even though state identity canonicalization resolves aliases. Shared temporary parents are system-owned and sticky; the private endpoint directory is current-user-owned `0700` and socket `0600`, without an exposure window. Paths including NUL respect Linux 108-byte/macOS 104-byte limits and remain bounded independently of state-directory depth. |
| IPC-07 | Endpoint collision and stale-node handling | A live endpoint, wrong-owner node, non-socket node or uncertain ownership/listener state causes failure: no takeover or random address. Only the lock holder removes a same-owner socket confirmed to have no listener. Cleanup cannot unlink another live instance's endpoint. |
| IPC-08 | Unix mutual peer authentication | Same-UID peers connect; different UIDs are rejected on Linux and macOS. The client rejects a wrong-UID server and the server rejects a wrong-UID client before dispatch. PID/path/hash knowledge is not authorization. |
| IPC-09 | Windows endpoint security and semantics | Current-user-only, non-inherited DACL; remote clients rejected; first-instance ownership protected. Full-duplex byte-mode operation supports independent concurrent connections and retains a listener. Busy clients may retry with short bounded backoff, never by selecting another transport/instance. |
| IPC-10 | Windows mutual SID authentication | The client checks the server process SID using identification-level access. The server authenticates the client token after initial bytes and before dispatch, restores its own identity afterward, and closes mismatched peers. Failed authentication creates no session, content or trust mutation. |
| IPC-11 | Two same-user workbenches operating concurrently | Endpoints, locks, content/HEAD, device IDs, trust state, runtime caches, session tables and event watermarks are isolated. Management calls and App callbacks use the selected instance; no silent fallback to the default. Closing one daemon does not affect the other. |
| IPC-12 | Local-only authority boundary | No TCP/UDP listeners, outbound network requests, external-service dependency, web host, bearer-token authentication or endpoint discovery files. No proxy/DNS/redirect fallback. Host paths, URLs, handles and arbitrary host commands are not accepted as request authority. Root/runtime launch configuration is not mutable through IPC. |

Native same-user/different-user authentication and Windows remote-client rejection are platform obligations, not optional substitutes for endpoint-name checks. Container/WSL path mapping is deployment-owned; no ABI discovery behavior is added.

## 3. Strict Local HTTP/1.1 Subset & Framing Matrix

| ID | What to test | Acceptance criteria |
|---|---|---|
| HTTP-01 | Route and method dispatch | All 19 control methods map only to their case-sensitive `POST /v1/<domain>/<action>` routes. File/CAR permit only their specified GET/POST verbs; events only GET. Wrong verbs on known routes return `405 protocol.wrongMethod` with correct `Allow`; unknown routes return `404 protocol.unknownRoute`. No RPC envelope, batch, request ID or alternate API surface. |
| HTTP-02 | Request target and queries | HTTP/1.1 origin-form and the required Host syntax are enforced; `localhost` is not an authorization credential. Reject duplicate/unknown query parameters and missing required parameters. GET content paths decode UTF-8 percent escapes exactly once; `+` stays literal. `root=head` captures HEAD; JSON paths do not undergo percent decoding. |
| HTTP-03 | Media and encoding | Control requests use UTF-8 `application/json`, file uploads `application/octet-stream`, CAR uploads `application/vnd.ipld.car; version=1`. Unsupported media/encoding returns `415 protocol.unsupportedMedia`; no implicit conversion. Success types match the route, including SSE. |
| HTTP-04 | Strict JSON on every control route | Closed objects, required fields and explicit nullable values are enforced. Duplicate keys, BOM, illegal Unicode, non-finite/unsafe numbers and malformed canonical identifiers/U64 strings fail without side effects. Empty arguments are `{}`, not a missing body. No loose parser bypass in daemon wiring. |
| HTTP-05 | Header/request-line limit | Combined request line and headers are bounded at 32 KiB; excess returns `431 protocol.headersTooLarge` where a safe response is possible. Unclassified connection occupancy remains bounded during incomplete headers. |
| HTTP-06 | Body and response bounds | Control bodies are bounded at 2 MiB; over-limit requests return `413 protocol.tooLarge`. JSON success responses remain at most 4 MiB and error bodies at most 16 KiB. File/CAR aggregate length is not subject to the control-body cap; their own block/graph limits still apply. |
| HTTP-07 | Ambiguous or unsupported framing | Reject repeated Content-Length (even identical), Content-Length plus Transfer-Encoding, unsupported transfer encodings, malformed chunk syntax, folded headers, trailers and upgrades. JSON requires Content-Length, never chunked; uploads require length or chunked; GET has no body. Ordinary responses declare Content-Length. No ambiguous framing is dispatched. Close when the boundary cannot be safely recovered. |
| HTTP-08 | Byte segmentation, truncation and connection reuse | Arbitrary fragmentation/coalescing of headers, chunks and application records does not change results, including on Named Pipes. EOF/half-close is not upload completion. Short declared bodies or missing chunk terminators never yield success. Sequential control reuse works; pipelining is not supported. File, CAR and SSE each occupy an exclusive connection. |
| HTTP-09 | Response invariants and mid-stream failures | Every response has `Cache-Control: no-store`. File downloads have exact Content-Length; CAR and SSE are chunked. After success headers, failure closes the stream rather than inserting JSON, padding bytes or a false successful terminator. Truncation is detectable from length/termination and CAR closure. |
| HTTP-10 | Request, idle and progress timeouts | Header read timeout is 5 s; request-read timeout returns `408 protocol.timeout` before success headers when feasible. Idle control connections are reclaimed after 30 s. A stream is canceled only after 60 s without I/O progress, not because total length/duration is large. Timing checks allow documented scheduling tolerance without unbounded delay. |
| HTTP-11 | Busy/backpressure admission | Saturation returns `503 kernel.busy` when safely reportable and releases rejected/abandoned capacity. Read headers before classifying; preserve independent class limits and probe capacity. No unbounded queue or admission via another class. |
| HTTP-12 | Strict failure envelope and code translation | All pre-success route failures are non-2xx JSON with exactly the ABI `error` envelope, closed code set and valid detail variant (or `null`). Messages disclose no host paths, keys or original payloads. Exercise applicable §8 mappings: 400, 403, 404, 405, 408, 409, 413, 415, 416, 422, 431, 500, 502, 503, 504 and 507. |
| HTTP-13 | Error details and recovery semantics | Verify conflict `head`/`path`, bounded `missing` (at most 64 CIDs), cursor and authority details, field pointers, and Range headers. A transport interruption is not a fabricated JSON error. Disconnect does not roll back committed effects or imply safe automatic retry of start/notify/request. |

For both `file` and `car`, require `POST /v1/content/<kind>` → `200` JSON `{cid,protectedUntil}` and `GET /v1/content/<kind>?root=…&path=…` → `200` of the corresponding upload media type (also `206` for file ranges). Both downloads carry `Ipab-Root-Cid` and `Ipab-Node-Cid`; neither upload publishes. Controls return `200` JSON; `GET /v1/events?topics=…&sessions=…` returns `200 text/event-stream` only after validation.

Apply §3 to requests, responses and event data: canonical UInt/U64 bounds, millisecond UTC times, lowercase UUIDv4, unpadded base64url and canonical CIDs. Exercise `/`, 4096 UTF-8 bytes, 256 segments and 1–255 bytes per NFC segment; reject empty/dot segments, trailing separators except `/`, backslashes, NUL and controls. Check case sensitivity and single HEAD capture on both JSON and GET paths.

Malformed input is rejected independently on every affected plane. Peer identity mismatch closes the connection before dispatch. Framing failures return `400 protocol.invalidRequest` when safely reportable and no more specific §8 mapping applies; close without a response if unsafe.

## 4. Control, Data & Event Plane Integration Matrix

### 4.1 All 19 control methods

Each method must be exercised over the selected local transport with its valid success shape and relevant validation, not-found/conflict, resource and subsystem failure paths. Verify observable state/event effects, not merely route presence.

| ID | Method | End-to-end coverage and invariant |
|---|---|---|
| CTRL-01 | `kernel.ping` | Returns an empty JSON object without reading storage; remains available through unrelated storage/trust failures and class saturation using reserved probe capacity. |
| CTRL-02 | `kernel.inspect` | Reports ABI/implementation versions separately, stable persisted device ID, non-null initial empty-directory HEAD and an atomic HEAD/cursor pair. Device ID survives restart, trust rotation and HEAD rollback. |
| CTRL-03 | `content.inspect` | Resolves explicit snapshots and single-captured HEAD targets; returns actual root/terminal CIDs and correct file/raw/directory/Bundle views, including invalid-manifest directories. Check the §4.1 TID vector and distinguish omitted schema from explicit `true`. |
| CTRL-04 | `content.list` | Directory/Bundle logical entries are byte-sorted, pagination is exclusive and bounded (1–1024); continuation anchored to the returned directory CID remains stable across concurrent HEAD changes. |
| CTRL-05 | `content.probe` | `missing`/`partial`/`complete` answers preserve input length/order (1–4096 CIDs). Hits and protection are atomic against GC; returned common protection deadline is honored. |
| CTRL-06 | `content.commit` | HEAD/per-path CAS, same-name versus different-name writers, batch overlap/size rejection and late conflict leave no partial publication. Persisted root change emits exactly one corresponding event/cursor; no-op emits none. Conflict preserves staged content; upload is not implicitly repeated. |
| CTRL-07 | `session.start` | Exact approved immutable Bundle CID, supported executable profile and original argv are used; every start creates a new session. Content closure stays protected through execution. Revocation/roster changes and final launch authorization have one consistent order; no revoked launch slips through. Invalid/untrusted/missing-runtime/OS-failed launches clean up without a phantom running record. |
| CTRL-08 | `session.inspect` | Returns current live/stopping/exited snapshot with a consistent publication watermark; missing or expired records return `session.notFound`. |
| CTRL-09 | `session.list` | Returns one consistent table copy and cursor, ordered by start time then ID; bounded live/tombstone population and exact caller argv survive response/event serialization. |
| CTRL-10 | `session.stop` | Publishes stopping, rejects new messages, allows the 5 s grace then cleans the entire supervised tree. Repetition does not extend the deadline; tombstones return their existing snapshot. Acceptance is not falsely reported as confirmed exit. |
| CTRL-11 | `session.kill` | Immediate tree termination can upgrade stop; terminal state follows OS-confirmed cleanup. Repeated calls on retained tombstones preserve the result. |
| CTRL-12 | `session.request` | Binary payload round-trip, concurrent/out-of-order replies and cross-session isolation. Timeout starts at queueing (1–120000 ms); waiter limits, disconnect, channel damage and late/unknown/duplicate replies never misroute or leak waiters. Replies are not broadcast events. |
| CTRL-13 | `session.notify` | Confirms complete frame write, not App processing. The 5 s write bound, cancellation, queue saturation and stopped-session behavior release resources without joining partial frames. No request-response waiter is created. |
| CTRL-14 | `session.readLogs` | Binary data, absolute offsets, retained-window gaps and exclusive next offset agree with `session.log` events. Null/old offsets, ahead-of-end errors and limits (1–262144 bytes) work; logs vanish with tombstones and never enter content storage or persistent logs. |
| CTRL-15 | `trust.inspect` | Isolated authority is returned, including no-roster zero generation/epoch and null roster; unsafe/unreadable trust state fails closed, not as an empty authority. |
| CTRL-16 | `trust.install` | Signed roster persists monotonically; same-payload reinstallation is idempotent. Same-epoch expansion preserves approvals and revocations even across skipped generations. A higher epoch invalidates old decisions even on a direct jump. Reject same-epoch member replacement, rollback and conflicts without changing launch eligibility. |
| CTRL-17 | `trust.evaluate` | Exact CID/device/current-membership and global/targeted revocation barriers determine the verdict. No cached approval bypass after revocation, epoch change, content change or trust outage. |
| CTRL-18 | `trust.apply` | Only signed current-authority decisions can mutate trust. Replays are idempotent; conflicts reject; out-of-order approvals/revocations cannot resurrect stale authorization. Mutation is serialized with the final launch check. |
| CTRL-19 | `trust.list` | Exact-scope, issuer-sorted exclusive pagination (1–16 issuers), original signatures with revoke before approve, and persistent revision reflect actual changes; content import/GC/rollback has no effect. |

For CTRL-07–14 verify original argv (≤256 items, ≤8 KiB UTF-8, ≤9 KiB compact JSON, no NUL) without interpreter/entry additions. Defaults: 128 active processes, 256 tombstones evicted in exit order at capacity or after 60 s. Disconnect does not stop a session. Exercise 64 KiB decoded payloads, 128 KiB frames including LF, 32 waiters per session/256 globally, 1 MiB per-session write queue with separate stop capacity, and 16 KiB binary log slices over a 256 KiB per-session ring.

Additional integration obligations: importing content containing credentials does not install trust; trust does not retain program content; publishing does not execute; execution does not implicitly open documents. Revocation blocks later launches but does not automatically kill an already-running program.

### 4.2 File/CAR streaming and resource isolation

| ID | What to test | Acceptance criteria |
|---|---|---|
| DATA-01 | File upload/download round-trip | Empty, boundary-sized, multi-block and large streams return correct receipts/CIDs and exact bytes. Upload does not change HEAD or emit head-change events. Downloads expose root/node headers, quoted terminal-CID ETag, byte-range support and exact length. Explicit snapshots remain coherent while HEAD changes. |
| DATA-02 | Single Range | Closed, open-ended and suffix ranges, cross-block reads, clipped endpoints and oversized suffixes produce correct `206` bytes/Content-Range. Malformed/reversed/multi-range is `400`; empty-file/zero-suffix/out-of-bounds is `416` with `bytes */N`. No Range returns `200`, including empty content. Nonintersecting branches are not read; no prefix-length-dependent scanning. |
| DATA-03 | CAR import/export | Standard single-root CARv1, deterministic root-first/depth-first link order and one output per CID. Out-of-order/duplicate records and omitted locally available blocks work; header-only import succeeds only with a complete local closure. Bad hash/layout/length, missing closure and truncation never return a successful receipt. Validate header ≤4 KiB, blocks ≤2 MiB and graph limits through the daemon. |
| DATA-04 | Active references and GC integration | Upload, download/export, commit candidates and running programs retain the required closures during concurrent GC. Successful upload protects the root for at least one hour after completion; failed/canceled uploads protect verified blocks for one hour after termination. Old HEAD retains its 15-minute grace. Long upload/duplicate-hit/conflict flows do not lose protection based on first-block age. |
| DATA-05 | Global memory and large-input behavior | Concurrent file/CAR/block work shares one 128 MiB block-memory ceiling, not a ceiling per stream/instance operation. Each stream uses at most two 256 KiB I/O buffers. Memory does not scale with total file/CAR bytes, directory size or traversal link count; bounded temporary-storage quota is honored. The block ceiling is not incorrectly treated as a total-process RSS cap. |
| DATA-06 | Admission and independent plane budgets | Baseline caps: 32 unclassified, 64 short-control, 32 slow-operation, 16 data and 32 subscriptions, with independent ping capacity. Saturate each separately and combined: no borrowing that defeats isolation, no starvation of short calls by streams/CPU-heavy work, no unbounded work backlog. |
| DATA-07 | Backpressure and fairness | With less allowance than needed to finish a block, its read/generation pauses before consuming that block. Pressure reaches the local transport. While one stream remains stalled, ping, an unrelated admitted short call and event publication complete; eligible streams resume as capacity returns, without starvation. |
| DATA-08 | Cancel, stall, storage failure/full | Closing a stream releases operation capacity, references and temporary resources while preserving verified-block staging. Mid-download failure is detectably truncated. Storage failure maps to `500 storage.failure`, quota/disk-full to `507 storage.full`; no partial HEAD switch or eviction of protected blocks. Resumption uses probe/new requests, not a hidden upload lease. |

Phase 5 requires a transfer-size sweep and concurrent GC/probe/event activity demonstrating a memory plateau and independent progress. Phase 6 owns the full throttled 10 GiB black-box run and cross-language validation.

### 4.3 Unified event publication and SSE

| ID | What to test | Acceptance criteria |
|---|---|---|
| EVT-01 | Authoritative sequence and payloads | Every SSE `id` is `<boot>:<seq>` (fresh lowercase UUIDv4 per start, canonical U64 initially `0`, incremented once per business event across domains). Verify `event` and single-line JSON `data`: `content.headChanged` `{previousHead,headCid}`, `session.stateChanged` full `Process` with original argv, `session.message` `{sessionId,payload}`, `session.log` `{sessionId,offset,data}`. Blank line ends each frame. No reply or no-op commit event. |
| EVT-02 | Snapshot/publication ordering | `kernel.inspect`, session inspect/list/readLogs and mutation results agree with the same visibility order. Durable HEAD precedes its event. A snapshot at a cursor includes the state/log changes through that watermark; later events are not silently lost between snapshot and subscription. No mixed HEAD/cursor or log-offset/event pair under races. |
| EVT-03 | First subscribe and replay-to-live | Without Last-Event-ID, send a current-watermark checkpoint then subsequent events. With a valid cursor, replay strictly greater events then follow without gaps, duplicates from queue transitions or a separate live-history boundary. Reconnection permits client deduplication. |
| EVT-04 | Invalid cursors before opening | Wrong-boot, ahead-of-current and expired cursors return JSON `409 events.invalidCursor` with `{kind:"cursor",earliest,current}` before SSE success headers, even when filters exclude all missing events. Reject malformed cursors before opening. `earliest` is the maximum evicted sequence (zero before eviction), not the first retained event. Both `earliest` and `current` resume successfully. |
| EVT-05 | Filters | Both `topics` and `sessions` are required; each is `*` or a nonempty list of at most 128 items. Exact topic/domain wildcards, valid session IDs, union within each group and intersection across groups behave correctly. Sessions restrict only session events, not content. Reject invalid filter syntax/names and unknown/duplicate query keys. |
| EVT-06 | Checkpoints and filtered advancement | Require a checkpoint upon catching up, including fully filtered replay, without waiting for the timer. Every 15 s, including idle periods, send `events.checkpoint` with `{}` and the safe watermark ID. Like the initial checkpoint, these bypass filters and allocate no sequence. Advance only over sent or filtered events; never overtake an unsent match. |
| EVT-07 | Ring expiry and slow subscribers | Ring retains no more than 32 MiB, 32768 events or 120 s; each bound independently evicts oldest entries. Per-subscriber pending writes are ≤256 KiB. Write timeout or overwritten unread events disconnect that subscriber, release its slot and do not block publishers/other subscribers. |
| EVT-08 | Reconciliation and restart | Snapshot then subscribe from the minimum same-boot watermark reconstructs observable state without losing newer changes; object-specific snapshot watermarks prevent stale replay. New boot invalidates all old cursors. Filter changes/gaps require fresh snapshots; expired tombstones and transient messages are not promised durable replay. |

## 5. Lifecycle, Graceful Shutdown & Failure Isolation Matrix

| ID | What to test | Acceptance criteria |
|---|---|---|
| LIFE-01 | Startup and readiness | Readiness means secure ownership/authentication and required subsystem/event initialization are complete and ping can succeed on the deterministic endpoint. No premature request dispatch. Initial HEAD is a non-null empty directory, device ID persists and restart creates a fresh event boot. |
| LIFE-02 | Partial startup failure | Invalid state/root configuration, lock contention, bind failure and required content-store initialization failure produce a controlled failure with no leftover ownership/listener or accidental alternate instance. Optional missing Node runtime does not disable content, trust or ping. |
| LIFE-03 | Trust unavailable at startup or during operation | Unreadable/corrupt/unpersistable trust DB is never interpreted as an empty trusted state. Trust-dependent requests and new launches fail with `503 trust.unavailable`; ping/content and non-authorizing session management remain usable. Trust recovery does not reset generations, counters or revocation state. |
| LIFE-04 | Cross-subsystem failure isolation | Content failure does not corrupt trust; trust failure cannot corrupt content, alter HEAD or release protected content. Pre-execution failure leaves no record or event. Successful supervised execution followed by immediate crash still publishes `running` before early output and `exited`, retaining a tombstone. Channel failure settles waiters and cleans the tree. Trust mutation/outage alone does not kill programs. |
| LIFE-05 | Clean termination signals/native stop | Under active uploads, SSE, queued calls and supervised child/grandchild processes, shutdown stops new admission, settles/cancels work and reaps every supervised tree before releasing ownership. Graceful stop retains its 5 s bound with force termination afterward; exit pipeline draining remains bounded (1 s). No orphan sessions, dangling waiters or indefinite shutdown. |
| LIFE-06 | Shutdown cleanup and immediate restart | Lock/listener and owned socket are released safely after cleanup; Windows pipe handles close. The same state directory can restart without manual repair. Persistent content/device/trust survive; runtime sessions, tombstones/logs and event history do not resume. Another workbench is untouched. |
| LIFE-07 | Abrupt failure and response loss | Recovery yields only complete old/new HEAD, never partially published state; incomplete blocks are discarded and orphaned upload work receives failed-operation staging protection. Lost commit/start responses do not imply rollback or automatic replay. OS-specific supervised cleanup guarantees and POSIX same-user escape limitations are stated accurately. |
| LIFE-08 | Resource reclamation under repeated failure | Repeated auth rejection, malformed framing, canceled uploads, failed starts, SSE drops and shutdown/restart do not accumulate connections, handles, tasks, waiters, process groups/jobs, memory allowances or runtime artifacts. Resource use returns to a bounded quiescent baseline. |

## 6. Exit Criteria for Phase 5 Acceptance

Phase 5 may be accepted only when:

1. **Approval gate:** See sign-off below. Record scheduling tolerances before timed runs; use the progress conditions in DATA-07 rather than inventing an ABI latency guarantee.
2. **Coverage closure:** Every matrix obligation has identifiable passing evidence or an explicit architect-approved scope disposition. All 19 controls, four data operations and SSE are exercised end-to-end. No placeholder router or simulated peer check counts as completion.
3. **Three-platform proof:** Linux/macOS UDS and Windows Named Pipe security, exclusivity, byte-stream behavior and supervised shutdown pass native tests. Missing OS/identity privileges are recorded as blocked evidence, not silently skipped acceptance.
4. **Security and isolation:** No network/web/token/discovery surface; no unauthorized dispatch, alias second writer, cross-instance data/control leakage, trust fail-open or content corruption. Any unresolved failure in these invariants blocks acceptance.
5. **Boundedness:** Default admission, block/I/O memory, event ring/subscriber and relevant session limits pass boundary/contention tests. Large-stream size sweeps show no length-dependent memory growth; probe and independent planes progress under pressure. Canceled/failed work releases resources.
6. **Correct publication and recovery:** Snapshot watermarks, commit events, replay/filter checkpoints and pre-open cursor errors are consistent under races. Graceful exit leaves no supervised processes or owned IPC residue; restart preserves persistent state and invalidates transient history.
7. **Quality gates:** Workspace formatting check, all-target warning-free Clippy and workspace tests pass, with Linux Rust 1.85 MSRV check and the Linux/macOS/Windows stable CI matrix. Preserve Phase 1–4 tests and golden-vector results; report exact verification commands, configuration and counts in the Phase 5 handoff.
8. **Phase 6 readiness, not substitution:** The real daemon is usable over its deterministic endpoint by independent clients, and the handoff maps Phase 5 evidence to all seven ABI §9 conformance groups and identifies remaining full black-box/cross-language stress work. Phase 6 acceptance still requires its complete three-platform conformance suite.

This document is a test specification only. It neither reports executed test results nor authorizes implementation choices or changes to the frozen ABI.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`).

Phase 5 may begin daemon contract, integration and native-platform tests. This approval covers the plan, not a passing implementation. Phase 6 still requires all seven ABI §9 groups to pass in the Linux, macOS and Windows GitHub Actions matrix.
