# Phase 6 Black-Box Conformance Test Plan

**Target:** Compiled `ipab-kernel` binary, ABI 1.0.0.

**Status:** **APPROVED FOR TDD** — see Architect Review Sign-Off.
**Objective:** Independent, cross-language acceptance over real Linux/macOS UDS and Windows Named Pipe IPC.

## 1. Authority, Scope and Traceability

The frozen [ABI](../../spec/kernel-abi-1.0.md), especially §9 and the referenced contracts in §§2–8, is normative. [HANDOFF Phase 6](../../HANDOFF.md) and [conformance/README.md](../../conformance/README.md) still say **five** suites; that count is stale. The [Phase 5 plan](phase-5-ipab-kernel.md) correctly identifies **seven mandatory §9 rows**. This plan does not amend those files.

The seven sections below organize acceptance by test concern. They are **not a renumbering of the ABI**: §9.4 spans sessions and SSE, §9.5–6 both concern trust, and §9.7 spans isolation, TID and argv.

| Normative ABI §9 row | Obligations | Plan coverage |
|---|---|---|
| 1 | Native peer identity, stale/contended endpoints, fragmented/truncated IPC, throttled 10 GiB transfer with ping/SSE/GC and bounded memory | Group 1; Group 7 full-stress gate |
| 2 | UnixFS boundaries, HAMT thresholds, CAR permutations/defects, randomized Range | Group 2 |
| 3 | Two-writer CAS, late batch failure, long-upload GC protection, deduplication/retry, two crash windows | Group 3 |
| 4 | Concurrent gateway requests, failed start versus immediate crash, tree cleanup, binary logs, filtered SSE, slow subscribers, old-boot rejection | Groups 4 and 5 |
| 5 | Decision delivery permutations, causal revocations/reapproval, unaffected devices, inert imported credentials | Group 6, trust decision scenarios |
| 6 | Exact roster expansion/jump/reset sequence, 30 approvals and all revocations, U64-max removed key, new-key counter 1, no restart rollback | Group 6, roster scenarios |
| 7 | Deep concurrent same-user workbenches and aliases, isolated App callbacks/trust, normative TID/schema distinction, original argv in snapshots/events | Groups 1, 2 and 4; Group 7 native acceptance |

### Black-box boundary and shared evidence

- Start the shipped binary as a separate OS process with explicitly selected private state directories. Exercise all 19 control routes, the four file/CAR operations and SSE through actual IPC; no crate calls, mocked stores, in-process routers or private debug routes count.
- Share requests, fixture inputs and expected results across at least two independently implemented non-Rust clients. Include an independent standard CAR/UnixFS reader and `@ipab/bundle` normalization oracle. Native adapters must authenticate the peer, not merely connect to a plausible endpoint name.
- Use raw local byte-stream clients for malformed framing and arbitrary segmentation; ordinary clients must not silently normalize negative inputs. Separate connections carry controls, data and subscriptions.
- Use public test signing fixtures only. Install the cold root/runtime through deployment setup, outside the ABI. Test Apps are immutable Bundles whose `.mjs` behavior exposes observable messages, logs, argv and descendant lifetimes.
- Allowed observations are wire responses/events, independently decoded exported content, OS endpoint/ACL/process/resource observations and externally observed persistence boundaries. Do not inspect implementation data structures or repair/edit the daemon's database to manufacture a pass.
- Where a safe HTTP response is possible, check the applicable §8 status and closed JSON error shape/detail. Peer mismatches and unsafe framing close without dispatch. Check absence of unauthorized side effects in every case. After success headers, stream failure must be detectably truncated, not disguised as JSON or successful completion.
- Exercise below/at/above applicable bounds and both race orderings. Record fixture/vector revision, binary identity, OS, client, resource configuration, seeds, ordering, deadlines and sanitized evidence. Set finite timing tolerances and resource envelopes before running.
- Each scenario needs a durable result and a reproducible transcript. Missing OS privileges, external GC control, fault-window evidence or resources are **blocked**, never passing skips.

## 2. Group 1 — Hardened IPC, Isolation and Streaming Transport

**Authority:** §§2–3, 8; §9.1 and isolation obligations of §9.7.

| ID | What to test | Observable acceptance |
|---|---|---|
| IPC-01 | Independently derive endpoints for default/explicit, relative, deep and aliased state paths | Canonical identity and the exact §2.1 hash/endpoint agree between binary and clients. Equivalent aliases select one workbench; distinct directories select distinct endpoints. Invalid canonicalization fails, without discovery files, random fallback or request-level state-directory overrides. |
| IPC-02 | Simultaneous starts, same-directory aliases, live collisions and stale nodes | One writer only. A losing start does not disturb the winner. Only confirmed same-owner, listener-free socket residue is cleaned by the lock holder; live, wrong-owner, non-socket or uncertain nodes are not taken over. Restart releases/reacquires ownership safely. |
| IPC-03 | Native Unix directory/socket protections and reciprocal peer UID checks | Required ownership, sticky shared parents, private `0700` directory and `0600` socket hold without an exposure window. Unsafe endpoint path components/symlinks fail. Same UID works; wrong-UID client and wrong-UID server are rejected before dispatch, with no content/trust/session mutation. |
| IPC-04 | Windows native pipe ownership, DACL, remote rejection and reciprocal SID checks | Current-user-only non-inherited DACL, first-instance protection and continuous listening hold. Byte-mode full duplex works across independent connections; bounded busy retry does not change instance/transport. Wrong-SID peers and remote clients cannot dispatch. |
| IPC-05 | Two concurrent same-user, deeply nested workbenches; alias collision while both are busy | Endpoints, locks, HEAD/content, device IDs, trust, runtime/session state and event boots remain isolated. App callbacks select their launching instance even when another/default instance exists. Stopping/restarting one leaves the other usable. |
| IPC-06 | Arbitrary splits/coalescing of request lines, headers, chunk lengths, bodies and pipe reads/writes | Valid requests retain identical results regardless of byte boundaries. Sequential control reuse works; no reliance on an HTTP chunk, pipe read, EOF or half-close as an application-record/completion boundary. |
| IPC-07 | Strict framing and routing negatives on every relevant plane | Reject repeated Content-Length (including equal values), length plus transfer encoding, unsupported encodings, malformed chunks, folded headers, trailers, upgrades, chunked controls, GET bodies and invalid targets/queries/media. Exact verbs/routes, Host syntax, closed JSON, required/null fields and canonical wire types hold. Ambiguous requests never dispatch, including when followed by a valid request. |
| IPC-08 | Truncated length/chunked file and CAR uploads; canceled downloads and post-header failure | No incomplete upload receipt or HEAD publication. Downloads expose exact lengths or valid chunk termination; missing bytes/terminators are detectable, never padded. Verified canceled-upload blocks follow Group 3 protection rules. Client cancellation cannot undo a completed commit. |
| IPC-09 | Response metadata and transport limits/timeouts | `Cache-Control: no-store`, media and length/chunking match §2.2. Check 32 KiB headers, 2 MiB controls, 4 MiB JSON success and 16 KiB errors. Header/idle/no-progress bounds are 5/30/60 seconds with declared tolerances; long streams that keep progressing do not time out by total duration. |
| IPC-10 | Throttled large file and CAR upload/download under parallel ping, short calls, SSE and GC | Bytes/CIDs/closure remain correct; admitted independent traffic and event publication progress. Memory reaches a fixed envelope rather than tracking cumulative bytes. Run the CI size sweep and the mandatory 10 GiB profile in Group 7; neither alone replaces the other. |
| IPC-11 | Local-only authority surface | OS observation shows no daemon network listener or outbound network dependency. Clients use no proxy/DNS/redirect fallback; host-path/URL/handle/command authority and remote root/runtime changes are not accepted through IPC. |

## 3. Group 2 — UnixFS, Bundle, TID, CAR and Range Interoperability

**Authority:** §§3–4, 8; §9.2 and TID obligations of §9.7.

Use the committed [golden vectors](../../spec/golden-vectors/README.md): `unixfs-v1.json`, `bundle-tid.json` and relevant `trust-jws.json` references. Never derive expected CIDs from the binary under test.

| ID | What to test | Observable acceptance |
|---|---|---|
| CONTENT-01 | Files of 0/1 bytes; just below/at/above 262144 bytes; 173/174/175 chunks and tail variants | File POST receipts, explicit-root inspection and independently decoded CAR exports match golden CIDs, bytes and tree shape. At least one File layer remains even for empty/single-byte input; raw addressing remains distinguishable. Round-trip through the independent reader/importer preserves CIDs. |
| CONTENT-02 | Flat-directory encoded size just below/at/above 256 KiB; growth, shrink and HAMT collisions | Exact golden roots/layouts and logical entries agree, including UTF-8 byte ordering, correct HAMT interpretation and return to flat form on shrink. Pagination anchored to the returned directory CID remains stable across HEAD changes; bucket names never become user path segments. |
| CONTENT-03 | Valid YAML/JSON Bundles and malformed/oversized manifests/types | Five-field views, defaults, `manifestCid` and golden TIDs agree with `@ipab/bundle`. Duplicate keys, invalid Unicode, unsafe/missing/colliding paths, undeclared fields and invalid schema limits do not create executable Bundles. Invalid manifests leave browsable/repairable directories marked accordingly. |
| CONTENT-04 | Normative whole-type TID and source-versus-normalized identity | For `application/json`, the §4.1 omitted-schema DAG-CBOR vector gives `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`; explicit `schema: true` gives `bafyreicoahgtz7tqfow7gfmz2yxepbtt264o2dhsrrv2utbym6237oz5ia`. Explicit `false` and `{}` each have distinct TIDs; `null` is invalid. Comments/key order/allowed `version: 0` preserve normalized TID but changed source bytes change source and Bundle CIDs; changed app CID cannot inherit old approval. Preserve MIME spelling/parameters; no reference fetching. |
| CONTENT-05 | Single-root CARv1 exports/imports of file, raw, directory and Bundle | Independent decoder verifies shortest length varints, header, block hashes, complete closure and deterministic root-first depth-first encoded-link order, with one exported record per CID. Reimport preserves identity. Upload/import alone never changes HEAD or executes content. |
| CONTENT-06 | CAR record permutations, duplicates, local omissions and header-only import | Every order yields the same root when the union of local and incoming blocks is complete. Duplicate blocks are accepted/deduplicated. Header-only succeeds for a locally complete root, fails otherwise. `probe` preserves input order/length and distinguishes missing/partial/complete; complete permits whole-subtree transfer avoidance. |
| CONTENT-07 | Missing blocks, bad digest, malformed/oversized header/record, unsupported graph/layout and truncation | No success receipt for incomplete/invalid closure. Check one root, header ≤4 KiB, encoded block ≤2 MiB, physical depth ≤1024, size/index/link validation and U64 overflow rejection using independently prepared fixtures. Advertised huge lengths are rejected before unbounded resource growth. Unrelated valid blocks do not publish. |
| CONTENT-08 | Seeded random closed/open/suffix ranges over raw and File nodes, including cross-leaf/tree boundaries | Returned bytes match slices from an independent deterministic source. Check quoted terminal-CID ETag, `Accept-Ranges`, root/node headers, exact Content-Length and `206 Content-Range`; clip end/oversized suffix correctly. Fixed-CID reads never splice HEAD versions. |
| CONTENT-09 | Empty file, zero suffix, start at/beyond EOF, reverse/malformed/multiple ranges | No Range gives `200` even for empty content. Unsatisfiable ranges give `416 content.unsatisfiedRange` with `bytes */N`; invalid syntax/reversed/multipart gives `400 protocol.invalidRange`. |
| CONTENT-10 | Small late-file ranges across progressively larger source files | Correct bytes arrive without prefix-length-dependent scanning/resource growth, under a declared external I/O/time acceptance envelope; assess trends rather than inventing an ABI latency guarantee. |

## 4. Group 3 — CAS, Concurrent GC and Crash Recovery

**Authority:** §§4.3–4.5, 6, 8; §9.3.

Require externally evidenced GC overlap, not an invented ABI route. An expired, unprotected control object collected during the operation demonstrates progress. Normal collection alone cannot satisfy §9.1: the 10 GiB run requires forced GC through documented deployment controls and evidence of collection during transfer. If that is unavailable, record the gate as blocked.

| ID | What to test | Observable acceptance |
|---|---|---|
| STORE-01 | Two clients race same-name and different-name edits, with/without expected HEAD | Same-name `absent` has one winner. Different names with `expectedHead:null` both survive; with the same old expected HEAD, the second actual change conflicts. Verify `any`, `absent`, `equal` including content-based ABA; responses identify actual HEAD/path correctly. |
| STORE-02 | Late batch condition failure and invalid overlapping paths | A failure on the final change leaves the entire HEAD/tree unchanged and emits no head-change event. First conflict is reported in array order. Valid multi-path edits create one final root and one event, preserve unaffected subtrees and allow no-op commits without events. |
| STORE-03 | Active upload longer than staging expiry, duplicate blocks and repeated GC | Early verified blocks remain available during the whole active operation, despite being older than one hour. Completion protects the full root for at least one hour **after completion**, not first write. Canceled/failed operations protect verified blocks for one hour after termination; partial blocks do not become valid content. |
| STORE-04 | Probe hit followed by HEAD replacement, conflict retry and expiry | A probes a complete subtree reachable only from HEAD, with prior staging expired. B removes its last binding. After the old HEAD's 15-minute grace, force GC within A's protection window. A's stale-HEAD commit conflicts; a fresh-condition retry binds the subtree under a new name with **zero file/CAR retransmission**. Export verifies its entire closure. Partial hits protect only their blocks. Refresh skipped dependencies before expiry during long uploads; after expiry send only actual missing blocks. |
| STORE-05 | Protection registered while GC marks/sweeps under upload, read/export, commit and running App load | Newly protected candidates/closures and new verified blocks are not collected in that cycle. Long readers/exports and running programs retain their starting closure; previous HEAD retains its 15-minute grace. After references/deadlines end, control objects become collectible; no permanent accidental pinning. |
| STORE-06 | Disk/quota failure amid protected and unprotected content | New writes fail with `507 storage.full` or applicable storage failure, without evicting protected blocks, partially switching HEAD or corrupting availability. Abandoned operations reclaim capacity; truthfully missing blocks are not reported complete. |
| STORE-07 | Abrupt OS kill after new blocks persist but before root publication | Same-directory restart, without manual repair, yields the complete old or complete new tree only. For an externally evidenced pre-switch window, the old root remains; persisted orphan-operation blocks receive failed-operation staging protection and half-blocks are discarded. |
| STORE-08 | Abrupt OS kill after durable root switch, including before response delivery | Externally evidenced durable new HEAD survives restart with a fully readable/exportable closure. Lost response is reconciled by querying state, not automatic replay. Crash sweeps spanning uncertain windows permit old/new only, but do not substitute for evidence at both specific windows. |
| STORE-09 | Persistence and publication races across repeated kill/restart | No mixed old/new tree, phantom acknowledged commit or event preceding durability. Device/trust state persists; boot changes, transient events/sessions/logs do not resume. Restart and continued commit/GC work require no database repair. |

Use native process termination and external OS persistence/I/O observation to classify crash windows; do not add implementation fault hooks. Real elapsed-time runs establish the one-hour/15-minute guarantees. Any accelerated deployment configuration is supplementary and labeled; it cannot establish the normative-duration result.

## 5. Group 4 — Supervised `.mjs` Sessions and Binary Logs

**Authority:** §5, launch authorization in §7, §8; session obligations of §9.4 and argv/App-callback obligations of §9.7.

| ID | What to test | Observable acceptance |
|---|---|---|
| SESSION-01 | Approved exact-CID `.mjs` Bundle launches; unknown profile, missing Node and invalid/untrusted Bundle | Successful launches are supervised before `running`. Missing runtime does not disable content/trust/ping. Unsupported/invalid/untrusted starts fail appropriately without a phantom process, session record or event. Publishing does not execute; execution does not open documents implicitly. |
| SESSION-02 | OS execution failure versus successful execution followed by immediate crash | Pre-execution failure leaves no record/event. Immediate post-exec crash publishes running before early messages/logs/exit, returns the publication-time start snapshot and retains an exited tombstone; success does not imply App readiness. |
| SESSION-03 | Read-only private materialization, dependency origin and unsafe names | Well-behaved App write attempts cannot alter materialized Bundle bytes. Escape/link, reserved-name and case/Unicode-fold collision fixtures fail safely before launch. No dependency loads from a writable parent or caller-supplied environment/runtime path. This proves protection, not a hostile same-user application sandbox. |
| SESSION-04 | Original argv and selected-instance callbacks | Empty/boundary arrays, spaces, Unicode and option-like strings round-trip exactly via App observation, start/inspect/list and `session.stateChanged`, without interpreter/entry additions or shell expansion. Check 256 items, 8 KiB UTF-8, 9 KiB compact JSON and NUL rejection. App callbacks touch only their originating workbench. |
| SESSION-05 | Two independent gateway clients issue concurrent requests to one/multiple sessions; App replies out of order | Arbitrary binary payloads reach only the matching requester/session. Partial/coalesced NDJSON I/O preserves whole frames; responses never broadcast, unsolicited messages only enter SSE. `notify` acknowledges complete write, not App processing. |
| SESSION-06 | Timeout, disconnect, duplicate/late/unknown replies, malformed/oversized frames and blocked channel | Queue-time request deadline (1–120000 ms), 5-second notify-write bound, 64 KiB decoded payload and 128 KiB LF-inclusive frame limit hold. Waiters/queues are released, stale replies dropped and no partial frame is joined to the next. Damaged/stuck channels fail waiting calls and clean the tree. |
| SESSION-07 | Graceful stop, repeated stop, direct `session.kill`, kill upgrade, leader exit and orderly daemon shutdown with descendants | Stop rejects new messages, sends stop/closes stdin and enforces 5-second grace without extension. Kill skips grace; acceptance is not proof of exit. Leader exit also cleans residual descendants. Before `exited`, OS checks must confirm the whole supervised tree is gone, not just the leader; final pipe drain is bounded to 1 second. Orderly shutdown leaves no managed descendants. Deliberate POSIX group escape is outside the guarantee. |
| SESSION-08 | Live process and tombstone bounds, retention and reconnect | Default 128 active/256 tombstones are bounded. Tombstones expire at 60 seconds or exit-order capacity eviction; repeated stop/kill preserves retained results. Inspect/list ordering is consistent; expired records are not found. Client disconnect alone does not stop the App; restart restores neither sessions nor logs. |
| SESSION-09 | Sustained stderr containing NUL, invalid UTF-8 and no newlines, exceeding 256 KiB | stderr drains without line/text assumptions. Log/event slices are ≤16 KiB and the retained binary window ≤256 KiB. Absolute `first/end/next` and base64url bytes agree with emitted `session.log` offsets, including overwrite gaps; old/null offsets clamp to first, ahead-of-end errors and limits behave correctly. |
| SESSION-10 | Log lifetime and waiter/write-queue saturation | Logs disappear with tombstones and never enter exported content or persistent daemon logs; inspect fixture-owned persistent outputs for sentinel leakage without database introspection. At 32 waiters/session, 256 globally and 1 MiB/session write queue, overload is bounded and stop retains capacity. Repeated failure cycles leave no handle/process/memory accumulation. |

Revocation races with materialization/final creation are covered in Group 6; successful launch retains its program closure during GC in Group 3.

## 6. Group 5 — SSE, Replay and Snapshot Watermarks

**Authority:** §6, §§2.2–2.3, 8; event obligations of §9.4.

| ID | What to test | Observable acceptance |
|---|---|---|
| EVENTS-01 | All four business event types and checkpoints, fragmented across real transport reads/chunks | Frames contain canonical `<boot UUID>:<U64>` id, exact event name, single-line JSON data and blank terminator. Fresh boot starts at sequence 0; business events share one increasing sequence. No-op commits/request responses emit no business event; checkpoints allocate no new sequence. |
| EVENTS-02 | First subscription, valid replay-to-live, reconnect and exact boundary cursors | No header starts with current-watermark checkpoint. Valid Last-Event-ID replays strictly later events then follows with no queue-transition gaps. Cursors at current and earliest resumable watermark succeed; client deduplication of fully processed frames works. |
| EVENTS-03 | Old boot, ahead, evicted and malformed cursor | Old/ahead/too-old cursors return pre-SSE `409 events.invalidCursor` with exact earliest/current detail. Earliest is the maximum evicted sequence, not first retained event. Invalid syntax rejects before opening. Filters excluding missed events cannot bypass gap detection; restart always rejects old boot. |
| EVENTS-04 | Topic/session filters, fully filtered backlog, catch-up and idle checkpoint | Validate required parameters and ≤128-item bounds. Union within groups/intersection across groups, exact/domain topics and session-only restriction work; unknown/duplicate queries fail. Catch-up checkpoint and 15-second checkpoints bypass filters and advance only across already sent or filtered events, never an unsent match. |
| EVENTS-05 | Each event-ring bound and slow/stalled subscribers | Independently exercise 32 MiB, 32768 events and 120-second expiry. Subscriber pending data remains bounded at 256 KiB; write timeout or overwritten unread items disconnect that subscriber without blocking publishers, ping or healthy subscribers. A freed slot accepts a new subscriber; reconnect reconciles a gap. |
| EVENTS-06 | Race commits/session transitions/log writes with inspect/list/readLogs and subscriptions | HEAD/cursor, session snapshot/cursor and log-offset/cursor pairs describe one publication order. Returned commit watermark corresponds to its durable event. A snapshot includes changes through its own watermark, not a mixed pair; events beyond that watermark remain replayable while retained. |
| EVENTS-07 | Snapshot reconstruction with distinct object watermarks, filter changes, gaps and restart | Read snapshots, subscribe from the minimum same-boot watermark and ignore per-object already-included events; reconstruct the later observable state without losing a newer transition. Different boots or renewed gaps require fresh snapshots. Expired tombstones reconcile via list; transient messages beyond retention are explicitly unrecoverable, not a durable mailbox. |

## 7. Group 6 — Offline Trust Convergence and Fail-Closed Isolation

**Authority:** §7, §§5.1 and 8; §9.5–6.

Independent fixture generation/verification uses `trust-jws.json`, original compact-JWS signing bytes, RFC 7638 fingerprints and RFC 8785 JCS barrier vectors. Content need not exist to install decisions; trust is not a GC root.

| ID | What to test | Observable acceptance |
|---|---|---|
| TRUST-01 | Valid signatures and strict invalid credentials | Exact root/current roster/issuer/epoch/app/target checks hold. Reject algorithm/header/key substitution, URLs, private keys, noncanonical encodings, wrong original-byte signatures, invalid member sorting/uniqueness and size limits. Plain booleans or caller keys cannot mutate trust/root configuration. |
| TRUST-02 | Global approval, targeted revocation, concurrent offline approval unaware of revocations, global revocation and targeted reapproval covering both revocations | Exercise **all 120 delivery orders** of the same five signed decisions from equivalent initial states. After every prefix compare both the target and another member against independent verdict/barrier expectations. All orders converge on the same retained signatures and verdicts, not necessarily the same local revision. Include repeats, parallel deliveries and very high offline approval counters. Stale signatures never undo a received revocation; targeted revocation alone leaves other devices unaffected. |
| TRUST-03 | Approval arrives before the revocations its barrier depends on; global versus targeted barriers | Preserve the signed approval but never treat its digest as revocation evidence. It becomes effective only when the matching actual revocation set is present. Targeted revocation requires targeted reapproval; global reapproval cannot override nonempty target revocations. New global revocation defeats old targeted approvals. |
| TRUST-04 | Per-issuer/action/scope counters, replay, conflicts and evidence pages | Low counters/exact replays are unchanged; same-key/counter different payload conflicts. Approve/revoke maxima coexist and issuer counters are never compared across keys or reused as roster versions. `list` preserves original signatures, revoke-before-approve order, exact-scope issuer pagination and persistent revision; changed revision requires rereading pages. |
| TRUST-05 | Exact `(1,1) → (2,1) → (3,1)` expansion, both sequential and direct jump | Seed **30 existing approvals plus all seeded global/targeted revocations**, retain and inspect each after both paths. Expansion preserves every decision and existing barrier; new members inherit applicable global approvals, not other devices' targeted approvals. Results remain equivalent after restart. |
| TRUST-06 | Remove the key holding counter `"18446744073709551615"` at `(4,4)`, then expand to `(5,4)`; compare direct `(1,1)`/`(3,1)` to `(5,4)` | At each reset, old decisions disappear from current evidence, including those of retained members. Replay of old-epoch or removed-key decisions fails. At `(5,4)` on every path, a new hot key's counter `"1"` approval with the current barrier establishes fresh trust. Restart preserves generation, epoch, decisions and verdicts; replay of earlier rosters and decisions still fails. |
| TRUST-07 | Roster rollback/fork, same-epoch member/key substitution and invalid epoch jump | Lower generation rejects; same payload/version is idempotent; different payload/same version conflicts. Same epoch must retain every previous device/key pair, regardless of final member count. Changed epoch must satisfy old generation < new epoch ≤ new generation. Unseen-member decisions arriving first reject without caching and require resubmission after roster installation. Restart cannot roll back authority. |
| TRUST-08 | Revocation/roster reset/trust failure races final launch | Observable ordering allows only launch before the authority change or denial after it; materialization cannot enable a post-revocation launch. No roster/local member means no launch. Revocation alone does not kill existing programs; explicit management does. |
| TRUST-09 | CAR containing credentials, HEAD rollback, GC, cross-instance copying and restart | Imported files remain inert. No content operation installs/restores approvals or removes current revocations; content and authority histories remain physically/logically independent. Workbench A's credential install has no effect on B; restart preserves installed versions/counters/revocations. Changed Bundle bytes require exact-new-CID approval. |
| TRUST-10 | Unreadable/corrupt/unpersistable trust state and quota pressure | New launches fail closed with `trust.unavailable`, not empty/default trusted state. Revocation write reserve is exercised at capacity; failed persistence cannot be reported applied. Content/ping and non-authorizing management remain usable where their own state is healthy. Recovery preserves authority, with no reset or unsigned fallback. |

Permutation results concern **delivered** evidence: an offline node cannot know an undelivered revocation. Do not demand impossible instantaneous global agreement or assume a clock orders signatures.

## 8. Group 7 — Cross-Platform and Resource-Budget Gates

**Authority:** §§2.3, 4–7; all §9 rows, especially §9.1 and §9.7.

### Execution profiles

| Profile | Required coverage and capacity |
|---|---|
| Local/PR black-box | Run all bounded functional families with deterministic seeds and native IPC where available. Large-transfer sweep uses generated-on-demand input, e.g. 64 MiB, 256 MiB and 1 GiB, one isolated instance/size at a time. Delete only fixture-owned state between sizes; incremental comparison avoids retaining all payloads. No 10 GiB local prerequisite. This profile is feedback, not complete Phase 6 acceptance. |
| Three-platform CI | Linux, macOS and Windows native binaries run the shared vectors/scenarios with independent clients, including peer rejection, workbench isolation, process trees, SSE and bounded-resource sweeps. Privileged/native identity jobs must supply separate test users and Windows remote-client evidence; unsupported checks are blocked, not emulated passes. Long-duration GC/retention and external crash-window evidence may run in dedicated jobs. |
| Full stress / acceptance | Dedicated jobs on all three native platforms transfer **10 GiB = 10 × 2^30 bytes** over real IPC with throttling, concurrent ping/short calls, SSE delivery and forced GC with observed progress. Exercise file and CAR flows, upload and download, closure/hash verification, cancellation/retry and reclamation. Include unique-block, non-deduplicating input, not only repeated zero blocks. Run the >one-hour active-upload case and post-completion protection observation. Smaller CI runs cannot waive this gate. |

### Bounded-memory acceptance without mandatory 10 GiB local disk

- Generate deterministic bytes as a bounded stream; hash/verify downloads incrementally and decode CAR records incrementally. Do not materialize the entire payload in the client or save a second download copy. The daemon still needs actual quota for persisted unique blocks and bounded temporary indexes; sparse/zero input is not evidence for the unique-block stress case.
- CI uses the smaller geometric size sweep above. Start from a measured quiescent/warmed baseline for each identical configuration; sample daemon RSS/Windows working set **and private committed memory**, peak, time, cumulative bytes, client memory, disk usage and OS handle/process counts. Attribute client/descendant memory separately; measure the combined tree where cleanup is being tested.
- Predeclare platform-specific fixed memory envelopes using baseline plus finite stream/block/event/session budgets and OS/runtime overhead, not a limit proportional to file size. The **128 MiB global block budget is not a 128 MiB total-process RSS limit**. With unchanged concurrency, memory must plateau as cumulative bytes increase and peaks must remain inside the fixed envelope across sizes; reject monotonic retained growth correlated with file/CAR bytes, DAG links or repeated cancellations.
- Use a native process memory ceiling where available as an additional pass/fail guard, not instead of samples/trends. External RSS alone cannot prove an exact internal allocation split; report it as observable boundedness evidence, never claim it directly measured each 256 KiB buffer or the block allocator.
- Under fixed high concurrency, stall readers/writers, use large-directory/high-link-count fixtures and repeat success/failure cycles. Backpressure must reach the transport; no length/link-count-sized memory reservation, unbounded admission backlog or persistent leak is allowed. Resume/releases must restore usable capacity.
- The full 10 GiB job repeats the same measurement/oracles and fixed envelopes, with sufficient disk for content, indexes and safety margin. Provision disk explicitly; stream generation avoids redundant source/download storage but does **not** remove the daemon's storage requirement. Retain measurements/transcripts, not necessarily 10 GiB payloads.

### Resource and acceptance matrix

| ID | What to test | Acceptance gate |
|---|---|---|
| BUDGET-01 | Independent admission classes below/at/above defaults: 32 unclassified, 64 short, 32 slow, 16 data, 32 subscriptions | Excess is bounded/rejected appropriately and abandoned capacity is reclaimed. Saturating any/all classes cannot consume the reserved ping slot; admitted unrelated short operations and healthy event subscribers make progress. No transport/instance fallback or unlimited waiting queue. |
| BUDGET-02 | Stream/block work, stderr, SSE subscribers and session limits together | Under combined pressure, externally measured resource usage stays within the declared envelopes, unrelated traffic progresses and capacity returns after release. Apply Groups 4–5 limits; record any deployment changes. |
| BUDGET-03 | Storage/index quota exhaustion and repeated recovery/cancellation | Protected closure remains correct; new writes fail safely, memory remains bounded and temporary fixture resources reclaim. Repeated authentication/framing/start/channel/SSE failures do not accumulate handles, descendants or private memory. |
| BUDGET-04 | Throttled 10 GiB file/CAR, small range reads, ping/SSE and GC overlapping | All bytes/CIDs/closures agree with independent oracles; no cumulative-byte memory slope, starvation, premature total-duration timeout or lost write-barrier protection. Full raw metrics and proof of GC progress/overlap are required. |
| BUDGET-05 | Native matrix, independent clients and complete normative traceability | Every §9 row has passing scenario evidence on Linux/macOS/Windows, including exact 30-approval roster sequence, TID/schema/argv and deep-workbench cases. A language/client-specific pass, mock transport or smaller stress profile cannot stand in for missing native/full evidence. |

## 9. Phase 6 Exit Criteria

Phase 6 is accepted only when:

1. Every scenario and all **seven normative §9 rows** have linked passing evidence; no unexplained skip, stale five-suite checklist or Phase 5 substitution remains.
2. Independent cross-language clients agree on golden CIDs/TIDs, CAR closure, wire shapes, trust barriers and observed publication/recovery results.
3. Native Linux/macOS UDS and Windows Named Pipe gates pass, including real identity rejection, deep multi-instance isolation and descendant cleanup.
4. Dedicated 10 GiB and real-duration GC/protection profiles pass with fixed-envelope resource evidence; PR-sized sweeps provide continuous boundedness checks but are not stress certification.
5. No unauthorized dispatch, trust fail-open, partial commit, lost protected content, misleading stream success, replay gap concealment or cross-instance leakage remains.
6. Reports preserve binary/configuration/client identities, seeds, permutations, timing/resource thresholds, measured peaks, crash/GC window evidence and cleanup results. Failed scenarios remain reproducible; fixture-owned processes/state are cleaned without disturbing other workbenches.

This plan specifies **what must be demonstrated**. It does not prescribe Rust implementation, add ABI methods, change frozen defaults or claim that the tests have been implemented/executed.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`).

The plan covers all seven frozen ABI §9 suites. The older five-suite checklist and Phase 5 integration evidence do not replace any of them. Approval is for test design only; Phase 6 acceptance requires the evidence in §9 of this plan.
