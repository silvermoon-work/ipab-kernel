# Phase 2 Test Plan — `ipab-store`

**Status:** **APPROVED FOR TDD** — see [Architect Review Sign-Off](#architect-review-sign-off).
**Author:** QA / Test Lead (`gpt-6.1-sol`).
**Purpose:** Specify what must be demonstrated, not how storage or tests are implemented.

## Authority and review gates

The frozen [ABI](../../spec/kernel-abi-1.0.md), especially §§2.3, 3, 4, 8 and
9, is normative. Supporting sources are [HANDOFF Phase 2](../../HANDOFF.md),
the [engineering plan](../architecture/engineering-plan.md),
[ADR-0002](../adr/0002-embedded-storage-engine.md), and the
[Phase 0 handoff](../handoffs/phase-0-golden-vectors.md).

- ADR-0002 remains an architect recommendation pending owner approval.
  Durability and isolation expectations below are engine-independent;
  approval of this test plan does not approve a storage engine.
- **Confirmed error-status distinction:** ABI
  §§4.4/8 assign malformed batch paths, duplicate paths and ancestor overlap
  to **400 `protocol.invalidRequest`**, not 409. Valid requests whose HEAD or
  path assertions conflict receive **409 `content.headConflict` /
  `content.pathConflict`**. Empty probe/commit batches are invalid requests;
  oversized batches are **413 `protocol.tooLarge`**.
- Negative manifest golden vectors name `session.invalidProgram` for
  execution rejection. Store acceptance checks parser invalidity and
  `directory.invalidManifest`, not rejection of an otherwise valid content
  upload. Execution error mapping belongs to the session/kernel boundary.

Each matrix row is a required coverage group. Boundary groups include
at-limit and just-over-limit cases, with below-limit controls where useful.
Acceptance evidence must map every group and every vector ID to a result;
passing selected examples is insufficient.

## 1. Scope & Out-of-Scope

| Owner | What Phase 2 must demonstrate | Boundary / out-of-scope |
|---|---|---|
| `ipab-store` | Immutable raw/dag-pb blocks, integrity and quota behavior; deterministic UnixFS; Bundle validation and derived TID; streaming files/CAR; inspect/list/probe; CAS publication and recovery; GC and protection lifetimes | No network service, trust decisions, process supervision, gateway rendering or application business validation |
| `ipab-protocol` | Store uses the established CID, path, U64, Range, result and failure contracts correctly | Pure wire parsing, closed JSON objects and exhaustive primitive validation are Phase 1; do not duplicate that suite |
| `ipab-trust` | Content import, GC and HEAD rollback cannot mutate external trust state | Credential verification, approval inheritance, revocations and trust recovery are Phase 3 |
| `ipab-kernel` | Store supplies snapshot-consistent results, publication outcomes and bounded-resource behavior required by the ABI | Actual HTTP routing/headers/framing, global scheduling, IPC identity, SSE sequencing and process wiring are later integration acceptance |

HTTP outcomes below define the observable contract to exercise through the
store's data/error boundary in Phase 2 and confirm over real transport later.
An absent daemon must not turn those future transport checks into claimed
Phase 2 passes. Program-lifetime protection is tested as a store protection
contract; real process-tree exit handling is outside this phase.

This approval covers test design and authoring only, not storage engine
selection, production implementation, fixture regeneration or spec changes.

## 2. UnixFS v1 Deterministic Encoding & Decoding Matrix

### Locked golden coverage — all 11 vectors

Use [unixfs-v1.json](../../spec/golden-vectors/unixfs-v1.json) as an immutable,
byte-exact oracle. Verify suite/version metadata, unique IDs, the count of
11, and that every ID is exercised without skips. Inputs retain the Phase 0
absolute-offset byte pattern and directory naming rules.

| Vector ID(s) | Required comparison |
|---|---|
| `file-0` | Empty File node, no links, explicit zero size; exact root bytes/CID, one reachable block |
| `file-1`, `file-11` | File wrapper remains distinct from raw; exact bytes, links, size and root CID |
| `file-262144` | Exactly one full 256 KiB raw leaf; no extra empty chunk |
| `file-262145` | Full leaf plus one-byte tail; exact root and inclusive, tail-clipped range bytes |
| `file-45613056` | 174 full chunks; one File parent; exact root, reachable count, total encoded size and cross-chunk range |
| `file-45875200` | 175 chunks; additional tree level and same-level singleton tail parent; exact tail CID/bytes/size and range across the 174/175 boundary |
| `directory-utf8` | Exact UTF-8 byte ordering, canonical root and repeated-edge size accounting |
| `directory-262143`, `directory-262144` | Flat encoded size immediately below and exactly at 256 KiB stays Directory |
| `directory-262145` | One byte above threshold becomes HAMTShard; exact root, bitmap data, links, reachable count and total size |

For every vector compare **all supplied expected fields**, not merely root
CID: bytes/byte count, SHA-256, codec, link count, reachable distinct block
count, recursive encoded size, layout, sorted names, tail and range fields
where present. Decode, read and re-encode the reachable graph without changing
its canonical bytes. Distinct-CID counts deduplicate shared blocks;
`Tsize` counts repeated edges repeatedly. Unreachable artifacts do not count.

### Additional invariants and rejection boundaries

| Group | What to test | Acceptance criterion |
|---|---|---|
| U-1 File topology | Short tail; sizes around chunk and tree boundaries; multiple levels; different fragmentations; malformed imports with early short chunks, skipped tail layers or redundant roots | From offset zero, 262144-byte raw leaves, only last may be short; no padding or extra leaf. Group consecutive children bottom-up in 174s, wrapping even singleton tails at every level until one root; at least one File layer. Same bytes yield same graph; reject noncanonical layouts |
| U-2 Canonical DAG-PB | Links before Data; shortest varints; ascending UnixFS Data fields; mandatory `Tsize`; no mode/mtime/extra fields | File Data contains only type, explicit `filesize` and one unpacked logical `blocksizes` value per ordered link; each `Name` explicitly empty, not omitted. Flat Directory Data contains only type. Reject noncanonical imports without rewriting CIDs |
| U-3 File metadata | Missing/extra/wrong blocksizes, wrong logical filesize, wrong child kind/order, mismatched Tsize; repeated children | Metadata matches actual logical and encoded sizes; every addition/offset checks U64 overflow; invalid graph cannot become complete |
| U-4 Directory paths | Legal unique NFC segments, case-sensitive distinct names, UTF-8 order differing from UTF-16 order; invalid/duplicate segments and unsorted links | Only legal canonical directories accepted; no host-path, symlink or drive interpretation |
| U-5 HAMT behavior | Flat encoded block size (not link estimates or recursive size) > 256 KiB only; fanout 256; successive bytes of murmur3-x64-64 over UTF-8 names; multilevel collisions; two-digit uppercase hexadecimal prefixes, standard UnixFS bitmaps, indexes, sizes and link kinds | Reject wrong layout on either side of threshold and malformed buckets; lookup/list expose logical names, never bucket prefixes |
| U-6 Shrink-back | Grow flat directory past threshold, then reduce to exactly 256 KiB and below, including nested sharded directories | Final flat CID equals independently encoded final entries; mutation history cannot affect layout or CID |
| U-7 Block envelope | Only raw and dag-pb; 2 MiB encoded block cap excludes CAR framing and CID; unsupported codecs including a DAG-CBOR TID submitted as content | Standalone raw at cap succeeds (not a legal file chunk); dag-pb must independently satisfy layout rules. Oversized block is 413 `protocol.tooLarge`; unsupported content graph is 422 `content.invalidGraph` |
| U-8 Graph safety | Missing links, cycles, unsupported layouts, malformed node data, physical depth at 1024 and over; shared DAGs | Missing closure is 409 `content.incomplete`; invalid graph is 422; excessive depth is 413; shared nodes are not mistaken for cycles |
| U-9 Integrity | CIDv1 with sha2-256, modified bytes, stale/corrupt local block, false-positive presence indication | Supplied block digest mismatch is 422 `content.digestMismatch`; corrupt/unverified bytes never establish complete availability or a valid published closure |

## 3. Bundle Manifest & Canonical DAG-CBOR TID Matrix

### Locked golden coverage — all 27 vectors

Use [bundle-tid.json](../../spec/golden-vectors/bundle-tid.json) unchanged.
Assert metadata, unique IDs, exactly 27 vectors and full dispatch. Original
UTF-8 YAML bytes, including final LF, remain significant to source file CIDs.

| Vector ID(s) | Required comparison |
|---|---|
| `type-json`, `type-mime-parameters` | Exact normalized type, canonical DAG-CBOR bytes and TID; MIME spelling/parameters retained |
| `type-schema-false`, `type-schema-true` | Explicit Boolean schemas retained and distinct from missing schema and each other |
| `type-nested`, `type-reordered` | Nested schema canonicalization; identical bytes/TID despite comments and key order |
| `type-version-zero` | Validated `version: 0` excluded; same bytes/TID as `type-json` |
| `manifest-defaults`, `manifest-full`, `manifest-reordered` | Exact five-field view and original manifest UnixFS CID; defaults and version exclusion; equal views can have different source CIDs |
| `reject-duplicate`, `reject-undeclared`, `reject-preview-null` | Strict duplicate-key, undeclared-field and explicit-null preview rejection |
| `reject-colon`, `reject-asterisk`, `reject-question`, `reject-quote`, `reject-less`, `reject-greater`, `reject-pipe` | Each prohibited relative-path character independently rejected |
| `manifest-literal-percent`, `manifest-literal-hash` | Preserve literal characters in normalized entry paths and original manifest CIDs |
| `reject-trailing-dot`, `reject-trailing-space` | Forbidden segment endings rejected |
| `reject-manifest-collision`, `reject-ignore-collision`, `reject-ancestor` | Case-insensitive reserved-name collision and path-ancestor rejection |

### Additional validation and integration coverage

| Group | What to test | Acceptance criterion |
|---|---|---|
| B-1 YAML domain | UTF-8 YAML single document and JSON equivalent; nested duplicate keys; malformed/illegal Unicode; multiple documents; non-JSON tags, mapping keys, values and non-finite numbers | Only valid JSON-compatible data accepted; no duplicate-key overwrite or lossy Unicode repair |
| B-2 Manifest limit | Valid source at 64 KiB and one byte over, including comments and multibyte text | Limit applies to original UTF-8 bytes, not normalized view; oversize is invalid manifest |
| B-3 Five-field normalization | Nonblank title retains original spelling; optional description defaults to empty string; optional preview defaults to null; wrong types, blank title/preview, missing required fields | Exactly title/description/entry/type/preview in view; declared-but-invalid values never treated as omission |
| B-4 Version/unknown fields | Omitted or numeric zero version in manifest/type; other values/types and undeclared top-level keys | Only allowed format marker accepted; marker affects neither view nor type hash |
| B-5 Relative-path boundaries | 1024 UTF-16 code units before prefixing and one over, including supplementary characters; apply §3 after adding `/` (256 segments, 1–255 UTF-8 bytes each); empty/dot/dot-dot/non-NFC/control/NUL/backslash/absolute paths | No percent decoding or host interpretation; forbidden characters and segment endings rejected. Exercise the independent 4096-byte total boundary on ordinary store targets, since a valid Bundle path cannot reach it |
| B-6 Collisions/resolution | Every pair among entry/type/preview and reserved `.bundle.yaml`/`.bundle-ignore`, both ancestor directions, mixed case; missing referenced file, directory in place of file | Lowercase comparisons prevent equality/ancestry collisions; every referenced path resolves to an existing in-bundle file |
| B-7 Bundle recognition | Exact direct `.bundle.yaml` file versus nested marker, wrong-kind marker, malformed manifest/type or broken references; repair by commit | Valid directory becomes bundle with correct entries/TID/manifestCid; invalid marker directory stays browseable and repairable with `invalidManifest:true` |
| B-8 Schema semantics | Missing schema, true, false, empty/object schemas; Draft 2020-12 validity; invalid MIME/schema; external references | Missing never defaults to null/true/empty object; no reference expansion or network access; pure type excludes unrelated metadata |
| B-9 Type limits | Data depth 64, nodes 100000, canonical block 1 MiB, each at and over limit | Limits applied to their stated measures; oversize/invalid type cannot produce valid Bundle classification; no whole-schema resource explosion |
| B-10 TID identity | Full normalized object, nested canonical map ordering (shorter encoded keys first, bytewise ties), type source comment/order changes, MIME spelling/parameter and schema changes | `CIDv1(dag-cbor=0x71, sha2-256(canonical bytes))` of the entire normalized type. Source-only edits change file and Bundle CIDs but not TID; changed normalized values change TID |
| B-11 Source retention | Manifest/type source reachable by real directory links across export/import, GC and snapshot changes | Original manifestCid preserved; TID re-derivable without a separate permanent GC root; content changes do not assert inherited trust |

Mandatory known answer: `{contentType: application/json}` with absent schema
has canonical bytes
`a16b636f6e74656e7454797065706170706c69636174696f6e2f6a736f6e`
and TID
`bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`.

## 4. Streaming File Read/Write, HTTP Range & CARv1 Closure Matrix

Both uploads return `{cid, protectedUntil}` only after verification and
protection, never changing HEAD. Both downloads report `Ipab-Root-Cid`
and `Ipab-Node-Cid` for the captured start and endpoint respectively.
Test file ranges on raw blocks too, including decimal positions beyond U64.

| Group | What to test | Acceptance criterion |
|---|---|---|
| S-1 File transfer | Empty/small/multilevel files and independent raw blocks; arbitrary input/output fragmentation, duplicate writes, slow consumers | Exact bytes and deterministic Receipt CID; upload never changes HEAD; read distinguishes logical file bytes from raw block bytes |
| S-2 Range success | Single closed, open-ended and suffix ranges; first/last byte; clipping beyond EOF; oversized suffix; random ranges across chunk/tree boundaries | 206 with exact inclusive bytes and `Content-Range`; precise Content-Length; no scanning nonintersecting prefix branches |
| S-3 Range rejection | Invalid unit/syntax, reversed range, multiple ranges; empty-file range, zero suffix, start at/beyond EOF | Syntax/reversal/multiple = 400 `protocol.invalidRange`; no intersection = 416 `content.unsatisfiedRange` with `bytes */N` |
| S-4 Read contract | No Range including zero length; immutable endpoint during concurrent HEAD change; wrong kind, absent node, incomplete DAG | 200 without Range; all successful file reads have quoted endpoint CID ETag, `Accept-Ranges: bytes` and exact length. Wrong kind = 422 `content.wrongKind`, absent target = 404 `content.notFound`, missing closure dependency = 409 `content.incomplete` |
| S-5 CAR export | Raw/file/directory/Bundle roots, shared children and repeated edges | DAG-CBOR header `{version:1,roots:[endpoint CID]}` and binary CID followed by block bytes per record, each header/record prefixed by shortest unsigned varint length. Root-first depth-first encoded-link order, every distinct reachable CID once, no unrelated blocks |
| S-6 CAR import | Out-of-order records, duplicates, existing local blocks, header-only import, unrelated records | Single-root union closure verified before Receipt; duplicates deduplicated; valid unrelated blocks staged but not published |
| S-7 CAR framing | Version/root count, malformed header/record/CID, nonshortest or overflowing lengths, header at 4 KiB and over, block size bounds, truncated records at every boundary | Reject invalid CAR with 422 `content.invalidGraph`, size excess with 413; validate sizes before unbounded allocation; truncation never yields success |
| S-8 CAR integrity/closure | Verify every record, even duplicates, local hits and unrelated blocks; bad digest, invalid encoding, absent root, 1/64/65 missing descendants, invalid local dependency | 422 `content.digestMismatch` / `content.invalidGraph` versus 409 `content.incomplete` with `missing` detail capped at first 64 CIDs. No success until complete verified union at end of input |
| S-9 Cancellation/failure | Disconnect, storage error, quota exhaustion and interrupted download before/after success headers | Verified blocks retained under staging policy; partial blocks never readable as verified; after headers, transport closes without padding or inserted JSON; cancellation cannot undo a durable commit |
| S-10 Incremental probe | 1 and 4096 inputs, zero/4097 rejection, repeats and mixed states; incremental CAR and all-hit direct commit after a concurrent HEAD swap | Equal-length input-order states; complete proves verified closure (skip subtree), partial confirms only this block (descend without sending it), missing means absent (send and descend). Protected full hits need no upload |
| S-11 Retry workflow | Upload failure then fresh probe; conflict then retry with still-protected content; expiry then missing-block-only retransmission | No stream resumption/upload handle required; re-probe reconstructs availability; only actually missing content retransmitted |
| S-12 Bounded resources | Increasing file/CAR sizes through a throttled 10 GiB transfer, large directory/link counts, concurrent readers/writers/GC; exhausted block budget and disk quota | Memory does not grow with content length/link count; at most two 256 KiB I/O buffers per stream plus globally budgeted block work ≤128 MiB; lack of capacity backpressures rather than overallocates/deadlocks |

Require sufficient block budget **before** reading or generating each block;
stall and resume under pressure, with fair progress across streams and
reserved capacity for short operations. Large sorts, traversal deduplication
and operation indexes must respect disk quotas; exhaustion yields 507
`storage.full`, not an unbounded memory fallback. At the later
kernel boundary, the same 10 GiB scenario must preserve ping/subscription
progress, enforce the default 16-stream class limit and cancel only after
60 seconds without I/O progress, not for total duration. Phase 2 evidence
must distinguish store measurements from those deferred transport checks.

## 5. CAS Commit, Crash-Atomic HEAD & Directory Operations Matrix

| Group | What to test | Acceptance criterion |
|---|---|---|
| C-1 Initial/snapshot roots | Fresh store, reopen, explicit arbitrary local root, `root:null` while HEAD changes | HEAD always a non-null directory, initially empty; request captures HEAD once; reported rootCid is that start, cid is endpoint |
| C-2 Inspect | Raw/file/flat directory/HAMT/valid Bundle/invalid marker directory; missing path and traversal through file | Correct node kind, U64 size/direct logical entries and Bundle metadata; absent = 404; ancestor non-directory = 422 wrongKind |
| C-3 List pagination | Empty directory; limits 1/1024 and 0/1025; null/existing/nonexisting after; mixed UTF-8 names; flat/sharded/Bundle and wrong kind | Strict UTF-8 ordering and names greater than after; next is last returned name only if more remain; final next null; no exposed shard buckets |
| C-4 Stable continuation | HEAD changes between pages; continue from prior endpoint CID at `/`; repeated fixed-snapshot reads | No duplicate/omitted entries from HEAD re-resolution; no cursor-table dependency or claim of permanent snapshot retention |
| C-5 Batch validation | 1/1024 changes and zero/1025; `/`, illegal paths, duplicate paths, ancestor/descendant overlap in either order | Invalid path/overlap is 400; excessive count is 413; no HEAD mutation |
| C-6 HEAD CAS | Matching/stale expectedHead and null; two writers, same/different names | HEAD comparison precedes ordered path assertions; stale HEAD = 409 headConflict with actual HEAD; null disables only HEAD assertion |
| C-7 Path assertions | any/absent/equal; missing ancestors; equality after ABA; multiple failing conditions and a batch failing only on its last change | Single precommit snapshot, missing ancestor means absent; first conflict by zero-based array index, 409 pathConflict with index/actual CID or null; no partial batch effects; content-based ABA allowed |
| C-8 Concurrent writers | Same-name absent binds, different-name absent binds, both using old explicit HEAD or null | With null, different names can both succeed and same-name only one; with old explicit HEAD, second changing commit conflicts |
| C-9 Directory changes | Bind creates missing parents; remove absent with satisfied assertion; keep empty parents; siblings under shared ancestor; unchanged subtree reuse | One deterministic final tree, root remains directory; no unintended deletion; no-op preserves HEAD and produces no headChanged event |
| C-10 Candidate validation | Protect all bind closures before assertions and through publication; missing or invalid closure, file ancestor, mid-batch failure, quota/storage failure | Missing dependency = 409 `content.incomplete`, invalid layout = 422 `content.invalidGraph`, file ancestor = 422 `content.wrongKind`. Entire batch fails; old HEAD and prior staging remain intact |
| C-11 Reclassification | Changes create/repair/invalidate Bundle and cross flat/HAMT thresholds | Final directory classifications and CIDs match final contents, independent of intermediate mutation order |
| C-12 Reader/publication boundary | Serialized writers; readers during expensive commit and durable publication; response lost after commit | Readers see complete old or new snapshots without waiting for long computation. Exactly one `content.headChanged` with matching `previousHead` and `headCid` becomes visible with each durable change; return its cursor. No event for no-op/failure; reply loss does not imply rollback |

### Crash/recovery acceptance scenarios

Crash cuts must cover partial block arrival, verified block installation
(including durable bytes and durable names for external files),
all candidate blocks durable but HEAD unchanged, HEAD publication boundary,
and durable HEAD switch before response delivery. Include interruption of
GC deletion/reclamation and recovery itself.

- Reopen exposes **only a complete old or complete new root**, never a mixed
  tree, missing published child, or HEAD/GC-reference disagreement.
- Once success is acknowledged, the new root and all its referenced blocks
  survive reopen. Before publication, orphan verified blocks are permitted,
  but cannot be mistaken for a published root.
- Old-root grace protection survives a successful switch; candidate
  protection spans publication. Failed/abandoned uploads follow recovered
  staging rules; incomplete block fragments are discarded.
- Recovery is repeatable and does not change content identity, fabricate
  success, or damage protected blocks. Response-loss recovery reads current
  HEAD before deciding whether to retry.
- Disk-full/I/O failures at these boundaries never produce false success or
  evict protected data. Failure is 507 `storage.full` or 500
  `storage.failure` as appropriate.

## 6. GC Write-Barrier Generation & Staged Protection Matrix

Exercise adversarial interleavings at protection registration, mark
completion, each sweep batch, expiry and restart. Pair every survival case
with genuinely unreachable expired content that is reclaimed; a GC that
never deletes anything is not a pass.

| Group | What to test | Acceptance criterion |
|---|---|---|
| G-1 Real roots | HEAD, active snapshot/read/export, candidate commit and program closure; shared descendants; CID text in files | All real-link closures survive while protected; text-only CID references confer no retention |
| G-2 Atomic acquisition | Existence check/read/probe/commit pin racing sweep | No successful acquisition reports content already swept; protection registration and existence are atomic relative to sweep |
| G-3 Upload active set | Slow upload longer than one hour, verified duplicate blocks, unrelated records and unverified fragments | Every verified block survives while operation active, regardless of first-block age; duplicates receive protection; fragments do not become verified blocks |
| G-4 Successful staging | Finish long upload, root and unrelated verified blocks; transition from active references to staging | Complete root closure and unrelated verified blocks protected at least one hour from completion with no release gap |
| G-5 Failed/recovered staging | Failure, cancellation, disconnect, crash with abandoned operation | All verified blocks protected for at least one hour from termination/recovered-failure handling; partial blocks discarded |
| G-6 Probe hit protection | Complete, partial and missing CIDs racing sweep; repeated hits and prior longer deadlines | Complete protects closure, partial only block, missing none; maximum deadline retained; returned protectedUntil is a common lower bound, not an overstated promise |
| G-7 Expiry renewal/conflict | Probe-hit dependency reused during upload exceeding staging; renew before expiry; commit conflict | Renewed dependencies survive; conflict does not shorten staging; undeclared/unrenewed dependencies may expire and must be re-probed |
| G-8 Old HEAD grace | Repeated swaps, rollback to former root, active reader past grace expiry | Swapped-out root survives at least 15 minutes; active reference extends protection past grace; no replacement shortens an existing longer deadline |
| G-9 Write-barrier generations | Register protections after mark starts, during processing of prior additions and between bounded sweep batches; include old descendants of newly inserted roots | Before each batch, account for all new protections including transitive descendants of closure pins; no registration gap before deletion. Skip even unmarked new blocks this round; verify later collection once eligible |
| G-10 Deletion consistency | Sweep plus concurrent same-CID reinsertion, crashes between logical deletion and byte reclamation, repeated recovery | Integrity state and logical deletion agree; no stale complete hit; late reclamation cannot delete a newly protected/reinserted copy |
| G-11 Clocks/restart | Monotonic elapsed lifetime, restart with persistent UTC deadlines, forward/backward wall-clock anomalies | No premature collection from clock anomalies; expiry conservatively delayed, while normal stable-clock expiry eventually permits reclamation |
| G-12 Quota and index behavior | Staging/index quota exhaustion, corrupt/stale/probabilistic presence indication, large protected set | Reject new writes instead of evicting protected blocks; no integrity proof from probabilistic hit; memory bounded despite number of protected CIDs |
| G-13 Eventual reclamation | Detached expired root, expired unrelated blocks, shared block still reachable elsewhere; release operation and program protection | Truly unreachable eligible blocks reclaimed; shared/live content retained; no permanent pin, connection lease, upload handle or TTL-only race |
| G-14 Isolation | Separate stores and externally owned trust state during import, GC, crash recovery and HEAD rollback | No cross-store retention/deletion or mutation of trust configuration/database |

## 7. Exit Criteria for Phase 2 Acceptance

1. **Approval first:** Chief Architect approves this WHAT-only plan and the
   status/error clarifications before TDD code. Owner separately resolves
   ADR-0002 before storage implementation.
2. **Complete traceability:** Every matrix group and all **11 UnixFS + 27
   Bundle/TID vectors** have recorded outcomes. Locked vector checksums
   match Phase 0; no golden replacement or waived negative case to make
   tests pass.
3. **Behavioral completeness:** Phase 2 owns and passes local block integrity
   and quotas; UnixFS encode/decode and Range reads; streaming CAR union
   closure; Bundle/TID derivation; inspect/list/probe; serial CAS commit,
   deterministic directory merging, recovery and GC protection.
4. **Adversarial evidence:** Crash cuts, restart, disk-full, interrupted
   streams, competing writers, generation/sweep races and expiry/renewal
   scenarios demonstrate the stated outcomes. No partial publication,
   premature GC, false complete hit, silent corruption or unbounded growth.
5. **Resource/platform evidence:** Record the memory/progress results for
   large transfer and large graph/directory workloads. Exercise relevant
   durability/reopen/GC behavior on Linux, macOS and Windows; remain
   compatible with Rust 1.85.0. Full HTTP/IPC/SSE acceptance is explicitly
   deferred, not represented as verified by store-only tests.
6. **Quality gates:** Existing workspace formatting, warning-free lint,
   tests and MSRV CI gates pass; Phase 1 behavior remains green. This
   documentation-only review itself does not require running Rust gates.
7. **Acceptance handoff:** Record test totals, scenario-to-test mapping,
   platform/resource/crash evidence and any explicitly approved deferred
   integration checks. No open defect may violate a Phase 2 invariant.
   QA verifies evidence; Chief Architect accepts the phase before onward
   implementation.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`), 2026-12-19.
Reviewed against ABI §§2–4, 8–9, the engineering plan, ADR-0002 and the
Phase 0 handoff. This approves the behavioral test scope and error
distinctions, not a storage engine or a Phase 2 implementation. Owner
approval of ADR-0002 remains pending before storage implementation.
