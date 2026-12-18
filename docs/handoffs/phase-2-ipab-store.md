# Phase 2 handoff — `ipab-store`

**Architect review, 2026-12-19. Pending independent QA, not acceptance.**
Scope: [ABI §§2, 4, 8](../../spec/kernel-abi-1.0.md) and the
[Phase 2 test plan](../test-plans/phase-2-ipab-store.md).
This review does not approve [ADR-0002](../adr/0002-embedded-storage-engine.md).

## Integrating the store

- Open one `ContentStore` per exclusively owned content state directory with
  `StoreConfig::new`. Share it with `Arc`; do not open independent writers.
  Instance locking, IPC, HTTP framing, event replay and trust are not provided.
  Operations are synchronous; run on bounded workers, not async runtime threads.
- `head`, `head_cid`, `inspect`, `list`, `probe`, `commit` take or return
  `ipab-protocol` types. For continuation use `Page.cid` as the explicit
  root at `/` and pass `Page.next`. `CommitOutcome` includes both heads,
  `changed` and a cursor. Inject a short, non-reentrant `EventPublisher`;
  the default is process-local and not an authoritative kernel sequencer.
- `upload_file` and `upload_car` consume **body-bounded** `Read` inputs;
  `put_raw_block` stores raw bytes without a file wrapper. All return
  `Receipt`, never changing HEAD. Use `download_file_to_writer` and
  `export_car_to_writer` for streaming. `download_file`, `export_car`,
  `car::read_car_v1_blocks` and `unixfs::file::encode_file` materialize data;
  use only for bounded inputs. `blockstore` supplies CID and digest helpers.
- Parse Range syntax with `ipab_protocol::parse_range_header` (400).
  `FileDownloadMeta` includes captured root, endpoint, quoted ETag and
  full/partial `RangeResolution` (200/206); unsatisfied ranges return 416.
  The transport must obtain the total length for `bytes */N`, supply
  `Accept-Ranges: bytes` and close on failures after sending headers.
  Writer methods return metadata **after** writing; preflight against a
  pinned snapshot before sending HTTP headers. `StoreError` provides
  `code`, `detail`, `http_status` and `into_failure`.
- `bundle::parse_bundle_manifest` validates the 64 KiB source and the
  protocol's five-field view, including case-insensitive reserved paths.
  `parse_and_encode_bundle_type` preserves absent vs false schema and MIME
  spelling, drops validated `version: 0`, and hashes the entire canonical
  DAG-CBOR object. Keep the original files, not a synthetic TID block.
  Inspection resolves referenced files; bad markers remain browsable with
  `invalidManifest: true`. Execution and business validation belong elsewhere.

## Publication, recovery and collection

1. A single commit writer checks request shape (400; excessive batch 413),
   HEAD CAS (409), candidate closures and ordered path conditions (409 with
   index and actual CID) against one snapshot. Missing dependencies are 409
   with at most 64 CIDs; invalid graphs and digest mismatches are distinct
   422 errors. Rebuild affected directories bottom-up and validate the
   resulting graph, including physical depth, before switching HEAD.
2. Write and sync the temporary file, atomically rename to a versioned
   immutable name, sync its directory and the block namespace, then commit
   the block metadata and real edges. SQLite must report WAL and FULL.
   A separate transaction switches HEAD with old-root grace (15 minutes).
   Publish the event after durable commit under the same visibility lock as
   `head`; no event on a no-op. A lost response is not proof of rollback.
3. Every installed or duplicate upload block joins a disk-backed operation
   set. Transfer it to per-block staging and stage a successful root closure
   in one transaction. Failure retains verified blocks; reopen stages
   abandoned operations from recovery and discards partial files. Default
   staging is one hour. UTC deadlines survive reopen; runtime expiry also
   checks monotonic time. Merge renewals by maximum.
4. `pin_snapshot` captures the start; `pin_closure` validates a complete
   graph. Retain the `ProtectionHandle` until the read/export or entire
   process tree ends. Probe holds pins through hit verification and staging.
   `run_gc` marks HEAD, grace, active pins and staged closures over real
   edges. Single-block protections must not suppress closure traversal.
   Drain additions before each batch and recheck under the DB mutex; exclude
   active uploads, staged upload blocks and current-generation writes.
   Delete metadata and record pending reclamation transactionally. Unlink
   only that storage version, retrying pending work on reopen.

## Findings fixed and regression evidence

All paths below are in `crates/ipab-store/tests/`. Group numbers refer to
the linked plan; grouped tests exercise scenarios, not every possible cut.

- **U-1–9, B-1–11** — `unixfs_and_bundle.rs`: reject redundant logical File
  roots without rejecting same-height tails; check collision descendants
  against ancestor hash bytes, separate shard context in the validator
  cache, reject unsupported linked codecs and corrupt duplicate installs.
  Added nested Draft 2020-12 keyword checks, YAML number/alias cases and
  exact/over 100,000-node and 1 MiB canonical boundaries.
- **S-1–12** — `streaming_car_probe.rs`: reject duplicate/noncanonical CAR
  headers and invalid unrelated UnixFS nodes. Reserve before payload reads,
  avoid nested parent/child reservation deadlock and check offset additions.
  File ingestion now retains one group per height rather than all leaves.
  Tests cover fragmentation, Range, order/dedup, missing closure, retry,
  interrupted streams, budget and quota.
- **C-1–12** — `commit_and_recovery.rs`: mixed batches no longer create
  directories for absent removals. Propagate directory sync errors, recheck
  quota at insertion, protect rebuilt nodes, publish before response loss
  and capture HEAD and event cursor together. Fault hooks cover directory
  sync failure and both sides of the HEAD switch.
- **G-1–14** — `gc_write_barrier.rs`: fixed unprotected duplicate and
  in-flight uploads, failed parent installation, unverified pin success
  and the sweep registration gap. The abandoned-operation fixture uses
  the real durable operation index. Tests advance a manual clock and run
  GC between a duplicate chunk and EOF, and exercise mark/sweep hooks,
  expiry, recovery, same-CID reinsertion and isolation.
- **Golden suites** — `golden_vectors.rs` dispatches all 11 UnixFS and
  27 Bundle/TID IDs in the plan, including the 174/175 boundary, threshold
  and mandatory `application/json` TID. Both source SHA-256 checksums match
  the [Phase 0 handoff](phase-0-golden-vectors.md).

## Local verification

macOS arm64, stable Rust 1.100.1 and Rust 1.85.0:

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass, no warnings |
| `cargo test --workspace` | 146 passed, 0 failed, 0 ignored |
| `cargo +1.85.0 check --workspace --all-targets` | Pass |

Of those, 55 were store tests: 9 commit/recovery, 11 GC, 3 golden,
13 streaming and 19 UnixFS/Bundle. The other 91 were protocol tests.

## Acceptance gaps

- **§2.3 / S-12 / G-12:** No throttled 10 GiB or peak-memory measurement.
  Upload indexing is disk-backed, but directory sorting, validation and
  export deduplication, GC marks and some deadlines remain in memory.
  `max_storage_bytes` accounts for block data, not every SQLite/index byte.
  `BlockBudget` defaults to 128 MiB, must fit a 2 MiB block, and is not a
  proof of aggregate memory bounds, fairness or reserved control capacity.
- **B-8:** Schema checks are structural and offline, not a complete
  Draft 2020-12 metaschema conformance run. Inspection currently bounds
  type *source* reads at 2 MiB in addition to the canonical limit.
- **Durability:** deterministic fault injection and local reopen tests
  are not a physical power-loss test. Linux and Windows were not run;
  Windows needs a verified platform-specific directory durability path.
  Real daemon scheduling, cancellation, HTTP/SSE and process-lifetime
  integration remain later-phase checks. Do not infer release readiness
  from the local quality gates.

## QA Acceptance

**NOT ACCEPTED — 2026-12-19, independent QA (`gpt-6.1-sol`).**
All four required gates independently passed: `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace`, and `cargo +1.85.0 check --workspace --all-targets`.
There were **146 passing tests, 0 failed, 0 ignored**: 55 store and 91
protocol tests. Cargo metadata confirms `ipab-protocol` is the store's only
workspace-crate dependency.

All **58 coverage-group labels** map to passing tests: U-1–9 and B-1–11
in `unixfs_and_bundle.rs`, S-1–12 in `streaming_car_probe.rs`, C-1–12
in `commit_and_recovery.rs`, and G-1–14 in `gc_write_barrier.rs`.
Label coverage is not proof that every required scenario passed.
`golden_vectors.rs` dispatched all **11 UnixFS + 27 Bundle/TID vectors**
with unique IDs and no skips; its three tests passed, including the
mandatory application/json known answer. Both fixture SHA-256 checksums
match the locked Phase 0 handoff.

Full Phase 2 acceptance remains blocked by the acceptance gaps above.
In particular, S-12 tests a small budget waiter and a 512 KiB quota failure,
not the required throttled 10 GiB transfer or measured aggregate memory;
G-12 does not establish bounded large-set/index memory or index-byte quotas.
B-8 has selected structural schema checks, not full Draft 2020-12
conformance evidence. Linux/Windows durability and resource evidence are
absent. No waiver of these Phase 2 requirements was supplied; deferred
daemon transport checks do not waive them.

The Phase 4 test plan's existing Architect **APPROVED FOR TDD** sign-off
is preserved; it is not session implementation acceptance. The requested
commit records this verified checkpoint, not unconditional Phase 2 approval.
The Phase 5 test plan is excluded from staging and commit.
