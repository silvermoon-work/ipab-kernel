# ADR-0002: Embedded content metadata and trust storage

**Status:** Architect recommendation; owner approval pending for Phases 2–3.

**Recommend `rusqlite` with bundled SQLite, WAL and `synchronous=FULL`.**
Use the same engine twice, never a shared database. The deciding factor is
how easily reviewers can verify which records change together, not whether
either engine supports durable transactions.

`redb` offers immediate durable commits, snapshot reads and ordered key
ranges without a C compiler. It can implement the ABI. But alternate indexes
for expiry, generation and issuer/action grouping would require more
application-managed tables and consistency tests. SQLite maintains secondary
indexes transactionally, supports constrained composite keys and can select
whole issuer groups directly. Its single writer per database fits the ABI.
Check the chosen binding and bundled library against Rust 1.85.0 and track
SQLite fixes with dependency updates.

## Content metadata — [ABI §§4.2–4.5](../../spec/kernel-abi-1.0.md)

- Serialize commits. Pin candidate closures; compare `expectedHead` then
  ordered `expect` conditions against one snapshot. Build outside the
  publication lock. Durably install immutable blocks **before** switching
  HEAD: flush bytes and make final directory entries durable using the
  platform's storage primitives. WAL alone cannot protect external files.
  In a short write transaction check the captured HEAD, switch it and its
  GC references together and retain the old root for 15 minutes. Coordinate
  reader visibility with the kernel's event sequencer: publish once after
  durable commit, never for a no-op. Crash recovery may leave unreferenced
  blocks, never a partially published root.
- Register existence checks and pins atomically against sweep. Index each
  operation's verified blocks on disk, including duplicates. Before releasing
  pins, stage a successful root closure and unrelated blocks for at least one
  hour from completion; on failure or disconnect stage all verified blocks
  from termination. Recover abandoned operations as failed and discard
  partial blocks. `probe` protects complete closures or partial blocks in
  the hit transaction. Merge deadlines by maximum; conflicts never shorten
  them. Use monotonic timers, durable UTC deadlines and conservative expiry
  on clock anomalies.
- Snapshot a generation and mark real links from HEAD, active and staged
  roots. Enqueue new protections in the registering transaction. Drain
  their transitive closures before each bounded sweep batch; recheck the
  queue under writer exclusion and retry if new work arrived. Skip new
  blocks this round. Commit logical deletion and integrity invalidation
  together. Reclaim external bytes afterwards using unique storage versions
  so retry cannot unlink a newly inserted copy of the same CID.

## Trust — ABI §7

- Isolate root configuration and trust storage outside content, with private
  ACLs, separate connections, transactions and WAL sidecars. Never attach,
  import, collect or roll back trust with content. Reserve revocation write
  space. Distinguish explicit first initialization from loss of an existing
  database. On missing, corrupt, unreadable or unreliable persistent state,
  block new launches; never substitute an empty database. Serialize final
  launch authorization with installs and applies. Neither engine prevents
  whole-machine rollback.
- In one transaction validate current epoch and membership, compare counters,
  retain the highest original signature per `(epoch, appCid, scope, issuer,
  action)` and increment persistent `revision` only on real change. Reject
  equal-counter conflicts. Encode global scope as a distinct non-null tag
  and U64s as fixed-width big-endian blobs, not signed SQLite integers.
  Pure expansion preserves approvals and revocations; epoch changes isolate
  old evidence. Never expire current revocations.
- For `trust.list`, fix epoch, app and exact scope. Seek `issuer > after`
  (omit on page one) in ASCII `BINARY` order. Fetch `limit + 1` **distinct
  issuers**, return 1–16 requested issuers at most, revoke before approve,
  with `next` the last returned issuer only if more exist. Read evidence
  and revision in one snapshot; clients restart if revision changes.
- In one evaluation snapshot derive `SHA-256(UTF8(JCS([G,L(d)])))` from
  actual latest global and targeted revocations in issuer order, counters
  as decimal strings. Compare the base64url digest exactly; global approval
  requires empty `L(d)`. Store early approvals but never infer revocations
  from a signed digest.

## Operations and Phase 7

Verify [WAL](https://sqlite.org/wal.html) activation on local storage and
set [FULL](https://sqlite.org/pragma.html#pragma_synchronous) on every writer.
Bound read transactions and monitor checkpoint progress and disk usage;
long readers can prevent WAL recycling. Run blocking work on bounded workers.

Native GitHub Actions runners compile bundled SQLite with Clang, GCC or MSVC.
Use matching architectures where available; otherwise provision a target C
compiler and SDK (not just a Rust target). Ship linked binaries via npm
`optionalDependencies` for macOS, GNU Linux and MSVC Windows, x64 and arm64.
No user compiler, system SQLite or postinstall build is needed. Smoke-test
each binary and its dynamic dependencies. Revisit `redb` if native builds
become impractical or measured checkpoint costs violate the resource budget.

Before release, inject crashes around block installation and HEAD commit,
race protection with sweep, restart after interrupted uploads, and test
disk-full trust writes, issuer page boundaries and reordered revocations.
