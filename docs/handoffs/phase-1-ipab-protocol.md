# Phase 1 handoff — `ipab-protocol`

**Status:** Independently QA-accepted locally; cross-platform CI remains required.
Scope: [ABI 1.0.0](../../spec/kernel-abi-1.0.md) §§2–3, 4.2, 5–8 and the
[Phase 1 test plan](../test-plans/phase-1-ipab-protocol.md). All eleven modules
are public and re-exported at the crate root alongside `ABI_VERSION` and the
wire limits, media types and header constants.

## API and integration boundaries

- `json`, `primitives`: pass original bytes to `from_slice_strict` (or text to
  `from_str_strict`), never through an intermediate JSON value that can lose
  duplicate keys. `validate_strict_json` checks one UTF-8 value, nested keys
  after escape decoding, surrogate pairs, BOM, finite numbers and safe integers.
  `Empty`, `UInt`, `U64`, `Time`, `Id`, `Bytes`, `Cid` and `SemVer` enforce
  distinct representations. `to_string_canonical` is compact JSON, **not JCS**.
- `path`, `cursor`, `range`: `Path`, `BundleRelativePath`, `Target`, `Cursor`,
  `Head` and `KernelInfo`. JSON paths are literal; `parse_get_target_query`
  decodes once and retains `+`. Boot UUIDs need not be UUIDv4 like `Id`.
  `parse_range_header` checks syntax before `resolve_range` clips endpoints
  against the supplied length (200/206/416).
- `routes`, `error`: `resolve_route` matches method and query-free path for
  19 controls, four file/CAR pairs and one event route. Check route query
  requirements separately. `ErrorCode` maps 35 codes to HTTP statuses;
  `Failure::validate` checks mandatory `Detail` pairings and missing-CID bounds.
- `content`: Manifest/Node, inspection, list, probe and commit DTOs, receipts
  and download headers. `session`: process snapshots, requests, log windows,
  `Down`/`Up` and bounded LF frame codecs. `events`: subscription filters,
  five `EventPayload` variants, `SseFrame` and `evaluate_last_event_id`.
- `trust`: JWK, roster, decision and control types. `Signed` checks compact
  encoding, **not authenticity**. Use `parse_roster_jws` for install and
  `parse_decision_jws` for apply; use original `ParsedJws::signing_input`
  for later verification. Check `Authority::validate` on inspection.

Wire objects require maps, reject unknown fields, and distinguish explicit
`null` from missing required keys. Strict decoding checks syntax and shape;
**also call `validate()` where provided** for semantic bounds. After decoding,
call `validate_for(&request)` on `Page`, `Availability`, `LogWindow` and
`Evidence` to enforce request-dependent invariants. Validate before encoding
manually constructed values. Transport must enforce body budgets before parsing.

Layer 0 performs no I/O, async work, persistence, process supervision, hashing
or signature verification. Store owns content graphs and atomic commits;
Trust owns configured-root checks, signatures, JCS and state transitions;
Session owns process and ring lifecycles; Kernel owns HTTP/IPC, publication
and replay. Passing wire tests does not certify those runtime behaviors.

## Review findings and regression coverage

- Closed Serde structs could accept positional arrays, including nested payloads.
  Added a map-only visitor; strict decoding also rejects fractional numbers
  rounded to integers and no longer echoes rejected field values. String
  scanning now checks contiguous runs instead of rescanning UTF-8 suffixes.
- Fixed a UTF-8 boundary panic in Range unit parsing and checked partial-length
  arithmetic. Reject unencoded non-URI query bytes. Sort commit paths by
  segment so `/a!` cannot hide an overlap between `/a` and `/a/b`.
- Enforce bundle codec roles and preview validity, page order/continuations,
  probe cardinality, process argv and ordering, log bounds and single-line SSE.
  Cross-check roster `kid` with payload root and evidence scope/issuer order.
  Oversized batches and JSON depth now report 413, not 400; reject unrelated
  conflict details. The 35 code/status table itself matched §8.
- [ADR-0001](../adr/0001-msrv-policy.md): pinned `cid` 0.11.3, `serde_with`
  3.17.0 (without default macros) and `uuid` 1.26.1. Retain `multibase`
  **0.9.2 in Cargo.lock**: 0.9.3 pulled `base45` 3.2.0 using `slice::as_chunks`,
  unavailable on Rust 1.85 even with Cargo's MSRV fallback. Removed unused
  direct `multihash` and three unused daemon dependencies; add Layer 1
  dependencies back as the daemon actually integrates each crate.

## Local verification

macOS arm64, stable Rust 1.100.1 and Rust 1.85.0:

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | Pass, no warnings |
| `cargo test --workspace` | 91 passed, 0 failed, 0 ignored |
| `cargo +1.85.0 check --workspace --all-targets` | Pass |

Breakdown: one unit test; integration tests for JSON/primitives (24),
kernel/routes (7), content (10), session (14), events (9), trust (12),
errors (9) and vectors (5). G01–G05 read the locked UnixFS (11 records),
Bundle/TID (27) and trust (32) suites for applicable wire assertions only:
CID/path/range expectations, normalized manifests, JWK and barrier encodings,
credential structure and compact preservation. Graph reconstruction, source
normalization and crypto/state expectations remain Phase 2/3 work.
Cross-platform CI and independent QA were not run as part of this local review.

## QA Acceptance

**PASS — QA Acceptance Sub-Agent (`gpt-6.1-sol`), 2026-12-19.**
Independently reran all four commands above on macOS arm64 with Rust 1.100.1
and 1.85.0: formatting, warning-denied Clippy, workspace tests and MSRV
all-target check passed. **91 tests passed; 0 failed; 0 ignored.**

Reviewed the test bodies against all **119 coverage groups**:
P01–P21, K01–K03, C01–C10, S01–S13, V01–V08, T01–T12,
R01–R04, F01–F08, E01–E35 and G01–G05. R01 checks every
control's exact name/path; V01–V05 check all five SSE payloads; the
exhaustive E01–E35 table checks every code's identity, round trip and status.
The manifest, normal dependency tree and source audit satisfy engineering
plan §3: no runtime I/O, tokio, database, process or signing dependencies.
Fixture-reading I/O exists only in integration tests.

Golden accounting: G01 exercises all 11 UnixFS IDs for applicable CID/name/
Range assertions; G02 exercises the seven `type-*` TIDs and three
`manifest-*` normalized views. All 17 `reject-*` source-manifest cases and
UnixFS/Bundle encoding, hashing and normalization belong to Phase 2.
G03 checks the four `key-*`, eleven `roster-*`, five `barrier-*` and eleven
`decision-*` records structurally; signature/state expectations and
`jcs-utf16` computation belong to Phase 3. Locked fixtures are unchanged.

Phase 2's Architect-approved test plan is accepted for TDD inclusion only;
ADR-0002 owner approval remains pending. This local acceptance does not
claim Linux/Windows or remote CI execution. Phase 3's test plan is excluded
from this commit and acceptance.
