# Phase 3 handoff — `ipab-trust`

**Architect review, 2026-12-19. Pending independent QA, not acceptance.**
Scope: [ABI §§7, 8 and acceptance cases 5–6](../../spec/kernel-abi-1.0.md),
[Phase 3 test plan](../test-plans/phase-3-ipab-trust.md). This review does
not approve [ADR-0002](../adr/0002-embedded-storage-engine.md).

## Integration contract

- Setup supplies a single public Ed25519 root. Use `TrustConfig::new` only
  for deliberate initialization in a dedicated empty directory. Use
  `TrustConfig::open_existing` for normal startup, or
  `TrustConfig::from_root_jwk_file(dir, path, false)` for a protected public
  root file. Never retry a failed reopen as first initialization.
- `TrustStore::open(config)` returns the synchronous `TrustAuthority:
  Send + Sync` implementation. Share one owner via `Arc`, outside content
  storage, on bounded workers. `root_key_id`, `trust_dir`, `db_path` and
  `revision` are store accessors, not additional wire methods.
- `inspect` returns configured root and current authority (initially
  generation/epoch zero, no roster). `install` and `apply` accept protocol
  requests; `install_raw` and `apply_raw` accept compact JWS strings.
  Installation returns the authority; application returns `changed`.
- `evaluate` returns a verdict for the queried device, even on denial.
  `authorize_launch` requires the **locally configured** device and returns
  `trust.untrusted` (403) on denial, `trust.unavailable` (503) on unreliable
  state. Its snapshot is not a launch lease. Session/kernel must serialize
  final authorization and actual launch with install/apply.
- `list` returns original signed evidence for one exact CID and scope,
  current epoch and local revision. Pages count 1–16 ASCII-sorted issuers,
  exclusive `after`, revoke before approve, `next` only if more remain.
  Restart pagination on revision change. Transfer roster, revokes, approves.
  `TrustError` supplies `code`, `detail`, `http_status` and `into_failure`.

## Invariants reviewed

- Closed, duplicate-free JSON and canonical unpadded base64url; RFC 7638
  public-key fingerprints, fixed EdDSA type and `verify_strict` on the
  original ASCII segments. No signing service or key discovery. The 64 KiB
  envelope and 128-member bounds use 413. Malformed credentials (including
  inconsistent roster `kid`/`root`) use 422; wrong authority or bad signature
  uses 403. The root cannot be a member.
- Same-generation identical payloads are no-ops; rollback/divergence returns
  `trust.generationConflict`. Surface the distinct divergence diagnostic in
  the host alert sink without logging credentials. Same-epoch expansion
  preserves every device/key pair. Reset requires local generation below
  new epoch, itself at most new generation. Generation/epoch conflicts carry
  current authority. Reset clears all old evidence atomically, so removing
  a revoker cannot revive prior approvals. Cleanup is synchronous here,
  not a separate background reclamation service.
- Keep numeric U64 highs separately per epoch/CID/scope/issuer/action.
  Lower and identical replays do not advance revision; equal-counter
  divergence returns `trust.counterConflict` with null detail. Only actual
  revocations enter ASCII-sorted `[issuer, decimal-string]` lists for
  `SHA-256(UTF8(JCS([G,L])))`. Early approvals are evidence, not inferred
  revocations. Current issuer, member target and exact barrier are required;
  global approval also requires an empty targeted list.

## Storage review and corrections

- SQLite uses a dedicated database, WAL and verified `synchronous=FULL`.
  Immediate transactions couple evidence, revision and authority updates;
  reads use one snapshot. No `ipab-store` dependency. Unix directory mode
  0700 is enforced rather than best effort. Missing, replaced (Unix file
  identity), inaccessible or shared paths fail closed. Unexpected SQLite
  commits from another connection invalidate the open handle.
- SQLite structural checks alone did not bind materialized fields to signed
  records. Opening now streams and verifies the roster and decisions,
  compares indexed fields, and checks the transactionally maintained
  `evidence_count`. This adds startup work proportional to evidence. Earlier
  development databases lacking that column fail closed; there is no
  automatic migration or reset. This is not an external rollback anchor
  or protection against arbitrary same-user changes.
- With `max_general_bytes` enabled, signed approval bytes use the general
  cap and revocations have a separate `revocation_reserve_bytes` budget.
  Known approval quota refusal remains `storage.full` (507). Exhausted
  revocation capacity or SQLite failure now returns 503 and blocks further
  use of the handle. Repair capacity/storage, reopen existing state, inspect
  the durable outcome and resubmit unconfirmed evidence. These logical
  budgets do not preallocate physical disk or WAL space.
- Regression evidence in `isolation_and_durability.rs`: private directory,
  missing live database, external writes, inconsistent authority/evidence,
  missing records, aborted reset after evidence deletion, and failed
  revocation followed by recovery. Injected SQL failure tests rollback, not
  power loss.

## Verification and remaining integration

The C/R/D/L/F suites cover the test-plan groups. `golden_vectors.rs` checks
the [locked suite](../../spec/golden-vectors/trust-jws.json) inventory and
the IDs enumerated in the test plan: four keys, eleven rosters, eleven
decisions, five barriers and `jcs-utf16`. The decision suite enumerates all
120 deliveries; roster tests exercise 30 approvals, sequential/direct jumps,
maximum-counter removal and fresh issuance.

All four local gates passed (macOS arm64): `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` (197 passed, including 51 trust tests, zero failed
or ignored) and `cargo +1.85.0 check --workspace --all-targets`.

Independent QA should confirm three-platform CI and crash recovery. The host
owns private Windows ACLs, root provisioning, single-workbench locking,
physical capacity provision and alerts. Real CAR/GC/HEAD noninterference,
HTTP responses, IPC isolation and launch serialization remain integrated
conformance checks, not crate-level passes.

## QA Acceptance

**PASS — independent local crate acceptance**, QA (`gpt-6.1-sol`),
2026-12-19, macOS arm64. All four required gates were independently rerun
after strengthening acceptance assertions:

- `cargo fmt --all -- --check` — passed.
- `cargo clippy --workspace --all-targets -- -D warnings` — passed.
- `cargo test --workspace` — **197 passed**, including **51 trust tests**;
  zero failed or ignored.
- `cargo +1.85.0 check --workspace --all-targets` — passed.

Reviewed all **47 matrix rows**: C-1–9 (`jwk_jws_crypto.rs`), R-1–11
(`roster_lifecycle.rs`), D-1–12 (`decisions_and_barriers.rs`), L-1–6
(`listing_pagination.rs`), F-1–9 (`isolation_and_durability.rs`). The six
`golden_vectors.rs` tests exercise all **32 locked vectors**: 4 keys,
11 rosters, 11 decisions, 5 barriers and `jcs-utf16`, comparing every
supplied expected field with independent prescribed prerequisites and
unchanged signed inputs. Added exact 65535/65536/65537-byte JWS checks,
byte-for-byte evidence/barrier preservation for both 30-approval expansion
paths, and verdict checks for every member at every prefix plus retained
signature checks across all **120 delivery permutations**.

Layer 1 isolation passed: Cargo metadata confirms `ipab-protocol` is the
**only workspace dependency**, including development dependencies; no
`ipab-store` coupling or attached content database. Trust uses its own
private directory, SQLite handle, WAL and verified FULL durability boundary.
The Architect-approved Phase 6 conformance plan is accepted **for TDD**,
not as executed conformance.

This sign-off does not approve ADR-0002 or certify three-platform CI for
this revision: the workflow defines Linux/macOS/Windows jobs, but current
revision results are not available. Native crash/power-loss evidence,
Windows ACLs, real CAR/GC/HEAD noninterference, IPC isolation and final-launch
serialization remain the explicitly documented integrated acceptance gates.
