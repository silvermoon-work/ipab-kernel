# IPAB Kernel — Authoritative Engineering Plan

**Status:** Active engineering baseline. Owner-approved storage (§8) and Phase 6.5/7 contracts (§§9–10), 2026-12-19. Approval does not certify native test results.
**Target Spec:** IPAB 1.0.0 Microkernel Transport & ABI (`spec/kernel-abi-1.0.md`)
**Audience:** All sub-agents (research, TDD test authors, developers, QA, code reviewers) and human maintainers.

---

## 1. Authoritative Spec & Non-Negotiable Invariants

- **Single Source of Truth:** `spec/kernel-abi-1.0.md` is frozen and normative. Any ambiguity in implementation is resolved against `spec/kernel-abi-1.0.md` first, then `HANDOFF.md`, then this plan.
- **Non-Negotiable Invariants (never regress):**
  1. **Zero TCP / Zero Network / Zero Web Host:** Local-only POSIX UDS and Windows Named Pipe (`§2.1`). No ports, Bearer tokens, CORS, CSP, discovery files, proxies, or DNS. Endpoints are deterministically derived from `stateHash = lowerHex(SHA-256(UTF8(canonical(stateDir))))[0:32]`.
  2. **Strict Wire & Surface Separation (`§2.2`, `§3`):**
     - Control plane: 19 orthogonal `POST /v1/<domain>/<action>` JSON methods, no JSON-RPC envelope, closed objects, explicit `null` for nullable fields, `U64` encoded as canonical decimal strings, reject duplicate keys / BOM / invalid Unicode / non-finite numbers / unsafe integers.
     - Data plane: `GET`/`POST /v1/content/file` (native single-range `206`/`416`) and `GET`/`POST /v1/content/car` (CARv1).
     - Event plane: `GET /v1/events` (SSE) sharing one authoritative publish sequence `Cursor = <boot>:<sequence>` with all snapshot queries (`§6`).
  3. **Write-Barrier Generational GC (`§4.5`):** Zero upload lease tables and zero fixed first-block TTLs. Active-operation pinning + 1-hour post-completion staging + atomic `probe` protection + GC write barrier.
  4. **Offline Two-Tier Trust (`§7`):** Cold `Owner Root JWK` signs `Roster` (`generation` vs `epoch` separation so pure expansion preserves 100% of existing approvals); device hot keys sign `Decision` JWS with 32-byte RFC 8785 JCS causal revocation `barrier`. Zero clock dependency. Trust DB is physically isolated from content store and fail-closed.
  5. **Byte-Exact `@ipab/bundle` & UnixFS v1 Interop (`§4.1`):** Five-field `.bundle.yaml` view (`title`, `description`, `entry`, `type`, `preview`), `TID = CIDv1(dag-cbor=0x71, sha2-256(canonical_dag_cbor(normalizeBundleType)))`, including mandatory interop vector `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`.
  6. **Bounded Memory & Backpressure (`§2.3`):** Async runtime handles I/O and timers only; CPU/blocking work runs on bounded pools; per-stream max 2 × 256 KiB I/O buffers; global 128 MiB block memory budget; disk-backed structures for large directories/DAG traversal.

---

## 2. Repository Layout Contract

```text
ipab-kernel/
├── Cargo.toml                         # Workspace manifest, shared package metadata & lints
├── Cargo.lock                         # Committed lockfile (deterministic builds)
├── HANDOFF.md                         # Project origin & phased roadmap
├── README.md                          # High-level overview
├── .github/
│   └── workflows/
│       ├── ci.yml                     # Native Rust, conformance & TypeScript gates
│       └── publish-npm.yaml           # Tagged native builds, GitHub Releases & npm
├── package.json                       # Private npm workspace root
├── package-lock.json                  # Single committed JS lockfile
├── packages/                          # Each directory maps to @ipab/<directory>
│   ├── kernel/                         # JS/CLI launcher
│   ├── kernel-darwin-arm64/
│   ├── kernel-darwin-x64/
│   ├── kernel-linux-x64-gnu/
│   ├── kernel-linux-arm64-gnu/
│   ├── kernel-win32-x64-msvc/
│   ├── kernel-win32-arm64-msvc/
│   └── kernel-client/                  # Pure TypeScript SDK
├── docs/
│   ├── architecture/
│   │   └── engineering-plan.md        # THIS FILE — authoritative engineering contract
│   ├── research/
│   │   └── crate-selection.md         # Dependency evaluation, MSRV matrix & policy
│   ├── adr/
│   │   └── NNNN-<topic>.md            # Architecture Decision Records (owner-signed)
│   └── handoffs/
│       └── phase-N-<topic>.md         # Per-phase completion & verification handoff notes
├── spec/
│   ├── kernel-abi-1.0.md              # Frozen 1.0.0 ABI specification (read-only)
│   └── golden-vectors/
│       ├── README.md                  # Vector inventory & regeneration instructions
│       ├── unixfs-v1.json             # §4.1 UnixFS v1 files, balanced trees, flat & HAMT dirs
│       ├── bundle-tid.json            # §4.1 .bundle.yaml & canonical DAG-CBOR TID vectors
│       └── trust-jws.json             # §7 JWK thumbprints, Roster, Decision JWS & JCS barriers
├── crates/
│   ├── ipab-protocol/                 # Layer 0: pure wire types, validation, ErrorCode/Detail
│   ├── ipab-store/                    # Layer 1: block store, UnixFS/CARv1, Bundle/TID, commit, GC
│   ├── ipab-trust/                    # Layer 1: isolated trust DB, JWS/JWK, Roster/Decision, barrier
│   ├── ipab-session/                  # Layer 1: process-tree supervisor, NDJSON envelope, log ring
│   └── ipab-kernel/                   # Layer 2: daemon binary, IPC hardening, HTTP/1.1, SSE, wiring
├── conformance/
│   ├── README.md                      # §9 black-box acceptance suite index
│   └── ...                            # Cross-language black-box conformance harness & suites 1–7
└── scripts/                           # Optional cross-check & developer tooling (e.g., golden-vector verify)
```

### Ownership & Mutation Rules
- `spec/kernel-abi-1.0.md`: **Frozen.** Never edit without explicit owner spec-revision approval.
- `spec/golden-vectors/*.json`: **Locked after Phase 0.** Changes require cross-checking against `../ipab/packages/bundle` (when applicable) and updating all dependent tests.
- `docs/adr/`: Append-only numbered records (`0001-msrv-policy.md`, `0002-embedded-storage-engine.md`, etc.).
- `docs/handoffs/`: One handoff note per completed phase (`phase-0-golden-vectors.md`, `phase-1-protocol.md`, etc.).
- `crates/ipab-*`: Each crate owns its public API, unit tests (`src/`), and crate-level integration tests (`tests/`).
- **No scratch files in `/tmp` or uncommitted clutter** in the repository root.

---

## 3. Crate Boundaries & Dependency DAG

Strict three-layer acyclic dependency graph:

```text
Layer 2 (Binary)    :                 ipab-kernel
                               /       |       |       \
Layer 1 (Subsystems):   ipab-store  ipab-trust  ipab-session
                               \       |       /
Layer 0 (Pure ABI)  :            ipab-protocol
```

### Mandatory Boundary Rules
1. **`ipab-protocol` (Layer 0):**
   - **Zero** I/O, filesystem, networking, `tokio`, database, crypto-signing, or OS process dependencies.
   - Depends only on pure serialization/parsing/identifier crates (`serde`, `serde_json`, `serde_with`, `cid`, `multihash`, `thiserror`, `uuid` or equivalent lightweight primitives).
   - Owns all ABI wire types, strict JSON parser/validator helpers, `ErrorCode` ↔ HTTP status mapping, `Detail`, `Failure`, `Path`/`Range`/`Cursor`/`U64`/`Cid`/`Bytes`/`Time` validators, and ABI constants/limits.
2. **Sibling Isolation in Layer 1 (`ipab-store`, `ipab-trust`, `ipab-session`):**
   - Each Layer 1 crate depends **only** on `ipab-protocol` (never on another Layer 1 crate).
   - **`ipab-trust` storage MUST be physically isolated** from `ipab-store` (separate directory, separate DB handle/file, separate ACL/transaction boundary, fail-closed on unreadable/corrupt DB; never affected by CAR import, GC, or HEAD rollback).
   - **`ipab-session` MUST NOT directly import `ipab-store` or `ipab-trust`.** Instead, `ipab-session` defines narrow async/sync traits (e.g., `ProgramSource` for closure pinning + read-only materialization, `LaunchAuthorizer` for serialized final trust verification, and `EventSink` for publishing `session.*` events) implemented and wired by `ipab-kernel`.
3. **`ipab-kernel` (Layer 2):**
   - Sole owner of the CLI entrypoint (`--state-dir`, root JWK path, Node runtime path), OS IPC hardening (UDS / Named Pipes, peer UID/SID verification, instance lock), Hyper HTTP/1.1 subset router, concurrency/backpressure pools, global 128 MiB block memory budget, unified `Cursor` publish sequence & SSE ring, and cross-subsystem coordination (specifically serializing `trust.install`/`trust.apply` against `session.start` final launch check).

---

## 4. Module Layout per Crate

Recommended internal structure so TDD authors and developers converge on the same module paths:

### `crates/ipab-protocol`
```text
src/
├── lib.rs            # Public re-exports & ABI version/limit constants
├── primitives.rs     # Empty, UInt, U64, Time, Id, Bytes, Cid (strict CIDv1 b32 sha2-256)
├── path.rs           # Path validation (NFC, UTF-8 byte limits, segments, bundle relative paths)
├── range.rs          # HTTP single-range parser & resolver (bytes=a-b, a-, -n; 400 vs 416)
├── cursor.rs         # Cursor (<boot>:<seq>), Head, Target, KernelInfo
├── json.rs           # Strict JSON deserializer (no duplicate keys, BOM, non-finite, unsafe int)
├── content.rs        # §4.2 wire types (Manifest, Node, Inspection, Page, Receipt, Availability, Change)
├── session.rs        # §5 wire types (Exit, State, Process, Snapshot, Payload, LogWindow, Down/Up)
├── events.rs         # §6 wire types (Topic/Session filter parser, SSE event payloads)
├── trust.rs          # §7 wire types (KeyId, Header, Member, Roster, Decision, Authority, Verdict, Evidence)
└── error.rs          # §8 ErrorCode, Detail, Failure, HTTP status mapping & Allow helper
```

### `crates/ipab-store`
```text
src/
├── lib.rs            # Store facade & public configuration
├── budget.rs         # Block memory budget semaphore/guard (128 MiB pool integration)
├── blockstore.rs     # Content-addressed raw/dag-pb block storage (<=2 MiB), integrity index, quota
├── unixfs/
│   ├── mod.rs
│   ├── proto.rs      # prost DAG-PB & UnixFS v1 proto2 definitions + canonical encoder/decoder
│   ├── file.rs       # 256 KiB chunking, 174-ary balanced tree, blocksizes Range reader
│   ├── dir.rs        # Flat Directory (UTF-8 sorted) & HAMTShard (256 KiB threshold, murmur3-x64-64)
│   └── validate.rs   # Import validation (closure, depth <=1024, no cycles, U64 overflow checks)
├── car.rs            # CARv1 streaming reader/writer (iroh-car framing + ABI single-root & closure checks)
├── bundle.rs         # .bundle.yaml (yaml-rust2 strict), normalizeBundleType, canonical DAG-CBOR TID
├── probe.rs          # content.probe (missing/partial/complete) with atomic protection registration
├── commit.rs         # Single-writer commit queue, prefix-tree merge, CAS, crash-safe HEAD switch
└── gc.rs             # §4.5 write-barrier generational GC, active pins, 1h staging, 15m old-HEAD grace
```

### `crates/ipab-trust`
```text
src/
├── lib.rs            # TrustEngine facade (inspect, install, evaluate, apply, list)
├── jwk.rs            # Ed25519 public JWK validation & RFC 7638 SHA-256 thumbprint (KeyId)
├── jws.rs            # Strict RFC 7515/8037 JWS Compact EdDSA verifier (raw ASCII signing input)
├── barrier.rs        # RFC 8785 JCS canonicalization & B(G, L) SHA-256 base64url digest
├── roster.rs         # Roster validation, (generation, epoch) monotonic/jump rules, expansion vs reset
├── decision.rs       # Decision validation, per-issuer monotonic counter, anti-replay rules
└── db.rs             # Physically isolated transactional trust DB (fail-closed, epoch namespaces)
```

### `crates/ipab-session`
```text
src/
├── lib.rs            # SessionManager facade & boundary traits (ProgramSource, LaunchAuthorizer, EventSink)
├── table.rs          # In-memory active table (max 128) & exit tombstones (max 256, 60s TTL)
├── materialize.rs    # Safe read-only runtime dir materialization (anti-symlink/collision/reserved names)
├── process.rs        # Unix process groups; Windows suspended creation & Job Object (§9)
├── envelope.rs       # NDJSON stdin/stdout framing (<=128 KiB), waiter limits (32/sess, 256 global), OOO replies
└── log_ring.rs       # 256 KiB binary stderr ring buffer (absolute U64 offsets, <=16 KiB slices)
```

### `crates/ipab-kernel`
```text
src/
├── main.rs           # CLI parsing (clap), tracing init, graceful shutdown
├── config.rs         # --state-dir canonicalization, stateHash, root JWK & Node runtime resolution
├── ipc.rs            # Endpoint derivation, instance lock, UDS peer UID & Named Pipe DACL/SID checks
├── http/
│   ├── mod.rs        # Direct Hyper 1.x HTTP/1.1 subset server (strict framing/header/size limits)
│   ├── router.rs     # 19 control routes + /v1/content/file + /v1/content/car + /v1/events
│   └── sse.rs        # SSE formatter, Last-Event-ID replay, 409 gap, 15s checkpoint, slow-sub drop
├── scheduler.rs      # Per-class concurrency budgets (32/64/32/16/32 + dedicated ping slot), timeouts
├── events.rs         # Unified authoritative publish sequence (Cursor) & bounded event ring (32 MiB/32768/120s)
└── runtime.rs        # Subsystem wiring (Store + Trust + Session + Trust↔Launch serialization lock)
```

---

## 5. Golden Vectors Layout & Schema Contract

All cross-language deterministic vectors live in `spec/golden-vectors/` as UTF-8, LF-terminated, 2-space-indented JSON files:

| File | Spec Scope | Required Coverage |
|---|---|---|
| `spec/golden-vectors/unixfs-v1.json` | `§4.1` | Empty file, 1-byte file (distinct from raw block), exact 256 KiB boundary, 256 KiB + 1 byte, 174-chunk vs 175-chunk balanced multi-level tree, flat directory (UTF-8 sort), flat vs HAMTShard 256 KiB threshold crossover (both sides), single-range `blocksizes` slices. |
| `spec/golden-vectors/bundle-tid.json` | `§4.1` | Valid/invalid `.bundle.yaml` normalization (including `version: 0`, omitted `description`/`preview`, illegal path chars, case-collision with `.bundle.yaml`/`.bundle-ignore`); `normalizeBundleType` + canonical DAG-CBOR bytes + `TID` for `{contentType:"application/json"}` (`bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`), missing `schema` vs `schema: true` vs `schema: false` vs Draft 2020-12 object schema, key-order/comment invariance. |
| `spec/golden-vectors/trust-jws.json` | `§7` | Ed25519 JWK → RFC 7638 `KeyId` thumbprints; signed `Roster` vectors (`(1,1)` initial, `(2,1)` pure expansion, `(3,1)` jump, `(4,4)` contraction, invalid non-canonical/extra-header/wrong-alg JWS); signed `Decision` vectors (`approve`/`revoke`, global vs targeted); RFC 8785 JCS `B(G, L)` inputs, canonical JCS UTF-8 strings, and 32-byte base64url digests (including UTF-16 key ordering edge cases). |

### JSON Schema Conventions
Every vector file MUST use a uniform top-level envelope:
```json
{
  "schemaVersion": 1,
  "specVersion": "1.0.0",
  "suite": "<unixfs-v1 | bundle-tid | trust-jws>",
  "generatedBy": "<tool/script name and version>",
  "vectors": [
    {
      "id": "<unique-kebab-case-id>",
      "description": "<concise normative scenario>",
      "input": { "...": "deterministic JSON or hex/base64url encoded bytes" },
      "expected": { "...": "exact CID / hex / base64url / errorCode" }
    }
  ]
}
```
- Binary payloads are encoded as lowercase `hex` (for raw block/CBOR bytes) or unpadded `base64url` (for ABI `Bytes` / JWS segments), explicitly named via field suffix (`*Hex`, `*Base64Url`).
- Negative vectors specify `"expected": { "valid": false, "errorCode": "<spec §8 ErrorCode>" }`.

### Cross-Check Script Convention
- Cross-language verification against the sibling TypeScript reference (`../ipab/packages/bundle`) is performed via a deterministic script in `scripts/verify-golden-vectors.*` (or Node script invoked during Phase 0) that:
  1. Verifies every `bundle-tid.json` vector against `../ipab/packages/bundle` (`normalizeBundleType`, `encodeSchema`, manifest parser).
  2. Fails non-zero on any byte or CID mismatch.
- Rust crates consume `spec/golden-vectors/*.json` directly via `tests/golden_vectors.rs` integration tests in `ipab-store` and `ipab-trust`.

---

## 6. TDD & Verification Workflow

### Test-First Discipline (Red → Green → Refactor)
1. **Red:** Before implementing a module or feature, write failing unit/integration tests encoding the normative requirements from `spec/kernel-abi-1.0.md` and `spec/golden-vectors/`.
2. **Green:** Implement the minimal, clean, spec-compliant code to pass all tests.
3. **Refactor:** Tighten types, remove duplication, verify zero `unsafe` leaks (except audited OS FFI in `ipab-session`/`ipab-kernel`), and confirm all gates remain green.

### Where Tests Live
| Test Tier | Location | Purpose |
|---|---|---|
| **Unit tests** | `crates/<crate>/src/**/*.rs` (`#[cfg(test)]`) | Fast, isolated invariants, edge cases, boundary rejection, error code mapping. |
| **Golden-vector tests** | `crates/ipab-store/tests/golden_vectors.rs`, `crates/ipab-trust/tests/golden_vectors.rs` | Byte-for-byte verification against `spec/golden-vectors/*.json`. |
| **Crate integration tests** | `crates/<crate>/tests/*.rs` | Multi-module flows: GC write-barrier stress, crash recovery, out-of-order trust delivery enumeration, process-tree cleanup. |
| **Black-box conformance** | `conformance/` | Spawns real `ipab-kernel` binary over UDS/Named Pipe; covers all 7 acceptance suites in `spec/kernel-abi-1.0.md §9`. |

### Required Local & CI Quality Gates
Every phase and PR MUST pass these Rust gates in order. Build the daemon explicitly so black-box tests never rely on a stale or absent binary:
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p ipab-kernel
cargo test --workspace
```
- **MSRV gate:** CI additionally runs `cargo check --workspace --all-targets` on Ubuntu with Rust 1.85.0.

---

## 7. Cross-Agent Handoff & Documentation Protocol

1. **Phase Handoff Notes (`docs/handoffs/phase-N-<topic>.md`):**
   - Every completed phase (Phase 0 through Phase 7) produces a concise handoff note recording:
     - Scope completed & files touched;
     - Verification evidence (exact commands run and test counts);
     - Any deviations, edge cases, or follow-up items for the next phase.
2. **Architecture Decision Records (`docs/adr/NNNN-<topic>.md`):**
   - Any cross-cutting decision (MSRV bump, DB engine choice, dependency policy exception, ABI interpretation) is recorded as a short ADR (Context → Decision → Consequences → Status) before code depends on it.
3. **Commit Convention:**
   - Every completed milestone is committed with Conventional Commits (`docs(arch): ...`, `test(vectors): ...`, `feat(protocol): ...`, `feat(store): ...`, `ci: ...`).
   - Do not mix unrelated phase changes in a single commit.

---

## 8. Owner Decisions

| ADR | Status | Outcome |
|---|---|---|
| [0001 — MSRV policy](../adr/0001-msrv-policy.md) | Approved | Rust 1.85 minimum, edition 2021. Phase 1 is unblocked. |
| [0002 — Embedded storage engine](../adr/0002-embedded-storage-engine.md) | Accepted (2026-12-19) | `rusqlite` with bundled SQLite, WAL and `synchronous=FULL`; physically isolated content metadata and trust databases. |
| [0003 — CI MSRV gate](../adr/0003-ci-msrv-gate.md) | Approved | Pin the Ubuntu workspace check to 1.85.0 alongside the three-platform stable matrix. |

The [owner sign-offs](../decisions-for-owner-review.md) confirm the Phase 1–2 boundary rulings and establish the following 0.3.0 requirements.

## 9. Phase 6.5 — 0.3.0 Cross-Platform & Ops Hardening

- **Windows process containment:** In `crates/ipab-session/src/process.rs`, create the child with `CREATE_SUSPENDED`, assign it to a non-breakaway Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, then call `ResumeThread`. Never run child code before assignment. On assignment or resume failure, terminate and reap the child and close handles; never retry unsupervised.
- **Native conformance:** `conformance/` must run the same seven ABI §9 suites against the real daemon over Unix Domain Sockets or a native Windows Named Pipe HTTP/1.1 adapter supporting streaming SSE. On `windows-latest`, require executed tests in **each** suite; skipped or zero-test suites fail the gate.
- **Cold root:** `--trust-root <path>` selects a read-only Owner Root Ed25519 **public** JWK outside content state (`0400` or restricted user ACL). Only explicit first-time initialization may create the isolated trust DB with a provisioned root. Normal startup must open existing state without creation. Missing, unreadable or corrupt root or DB blocks launches with recovery guidance; never generate a root or substitute an empty DB. Rotate offline by explicit operator replacement paired with a new signed `Roster` epoch; block launches until the pair is validated.
- **Node.js ≥22 (22 LTS baseline):** Resolve `--node-bin` → `IPAB_NODE_BIN` → managed install path → `node` on `PATH`. An explicit override is binding. Before launching a JS/TS session, verify the selected executable and its reported major version (≥22). If absent, unusable or unsupported, refuse launch and explain how to install or select a supported runtime. Never silently download or run a replacement.

## 10. Phase 7 — Binary Distribution & TypeScript Client

- **Workspace:** Use npm workspaces for `packages/kernel` and `packages/kernel-client`, `npm ci`, strict `tsc` and Node's native test runner (`node --test`). Package the six platform directories independently so incompatible OS/CPU manifests are not mandatory workspace installs. No `postinstall` scripts.
- **Launcher:** `@ipab/kernel` pins all six `@ipab/kernel-*` packages in §2 as exact, same-version `optionalDependencies`. Each ships one native binary and a minimal manifest with `os`, `cpu` and, on GNU Linux, `libc: ["glibc"]`. The thin JS CLI resolves only the matching installed binary, forwards arguments, stdio and exit status, and reports unsupported hosts or missing optional packages without downloading or compiling.
- **SDK:** `@ipab/kernel-client` is a pure TypeScript client for the frozen `spec/kernel-abi-1.0.md`. Use `node:http` with `socketPath` over UDS or Named Pipes, optionally starting the daemon via the launcher. Match `crates/ipab-kernel/src/ipc.rs` byte-for-byte for canonical paths, §1 `stateHash`, platform directory selection and UID/SID-derived names. Verify parity against Rust on each OS. Expose all 19 typed control methods, backpressured file and CARv1 uploads/downloads, file `Range` (`206`/`416`), and typed ABI §8 error envelopes. Resume SSE with `Last-Event-ID` including safe `events.checkpoint` watermarks; surface replay gaps (`409`) for resynchronization.
- **CI:** `.github/workflows/ci.yml` sets up Node.js 22 on `ubuntu-latest`, `macos-latest` and `windows-latest`, runs §6 including `cargo build -p ipab-kernel` before `cargo test --workspace`, and requires `@ipab/kernel-client` build and test jobs against native daemons. Retain the pinned Rust 1.85.0 gate.
- **Release:** On version tags, `.github/workflows/publish-npm.yaml` builds and smoke-tests all six §2 targets in a native OS/architecture matrix. Publish the binaries and `SHA256SUMS` to GitHub Releases. Publish the six binary packages first, then `@ipab/kernel` and `@ipab/kernel-client` at the same version, using npm OIDC trusted publishing with provenance attestations for every package. macOS notarization and Windows Authenticode are deferred beyond 0.3.0.
