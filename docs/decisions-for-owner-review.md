# Owner morning review — IPAB Kernel

| Item | Decision | Why it matters |
|---|---|---|
| [ADR-0002](adr/0002-embedded-storage-engine.md) · **Approved (2026-12-19)** | Select `rusqlite` with bundled SQLite, WAL and `synchronous=FULL` for content metadata and trust. Use physically separate databases, directories, ACLs, connections and transactions. | Transactional indexes simplify GC and issuer pagination. Content rollback must never restore trust. Unreliable trust storage blocks launches; WAL does not make external content files durable. |
| [Phase 1 · P06–P09](test-plans/phase-1-ipab-protocol.md#2-strict-json--primitive-value-validation-matrix) | `UInt` checks the exact numeric value; `1.0` and `1e0` are integral. `U64` requires canonical decimal strings. | Avoid rejecting equivalent JSON numbers or accepting unsafe integers through rounding. |
| Phase 1 · P18, V08 | Cursor boot is a UUID, not the narrower UUIDv4 `Id`. Malformed syntax is 400; valid but unavailable replay positions are 409. | ABI §3 distinguishes the types. Only the event service knows boot and retention state. |
| Phase 1 · P19–P20 | HTTP Range positions are decimal, not wire `U64`. Clip excessive ends and suffixes; an out-of-bounds start is 416, malformed or reversed ranges are 400. | A large position alone does not invalidate HTTP syntax or justify overflow. |
| Phase 1 · T01–T11 | Check credential shape and preserve the original compact JWS. Phase 3 alone verifies signatures, membership and authority. | Valid syntax is not evidence of trust. |
| [Phase 2 · block durability](test-plans/phase-2-ipab-store.md#crashrecovery-acceptance-scenarios) | Approved (2026-12-19): external immutable blocks with versioned storage identities and platform-specific durability of bytes and final directory entries before HEAD publication. | Metadata durability alone cannot prevent missing blocks after a crash. Delayed GC must not delete a reinserted copy of the same CID. |

**Owner checkpoint (Signed off on 2026-12-19):** Formal owner approval has been granted for [ADR-0002](adr/0002-embedded-storage-engine.md) (`Accepted`) and all five Phase 1–2 autonomous boundary decisions above.

## Morning Review Summary (Phases 0–6 Complete)

**2026-12-19:** Phases 0–6 are complete as **local implementation milestones**
and verified on **macOS arm64**. All four quality gates are green:
`cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo build -p ipab-kernel && cargo test --workspace`, and
`cargo +1.85.0 check --workspace --all-targets`.
Workspace: **319 passed, 0 failed, 1 ignored**; seven black-box conformance
test files: **22 passed**, with the opt-in 10 GiB test not run.
**EVT-06 now PASS**: checkpoint safe-watermark IDs do not advance sequence.
This is local acceptance, not full cross-platform ABI certification; see
[Phase 6 QA limits](handoffs/phase-6-conformance.md#honest-acceptance-limits-and-next-steps).

Original questions before **Phase 7 (Binary Distribution & TypeScript Client)**,
resolved by the owner sign-offs below:

1. **Formal ADR-0002 sign-off:** approve `rusqlite` bundled SQLite with WAL
   and a physically isolated trust database. Delegated architectural selection
   and passing tests do not constitute the owner's signature.
2. **Phase 7 scope and repository boundary:** choose npm package names/org
   for optional-dependency platform binaries, release workflow and signing
   policy, and whether the TypeScript client lives here or in `../ipab`.
3. **Cross-platform CI run:** authorize pushing `main` or opening/pushing a
   PR to trigger native `ubuntu-latest` / `macos-latest` / `windows-latest`
   and pinned Rust `1.85.0` CI jobs. First add an explicit daemon build before
   workspace tests. Linux/Windows native evidence remains pending; current
   conformance tests are Unix-only, so Windows needs a native adapter, not
   merely a green zero-test result. Decide whether full Windows 0.3.0 parity
   requires suspended-launch Job Object hardening.
4. **Trust root provisioning and Node runtime policy:** decide how production
   installations provision/rotate the owner public trust root, select and
   verify a supported Node runtime, and handle missing runtime/trust recovery
   without weakening fail-closed launches.

Full normative stress/GC, cross-language and remaining scenario evidence
remain explicit follow-up work; Phase 7 decisions do not waive them.

---

## Owner Sign-Off Decisions (Pre-Phase 7 Interview — 2026-12-19)

All four pre-Phase 7 product & architecture topics have been reviewed and formally approved by the Product Owner on **2026-12-19**. Phase 7 is cleared to proceed under the following signed-off decisions:

| # | Topic | Final Decision | Sign-off Status |
|---|---|---|---|
| **1** | **ADR-0002 Embedded Storage Engine** | Formally approve `rusqlite` (bundled SQLite + WAL + `synchronous=FULL`) with physically isolated Content metadata DB and Trust DB (separate directories, ACLs, connections, transactions, and WAL sidecars). [ADR-0002](adr/0002-embedded-storage-engine.md) updated to `Accepted`. | **Approved** (2026-12-19) |
| **2** | **Phase 1–2 Autonomous Protocol & Durability Rulings** | Confirm all 5 boundary rulings recorded in the table above: exact integral `UInt` / canonical decimal string `U64`; general UUID for `Cursor.boot` with `400` (syntax) vs `409` (unavailable position) layering; RFC 9110 decimal HTTP `Range` clipping (`416` vs `400`); Phase 1 syntax-only / Phase 3 signature & trust verification split; Phase 2 external immutable blocks with versioned storage IDs and platform durability before HEAD switch. | **Approved** (2026-12-19) |
| **3** | **Phase 7 npm Org & Package Naming** | Use the `@ipab/*` scope with zero `postinstall` scripts: meta/launcher package `@ipab/kernel`, 6 platform optional-dependency binary packages (`@ipab/kernel-darwin-arm64`, `@ipab/kernel-darwin-x64`, `@ipab/kernel-linux-x64-gnu`, `@ipab/kernel-linux-arm64-gnu`, `@ipab/kernel-win32-x64-msvc`, `@ipab/kernel-win32-arm64-msvc`), and TypeScript client `@ipab/kernel-client`. | **Approved** (2026-12-19) |
| **4** | **Release & Signing Policy (0.3.0)** | Publish via GitHub Releases (with `SHA256SUMS`) + npm `optionalDependencies` with npm OIDC provenance attestations. Native OS code signing (macOS Apple Notarization / Windows Authenticode) is deferred beyond 0.3.0. | **Approved** (2026-12-19) |
| **5** | **TypeScript Client Ownership** | Host `@ipab/kernel-client` inside this repository (`ipab-kernel`, e.g., `packages/kernel-client/`) so it ships lockstep with `kernel-abi-1.0.md`, the compiled kernel binaries, and conformance CI. | **Approved** (2026-12-19) |
| **6** | **Windows 0.3.0 Parity Standard** | Full Windows parity is **required for 0.3.0**: complete suspended-launch (`CREATE_SUSPENDED`) + `KILL_ON_JOB_CLOSE` Job Object process-tree isolation and implement a native Windows Named Pipe black-box conformance adapter (no green zero-test pass). | **Approved** (2026-12-19) |
| **7** | **Cross-Platform GitHub Actions CI Trigger** | **Authorized immediately**: add the explicit `cargo build -p ipab-kernel` step before workspace tests, then push branch / open PR to execute native `ubuntu-latest`, `macos-latest`, `windows-latest`, and pinned Rust `1.85.0` CI jobs. | **Approved** (2026-12-19) |
| **8** | **Trust Cold-Root Provisioning & Rotation** | Provision Owner Root Ed25519 public JWK via a read-only external config file (e.g., `--trust-root <path>` or read-only file outside content state, restricted user ACL / `0400`). Strictly distinguish explicit first-time initialization from missing/corrupt state; rotation is performed via explicit offline/ops replacement paired with a new `Roster` epoch. Missing, unreadable, or corrupt trust root/DB strictly fails closed with clear remediation guidance (never auto-generates or falls back to an empty DB). | **Approved** (2026-12-19) |
| **9** | **Local Node Runtime Version & Discovery Policy** | Require **Node.js >= 22 LTS** for JS/TS App sessions. Use a deterministic discovery order: explicit override (`--node-bin` / `IPAB_NODE_BIN`) -> managed install path -> `node` on `PATH`, validating executability and version before session launch. Missing or unsupported runtimes fail closed with clear installation guidance (never silently download/execute a runtime). | **Approved** (2026-12-19) |
| **10** | **Release Version Terminology (`0.3.0`) & `trust.changed` SSE Event** | Adopt **`0.3.0`** (instead of `1.0.0`) as the release version where the new IPAB Kernel is officially enabled. Before public release, add a minimal `trust.changed` SSE event (`data: { revision: U64, epoch: U64, generation: U64 }`, emitted once after durable `trust.install`/`trust.apply` mutations inside the existing launch-authorization serialization section; no signatures/CIDs/decisions broadcast) so the L1 host daemon can perform near-real-time revocation enforcement alongside periodic reconciliation. | **Approved** (2026-12-20) |
