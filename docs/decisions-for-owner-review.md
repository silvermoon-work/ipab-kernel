# Owner morning review — IPAB Kernel

| Item | Decision | Why it matters |
|---|---|---|
| [ADR-0002](adr/0002-embedded-storage-engine.md) · owner delegated the recommendation to the Architect | Select `rusqlite` with bundled SQLite, WAL and `synchronous=FULL` for content metadata and trust. Use physically separate databases, directories, ACLs, connections and transactions. | Transactional indexes simplify GC and issuer pagination. Content rollback must never restore trust. Unreliable trust storage blocks launches; WAL does not make external content files durable. |
| [Phase 1 · P06–P09](test-plans/phase-1-ipab-protocol.md#2-strict-json--primitive-value-validation-matrix) | `UInt` checks the exact numeric value; `1.0` and `1e0` are integral. `U64` requires canonical decimal strings. | Avoid rejecting equivalent JSON numbers or accepting unsafe integers through rounding. |
| Phase 1 · P18, V08 | Cursor boot is a UUID, not the narrower UUIDv4 `Id`. Malformed syntax is 400; valid but unavailable replay positions are 409. | ABI §3 distinguishes the types. Only the event service knows boot and retention state. |
| Phase 1 · P19–P20 | HTTP Range positions are decimal, not wire `U64`. Clip excessive ends and suffixes; an out-of-bounds start is 416, malformed or reversed ranges are 400. | A large position alone does not invalidate HTTP syntax or justify overflow. |
| Phase 1 · T01–T11 | Check credential shape and preserve the original compact JWS. Phase 3 alone verifies signatures, membership and authority. | Valid syntax is not evidence of trust. |
| [Phase 2 · block durability](test-plans/phase-2-ipab-store.md#crashrecovery-acceptance-scenarios) | Pending owner review: confirm external immutable blocks with versioned storage identities and platform-specific durability of bytes and final directory entries before HEAD publication. | Metadata durability alone cannot prevent missing blocks after a crash. Delayed GC must not delete a reinserted copy of the same CID. |

**Owner checkpoint:** The [engineering plan §8](architecture/engineering-plan.md#8-owner-decisions) and ADR-0002 still list formal approval as pending before storage implementation. The delegated selection above is not an owner signature. Phase 1 is **approved for TDD** independently of storage.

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

Items ready for owner decision before **Phase 7 (Binary Distribution &
TypeScript Client)**:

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
   merely a green zero-test result. Decide whether full Windows v1.0 parity
   requires suspended-launch Job Object hardening.
4. **Trust root provisioning and Node runtime policy:** decide how production
   installations provision/rotate the owner public trust root, select and
   verify a supported Node runtime, and handle missing runtime/trust recovery
   without weakening fail-closed launches.

Full normative stress/GC, cross-language and remaining scenario evidence
remain explicit follow-up work; Phase 7 decisions do not waive them.
