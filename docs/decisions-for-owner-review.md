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
