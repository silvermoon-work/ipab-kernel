# Phase 3 Test Plan — `ipab-trust`

**Status:** **APPROVED FOR TDD** — Chief Architect review complete.
**Author:** QA / Test Lead (`gpt-6.1-sol`).
**Purpose:** Define what must be demonstrated, not implementation or test construction.

## Authority and review gates

The frozen [ABI §§7–9](../../spec/kernel-abi-1.0.md) is normative, followed by
[HANDOFF Phase 3](../../HANDOFF.md) and the
[engineering plan](../architecture/engineering-plan.md). Supporting evidence:
[ADR-0002](../adr/0002-embedded-storage-engine.md),
[Phase 0 handoff](../handoffs/phase-0-golden-vectors.md), and locked
[trust-jws.json](../../spec/golden-vectors/trust-jws.json).

- **Generation versus epoch:** Pure expansion **increments generation and preserves epoch**, not generation. Removal, replacement or rebinding increments generation and sets epoch to the new generation. Decisions sign epoch, never current generation. Jump acceptance follows ABI §7.1.
- ADR-0002 remains an architect recommendation pending owner approval. This plan specifies engine-independent isolation and durability; approval does not approve a database engine, production implementation, fixture regeneration or spec changes.
- Every matrix row and all 32 golden-vector IDs require acceptance evidence. Boundary groups include valid controls, exact limits and immediately invalid neighbors.
- Where §8 names a category but not a specific edge case, the classifications below are Phase 3 test expectations, not new wire rules. Record cross-cutting ABI interpretations per engineering-plan §7 before implementation depends on them.

## 1. Scope & Out-of-Scope

| Owner / boundary | Required Phase 3 coverage | Out-of-scope / later confirmation |
|---|---|---|
| `ipab-trust` | Read-only configured cold public root; strict JWK/thumbprints/JWS; roster and decision lifecycles; causal barriers; inspect/install/apply/evaluate/list; isolated durable state and fail-closed behavior | No signing service, private-key custody, UI, online root replacement, network fetch or sync transport |
| `ipab-protocol` | Correct use of closed wire types, explicit nulls, identifiers, canonical U64 strings, errors and status mapping at trust boundaries | Exhaustive general-purpose JSON/primitive tests remain Phase 1; trust-specific signed credential validation is required here |
| `ipab-store` | No sibling dependency or shared trust/content directory, database, handle or transaction boundary; content cannot grant, revoke, retain or roll back trust | Content encoding, CAR mechanics, GC and HEAD implementation remain Phase 2 |
| `ipab-kernel` / `ipab-session` | Trust provides coherent authorization outcomes and serialized mutation boundaries needed by final launch authorization | Actual HTTP responses, launch-lock wiring, IPC, SSE and real process behavior require later integrated acceptance; do not claim these pass from crate tests |

The trust chain is exclusively **configured cold root → current roster hot key → current-epoch decision**. Caller-supplied keys and content are not authorities.
Trust may be established for a CID whose content is absent; trust does not keep that content alive.
Each workbench has independent root configuration and trust state.

## 2. JWK, RFC 7638 Thumbprint & JWS Compact Verification Matrix

### Cryptographic and credential boundaries

| ID | What to test | Required outcome |
|---|---|---|
| C-1 Public JWK profile | Exactly `kty:"OKP"`, `crv:"Ed25519"`, `x`; missing/extra fields, other types/curves, wrong field types, embedded private `d` or metadata | Only the closed public profile is accepted. `x` decodes to exactly 32 bytes; 31/33-byte values fail. No private-key loading or retention |
| C-2 Thumbprint identity | All four key fixtures; input property-order variations; changing public-key bytes | RFC 7638 SHA-256 over UTF-8 `{"crv":"Ed25519","kty":"OKP","x":"…"}` with the actual canonical `x` yields the exact unpadded base64url KeyId. Equivalent accepted JWKs have identical fingerprints; changing the key changes identity. Fingerprints are 32-byte digests, not fixture names or raw public keys |
| C-3 Canonical base64url | All three JWS segments, JWK `x`, KeyId and approval barrier; padding, standard-base64 alphabet, whitespace, invalid characters/lengths and nonzero unused final bits | Reject noncanonical encodings even when decoded bytes equal a valid value. KeyIds and barriers represent exactly 32 bytes; signatures exactly 64 bytes |
| C-4 Compact envelope and size | Exactly three nonempty segments and two ASCII dots; missing/extra segments, detached payload, surrounding whitespace, invalid segment decoding; total signed string at 64 KiB and above | Only JWS Compact is accepted. Oversized signed credentials receive `protocol.tooLarge` (413); malformed credential structure receives `trust.invalidCredential` (422) |
| C-5 Closed protected header | Exact `alg:"EdDSA"`, `kid`, `typ` (`ipab-roster-v1+jws` for install, `ipab-decision-v1+jws` for apply); swapped types, wrong casing, absent fields, `none`, other algorithms, extra `cty`/`crit`/`b64`, embedded `jwk`, `jku`/`x5u` or certificate/key fields | Reject extra headers and algorithm negotiation, including correctly signed disallowed headers. Never fetch a URL, use an embedded key or fall back to another algorithm |
| C-6 Strict signed JSON | Header and payload UTF-8; duplicate keys including escaped equivalents, BOM, invalid Unicode, non-object values, unknown fields, missing fields, invalid number forms | Signed JSON obeys ABI closed types and strict parsing. A valid signature cannot make malformed structure acceptable; rejection leaves state unchanged |
| C-7 Original signing input | Correct signatures over accepted JSON with different property orders, whitespace or equivalent string escaping; byte mutation after signing; verification against a reserialized equivalent rather than the original segments | Verify the exact original ASCII `headerSegment.payloadSegment`. Valid original-byte signatures pass without JSON reordering; altered bytes without a new signature fail. JWS JSON need not itself be JCS |
| C-8 Signature and chain | Wrong root/hot key, wrong `kid` or root, altered payload/signature, valid signature by an absent/retired issuer; malformed Ed25519 key/signature encodings and cryptographically invalid signatures | Correct-length invalid signatures or invalid signing authority yield `trust.invalidSignature` (403); malformed profile/encoding yields `trust.invalidCredential` (422). No alternate-key fallback or acceptance of cryptographically invalid signatures |
| C-9 Credential payload profile | Roster and decision-specific fields; canonical CID/UUID/U64; numeric rather than string counters; zero counter; absent/short/long approval barrier; revoke carrying an approval-only field; decision carrying generation | Exact ABI profile only. Positive counters are canonical decimal strings through U64 maximum; overflow, negative values and leading zeroes fail. Approve requires a 32-byte barrier; revoke has none |

Outer request-field errors use `protocol.invalidRequest` (400); signed
credential structure uses `trust.invalidCredential` (422). Test independently
invalid conditions rather than inventing precedence for multiply invalid input.
Vary roster `kid` and payload `root` independently: both must match the
configured thumbprint. A decision requires that same `root` but a current
hot-key `kid`; even a genuine cold-root signature cannot authorize a decision.
For `trust.generationConflict` and `trust.epochConflict`, require §8
`detail` with `kind:"authority"` and the **current local** generation and
epoch, not the proposed values. `trust.counterConflict` has `detail:null`.
Error messages must not expose host paths, key material or original payloads.

### Locked golden coverage — all 32 vectors

Verify `suite:"trust-jws"`, `schemaVersion:1`, `specVersion:"1.0.0"`,
unique IDs and complete coverage: **4 keys,
11 rosters, 11 decisions, 5 barriers and 1 JCS-only vector**. Compare every
supplied expected field, including `valid`, `changed`, `errorCode`, public JWK,
KeyId, exact JCS text and digest. Use each original signed string unchanged.

Each roster scenario starts from the configured `key-root` and only its stated
`previousRosterId`; each decision scenario uses its stated `rosterId` and only
the listed `priorDecisionIds` in order, **not transitive prerequisites**.
Scenarios are independent, not one evolving roster chain.

| Vector ID(s) | Required comparison / interpretation |
|---|---|
| `key-root`, `key-a`, `key-b`, `key-c` | Exact Ed25519 public JWK and RFC 7638 thumbprint; seeds are public test fixtures only, never production key material |
| `roster-initial`, `roster-expansion`, `roster-jump` | Valid initial `(1,1)`, expansion `(2,1)` and direct jump `(3,1)` |
| `roster-contraction`, `roster-rekey` | Valid removal `(4,4)` and key replacement `(3,3)` |
| `roster-same-generation` | `trust.generationConflict` |
| `roster-lost-member` | `trust.epochConflict` for removal without epoch reset |
| `roster-extra-header`, `roster-wrong-alg`, `roster-noncanonical` | `trust.invalidCredential`, including noncanonical signature bits that preserve decoded signature bytes |
| `roster-tampered` | `trust.invalidSignature` after post-signing payload mutation |
| `decision-approve`, `decision-revoke`, `decision-target-revoke`, `decision-target-approve`, `decision-fresh` | Valid, changed decisions for global approval/revocation, targeted revocation/reapproval and fresh global approval |
| `decision-stale`, `decision-replay` | Valid successful no-ops, `changed:false`, even where an approval's prerequisite revocations are not installed |
| `decision-conflict` | `trust.counterConflict` for the same action/scope/issuer/counter with different content |
| `decision-zero`, `decision-epoch`, `decision-unknown` | Respectively `trust.invalidCredential`, `trust.epochConflict`, `trust.invalidSignature` |
| `barrier-empty`, `barrier-global`, `barrier-target`, `barrier-both`, `barrier-multiple` | Exact JCS and SHA-256 digest for empty/global/targeted/combined/multiple-issuer lists, including U64 maximum |
| `jcs-utf16` | Exact recursive UTF-16 property ordering, escaping, preserved Unicode spelling and digest; JCS-only, not permission for Unicode issuer IDs |

## 3. Offline Root & Device Roster Lifecycle Matrix

| ID | What to test | Required outcome |
|---|---|---|
| R-1 Initial inspect and root | Explicit fresh initialization with valid read-only public root; inspect before any roster; attempted online root change via credentials | Inspect reports configured root, generation `"0"`, epoch `"0"`, roster `null`. No initial approval; credentials cannot replace configured root |
| R-2 Roster membership profile | Empty, 1, 128 and 129 members; ASCII device-ID ordering; duplicate IDs, duplicate keys, root key as member; complete roster versus partial edit | Accept valid complete rosters up to 128 members, including empty membership. Reject unsorted/duplicate/invalid members as `trust.invalidCredential`; over-limit membership as `protocol.tooLarge`. Root is never a hot member |
| R-3 Version domain and first receive | `1 ≤ epoch ≤ generation`; zero, reversed, noncanonical or overflowing values; initial `(1,1)` and first receipt of a later complete signed roster | Invalid domains fail credential validation. First installation treats local versions as zero and applies jump rules; it does not require replay of `(1,1)` |
| R-4 Replay and rollback | Same-generation identical payload replay; same generation different payload; lower generation after higher install, including after restart and at U64 maximum | Identical payload is idempotent with no revision change. Differing same-generation or lower generation receives `trust.generationConflict` (409); current authority is unchanged. Same-generation divergence raises a diagnostic alert without secrets; no version wraparound |
| R-5 Expansion preservation | `(1,1) → (2,1) → (3,1)` and `(1,1) → (3,1)`; add members while retaining every old device/key pair | Generation advances, epoch stays fixed. All 30 existing approvals and all revocations required by ABI §9.6 survive byte-for-byte; barriers stay unchanged. New members inherit global approvals, not approvals targeted to another device |
| R-6 Same-epoch substitution attacks | Removal, rekey, rebind, key swap, removal plus larger expansion; unchanged device ID or increased final count masking replacement | Pairwise preservation is mandatory, not headcount or ID-only comparison. Same-epoch loss/replacement receives `trust.epochConflict` (409), with no partial install |
| R-7 Epoch transition and jumps | Higher generation and changed epoch, including removal/rekey/rebinding, or a jump whose final pairs still contain every old pair; from `(3,1)` compare `(5,4)` with `(5,3)` and `(5,2)` | Require `local generation < new epoch ≤ new generation`. Accept `(5,4)` and close all old evidence atomically even if final membership looks like expansion. Reject `(5,3)` and `(5,2)` with `trust.epochConflict` (409). Intrinsically malformed `epoch > generation` is R-3 `trust.invalidCredential` (422), not a local transition conflict |
| R-8 Maximum-counter removal | Existing approvals/revocations including a removed key at U64 maximum; `(3,1) → (4,4) → (5,4)` versus direct `(3,1) → (5,4)` | Both paths reject old-epoch decisions, reveal no old approval or revocation watermarks, and allow valid new hot-key decisions starting at 1. Expansion after reset preserves only current-epoch evidence |
| R-9 Current membership | Removed issuer, removed target, unknown target, no roster and local device absent from roster | No trust for a target outside current membership; decisions require both current issuer and applicable target membership. Unknown issuer fails `trust.invalidSignature`; stale epoch fails `trust.epochConflict`. Early new-member decisions are rejected, not cached; resubmission after roster installation is required |
| R-10 Authority snapshots | Inspect after install/replay/rejected install; reads racing expansion/reset; root and exact signed roster returned together with versions | Successful install returns the same authority as an immediate uncontended inspect. Every result describes one coherent authority; no mixed roster/epoch. Replays and failures preserve state; only durable installation becomes visible |
| R-11 Revoker removal | A approves, B revokes, then B is removed. Compare replicas receiving B's revoke before versus after the reset | Neither replica revives A's approval. Late old evidence is rejected; both require fresh current-epoch approval even though A remains a member |

The cold signer must not fork rosters, reuse logical versions or re-register
a compromised private key's public key. Receiver acceptance verifies the
current complete roster and local jump conditions; it does not invent a
retired-key history or whole-machine rollback detector. For Phase 3, a valid
current issuer signing for a nonmember target fails `apply` as
`trust.invalidCredential` (422): the subject is invalid, not the signer.
An `evaluate` query for that device instead returns `trusted:false`.

## 4. Per-Device Decision, Causal Revocation Barrier `B(G,L)` & Evaluation Matrix

| ID | What to test | Required outcome |
|---|---|---|
| D-1 Apply authority and scope | Global `deviceId:null` versus exact member target; correct root, epoch, CID, issuer and type; absent program content | Apply verifies current authority independently of content availability. Bare trust booleans or unsigned decisions cannot mutate state. Evidence is isolated by epoch, CID, exact scope, issuer and action |
| D-2 Highest counter per action | Increasing/lower/equal counters; identical payload replay versus conflicting content; approve and revoke sharing an issuer/scope; concurrent competing updates | Keep only the highest original signed record for each action in its exact scope. Lower or identical replay returns `changed:false`; equal-counter different content returns `trust.counterConflict` (409). A higher approval never overwrites a revoke or suppresses a late lower-counter revoke |
| D-3 Counter independence and bounds | Different issuers with very different counters; same issuer across CIDs/scopes/actions; values across signed-integer and JSON-safe-number boundaries through U64 maximum | Comparisons are numeric U64 comparisons within the specified record group, not lexical decimal comparisons or cross-issuer ordering. Counters never advance generation, epoch or another issuer's watermarks. No wrap/reuse after maximum; signing-side recovery is outside the kernel |
| D-4 Actual revocation lists | Latest global revocation per issuer in `G`, latest revocation for device d in `L(d)`; multiple issuers, both scopes, duplicates, absent issuers | Lists contain actual current-epoch, same-CID revocations only, ASCII-sorted by issuer fingerprint. Counters remain decimal strings. No zero placeholders, approvals, generation, timestamps, other targets or inferred revocations |
| D-5 Barrier bytes | Empty/global/targeted/combined lists and maximum counters; differing arrival order; changed revoke counter; JCS-only Unicode/escaping edge fixture | `B(G,L) = base64url(SHA-256(UTF8(JCS([G,L]))))`, exactly 32 bytes without padding. Each list is sorted independently; outer and pair array order is preserved. Empty barrier is exactly `ZD1UNxBCluIdkG7LFbLJatJ48gz8SvU7Ertgab2FNyY` |
| D-6 Evaluation gate | No approvals; matching/mismatching barrier; current versus old epoch/issuer/target; different CID; one qualifying approval among multiple issuers | `trusted:true` iff a currently valid, applicable approval matches the exact evaluated barrier and target is a current member. Otherwise return `trusted:false`, not an optimistic default. Result epoch and barrier come from one snapshot |
| D-7 Global versus targeted approval | Global approval signs `B(G,[])`; targeted approval signs `B(G,L(d))`; targeted revoke for d and no revoke for another device | A global approval additionally requires empty `L(d)`. Targeted revocation cannot be cleared by global reapproval; matching targeted reapproval restores d only. Other devices' barriers/trust are unaffected by d's targeted revocation |
| D-8 Global revocation dominance | Existing global and targeted approvals, offline high-counter approvals, then new global revoke | Global revoke changes every relevant target barrier and defeats approvals not observing it regardless of issuer/counter magnitude. Explicit matching reapproval can restore trust; old signatures cannot |
| D-9 Early approval and independent revoke | Approval whose digest depends on not-yet-delivered revocations; revoke before any approval; partial prerequisite delivery | Early approval is valid evidence and may change state, but its digest never creates revocations. It remains ineffective while the evaluated barrier mismatches; matching actual evidence can make it effective. A revoke is immediately retained without an approval prerequisite |
| D-10 Revision behavior | Real roster/evidence changes, ineffective-but-new approval, stale/replayed records, conflicts, read-only calls and restarts | Persistent local revision increments once per actual state-changing mutation, not per verdict change or incoming counter. No-op/rejected/read-only operations do not advance it. Revision does not reset on restart or epoch change |
| D-11 Serialized authority mutation | Apply racing roster install/reset; simultaneous applies; evaluate/list racing writes | Outcomes correspond to complete serialized mutations and coherent read snapshots. No old-epoch decision becomes current through a race; no lost revoke, counter regression or mixed-epoch verdict |
| D-12 Untrusted execution boundary | Remote member trusted but local device absent or untrusted; no installed roster; revocation or reset racing final launch; revocation after an existing launch | Evaluate returns a verdict, not `trust.untrusted` for `trusted:false`. Later launch integration checks only the local device, serialized with install/apply. A preceding denial blocks launch with `trust.untrusted` (403); a later revocation blocks subsequent launches without automatically terminating running processes |

### Required convergence and order-independence scenarios

- Enumerate all delivery permutations of the ABI §9.5 small scenario:
  global approval, targeted revocation, offline concurrent approval, global
  revocation and explicit matching reapproval. Include multiple issuers,
  higher approvals with delayed lower revocations and replay/stale insertions.
- Compare final **effective highest-counter evidence, barrier and verdict for
  every affected and unaffected member** against the same delivered set.
  Inspect every prefix: only revocations actually delivered may be represented;
  no mismatching approval may authorize. Offline replicas cannot predict an
  undelivered revocation.
- Include approval-before-prerequisite-revokes and both targeted/global
  reapproval cases. Identical complete evidence yields identical decisions
  regardless of delivery order; targeted changes remain local to their device.
- Equal-counter conflicting payloads are rejected, not silently resolved.
  Do not demand convergence for malicious conflicting histories or cold-root
  forks. Roster-before-decision is a protocol prerequisite: early rejected
  new-member decisions require explicit resubmission, not hidden buffering.
- Staged versus direct valid roster jumps must produce the same effective
  authority and current-epoch trust. Compare semantic evidence, not local
  revision totals: delivery paths may cause different numbers of real writes.
  Original accepted signatures must be preserved, not normalized to enforce
  byte equality across differently serialized but equivalent credentials.

## 5. Evidence Listing & Pagination Matrix

| ID | What to test | Required outcome |
|---|---|---|
| L-1 Exact query scope | Global null scope, individual target, multiple CIDs and epochs | List only current-epoch evidence for the exact CID and exact scope; targeted queries do not merge global records. Returned epoch is current and records are original signed strings |
| L-2 Issuer ordering and bounds | Limits 1 and 16; invalid 0/17; empty, exact-limit and limit-plus-one issuer sets; issuer fingerprints with mixed ASCII character classes | Limits count **issuers**, not signed records. ASCII lexicographic ordering, no locale/base64-decoded ordering. Invalid limit is `protocol.invalidRequest` (400); valid pages contain at most the requested 1–16 issuers |
| L-3 Exclusive continuation | `after:null`; existing/nonexistent valid fingerprint boundaries before, between and after issuer values; malformed after | Return only issuers strictly greater than `after`. No repeat/skip of issuers on a stable revision. `next` is the last returned fingerprint only when more issuers remain; otherwise null, including empty/final pages. Malformed `after` receives `protocol.invalidRequest` (400) |
| L-4 Complete issuer groups | Revoke-only, approve-only, both actions; newest records replacing older records; issuer exactly at page boundary | At most two original signed records per issuer, revoke before approve; never split an issuer across pages. Maximum 32 records for 16 issuers; stale/superseded records are absent, ineffective current approvals may still be listed |
| L-5 Snapshot and revision | Reads racing applies/install/reset; mutation between pages; restart and no-op retry | Epoch, records and persistent revision reflect one snapshot. A revision change invalidates cross-page consistency and requires client restart. No implied server pagination session or cross-page atomic snapshot |
| L-6 Evidence round trip | Across all pages of global and target scopes at one stable revision, transfer roster first, then revocations, then approvals to another independently initialized replica | Original signatures still verify; complete evidence reconstructs the same effective trust and barrier. Global records alone reconstruct `B(G,[])`, not necessarily the evaluated device barrier. Listing does not grant trust or retain content |

## 6. Physical Isolation, Durability & Fail-Closed Matrix

| ID | What to test | Required outcome |
|---|---|---|
| F-1 Physical and dependency isolation | Trust root configuration/directory/ACL/database/handles and any persistence sidecars versus content; sibling dependency boundary | Separate trust directory, database and transaction/permission boundary; no attachment to the content database or dependency on `ipab-store`. Content access cannot become a trust mutation path |
| F-2 Content noninterference | CAR import containing convincing signed credentials; content upload/copy/export/delete; GC; HEAD rollback and content-store replacement | No install/apply side effect; trust authority, evidence, barriers and revision remain unchanged. Trust grants no GC protection. Later integrated tests must confirm real content operations, not claim them from simulated crate boundaries |
| F-3 Workbench isolation | Two same-user independent state directories with different roots, rosters, evidence and revisions | No key/state/evidence cross-use; changing or failing one trust store does not alter the other's authority. Actual endpoint/alias-lock checks remain later kernel conformance |
| F-4 Restart persistence | Restart after initial install, expansion, reset, apply, revocation, conflict and replay | Root identity, versions, highest signed evidence, current namespace and revision persist without rollback. Old decisions stay closed after reset; current revocations never expire due to time or expansion |
| F-5 Mutation crash atomicity | Abrupt failure before, during and after roster/evidence persistence, including epoch reset; lost success response | Recovery exposes a complete old or complete new mutation, never a mixed roster/evidence epoch or record/revision state. Acknowledged success survives restart; unacknowledged mutation may have committed and must be inspected before retry |
| F-6 Missing/corrupt/unreadable state | Missing previously initialized trust state, damaged/truncated durable state, unavailable required persistence files, denied access, runtime read failure, unreadable root configuration | Never recreate an empty trusted state or fall back to content/configured defaults. Unreliable trust service reports `trust.unavailable` (503) and blocks authorization/new launches; no success verdict from an unsafe stale cache. Startup may refuse service entirely when reliable initialization is impossible |
| F-7 Persistent-write failure and capacity | Disk/quota exhaustion during approval, revocation or roster/reset writes; failure to make state durable; exhausted general write capacity with revocation reserve | No acknowledged nondurable success or partial mutation. Preserve revocation write headroom; its depletion must not discard existing revocations. Where safety cannot be reliably read or persisted, fail closed with `trust.unavailable` (503), not an empty-state fallback |
| F-8 Clock independence and limits | Forward/backward clock changes, long elapsed time, restarts and roster expansion | Generation, epoch, counters, revision and barriers remain logical, not clock-derived. Current-epoch revocations remain effective indefinitely; no time-based expiry or heuristic acceptance |
| F-9 Safe diagnostics and recovery | Failed reads/writes/validation; subsequent recovery; attempted silent reset or root substitution | Diagnostics omit host paths, keys and raw payloads. Authorization resumes only from reliable configured-root/current trust state; failures never authorize automatic trust reset. Whole-machine rollback and malicious same-user arbitrary file modification are not claimed to be prevented |

Distinguish an ordinary quota rejection (`storage.full`, 507) with known
unchanged state and working revocation capacity from unreliable reads,
uncertain durable outcomes or lost ability to persist revocations
(`trust.unavailable`, 503). While general capacity is exhausted, demonstrate
that a reserved revocation succeeds durably and blocks the next launch.
If reliable persistence fails, even a previously approved CID cannot start.
Resume authorization only after reliable reads and writes are restored and
the durable outcome is established; never authorize from stale cached state.

## 7. Exit Criteria for Phase 3 Acceptance

1. **Design gate:** Chief Architect approval below covers TDD authoring. Storage
   implementation separately requires ADR-0002 owner approval.
2. **Behavioral completeness:** All five trust methods and every C/R/D/L/F
   matrix group have passing positive, negative and boundary evidence; no
   unexplained skips or acceptance based solely on fixture happy paths.
3. **Golden interoperability:** All 32 locked trust vectors pass every supplied
   expected comparison using their prescribed independent setup. Exact original
   JWS verification, RFC 7638 fingerprints and JCS/digest outputs agree with
   the approved Phase 0 oracle; mismatches are investigated, not rebaselined.
4. **Trust safety and convergence:** Full small-set delivery permutations pass;
   matching evidence converges in barriers/verdicts; stale/offline approvals
   cannot defeat delivered revocations. ABI §9.6's 30 approvals/all revocations,
   sequential/direct jumps, maximum-counter removal and fresh counter-1
   issuance are explicitly demonstrated.
5. **Durable isolation:** Restart and injected-failure evidence establishes
   atomic mutations, persistent revision, no epoch rollback, separate trust
   storage and fail-closed behavior. Current revocations never expire.
6. **Quality gates:** Phase 3 targeted tests and workspace formatting,
   warnings-as-errors linting and tests pass; Rust 1.85 workspace compatibility
   and Linux/macOS/Windows CI are green under the engineering-plan gates.
7. **Honest handoff:** Phase 3 acceptance records covered groups/vector IDs,
   verification results, resolved interpretations and outstanding later
   integration checks. Real HTTP status responses, final-launch serialization,
   real CAR/GC/HEAD noninterference and multi-workbench IPC are explicitly
   carried into kernel/conformance acceptance, not counted as crate-level
   passes. No unresolved Phase 3 safety blocker remains.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`), 2026-12-19.

Reviewed against ABI §§7–9, the engineering plan, ADR-0002 and the Phase 0
handoff with all 32 locked trust vectors. Approval covers the test plan and
its stated test expectations, not storage-engine selection, implementation
acceptance or end-to-end conformance.
