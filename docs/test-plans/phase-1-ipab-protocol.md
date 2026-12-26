# Phase 1 Test Plan — `ipab-protocol`

**Status:** APPROVED FOR TDD — see Architect Review Sign-Off.

**Purpose:** Specify **what** must be tested before TDD test authoring; no implementation prescription.  
**Authority:** [Frozen ABI 1.0.0](../../spec/kernel-abi-1.0.md), then [HANDOFF](../../HANDOFF.md), then [engineering plan](../architecture/engineering-plan.md).  
**Acceptance owner:** QA / Test Lead; architectural approval precedes test code.

Coverage IDs below identify independently reviewable requirement groups, not numbers of executable tests. Each group must ultimately have traceable evidence. All wire shapes refer to ABI-visible fields, not internal representations.

**Coverage inventory:** 119 groups: 21 JSON/primitive, 3 Kernel, 10 Content, 13 Session, 8 Events, 12 Trust, 4 route, 8 envelope/detail, 35 error-code mapping, and 5 compatibility groups.

## 1. Scope & Out-of-Scope

### Phase 1 owns

- Pure wire contracts for all 19 control methods, shared values, data-route JSON receipts, child-process envelopes, event payloads, and failures.
- Strict JSON acceptance/rejection, primitive validation, contextual bounds, path/query/filter validation, single HTTP Range interpretation against a supplied length, and deterministic route/method/error-status contracts.
- Protocol-level cross-field invariants decidable from the supplied values, without storage, process state, a clock, or cryptographic verification.
- Wire fidelity: required explicit nulls, closed objects, unchanged opaque business bytes, original argument arrays, and canonical primitive output.
- ABI-defined limit values and their units; runtime enforcement is assigned to the phase owning the resource.

### Deferred ownership

| Phase / crate | Not a Phase 1 acceptance claim |
|---|---|
| Phase 2 / `ipab-store` | UnixFS and CAR encoding, hashing, Bundle source YAML/type normalization, TID computation, graph integrity/closure, snapshot resolution, actual listing, commits/CAS, durability, protection deadlines, GC, physical Range reads. |
| Phase 3 / `ipab-trust` | Signature verification, thumbprint/JCS/barrier computation, authoritative roster transitions, anti-replay storage, evaluation, isolated fail-closed database, causal revocation and launch authorization. |
| Phase 4 / `ipab-session` | Materialization, Node execution, process-tree supervision, request correlation/queues/timeouts, log-ring retention, actual stop/kill behavior. |
| Phase 5 / `ipab-kernel` | OS endpoint derivation and identity, filesystem/locks, HTTP stream framing and dispatch, body/header enforcement, connection pools/backpressure, event publication/ring/replay, timers and cross-subsystem ordering. |
| Phase 6 / conformance | Real IPC and cross-language black-box execution of all seven ABI §9 suites. |

References to operational semantics below are **wire expectations or later integration obligations**, not requests to reproduce those subsystems in Phase 1. No network, filesystem, database, process, async runtime, or crypto-signing dependency belongs in the protocol crate.

## 2. Strict JSON & Primitive Value Validation Matrix

For every closed shape and union in §§3–4 of this plan, apply valid input/output, missing-field, extra-field, wrong-type, incorrect-null, unknown-tag, and cross-variant-field cases. Apply P01–P06 to control and receipt JSON, failures, child objects, event data and **each decoded JWS header and payload**, never to opaque `Bytes`. For each bounded value, cover below/at/above the relevant boundary, including multibyte text where the unit matters.

| ID | Area / ABI source | Required coverage and acceptance |
|---|---|---|
| P01 | Strict JSON / §3 | Accept one complete UTF-8 JSON value with legal JSON whitespace; reject malformed/truncated input, concatenated values, trailing non-whitespace, comments, and non-JSON syntax. Top-level shape must match its contract. |
| P02 | Closed objects / §3 | Reject unknown keys at every nesting level, including wrappers, discriminator alternatives, empty objects, protected headers, JWKs and failures. Only explicitly designated maps permit arbitrary keys; arbitrary object membership must not weaken nested validation. |
| P03 | Required fields / §3 | Every declared field must appear. Required-nullable fields accept explicit `null` or the declared value, never omission. Nonnullable fields reject `null`; absent optional source-manifest/schema fields are a Phase 2 exception, not an ABI exception. |
| P04 | Duplicate keys / §§3,7 | Reject top-level and deeply nested duplicates, including within arrays and maps. Identical values still fail; escaped and literal spellings of the same decoded key are duplicates. Reject duplicates before any last-value-wins behavior can erase evidence. |
| P05 | Unicode and BOM / §3 | Reject invalid UTF-8, unpaired UTF-16 surrogate escapes, and an input BOM; accept valid surrogate pairs and Unicode scalar values. An escaped U+FEFF within a legitimate string is not an input BOM. Path-specific normalization/control restrictions remain separate. |
| P06 | Numbers / §3 | At the JSON level, accept both signs of 9007199254740991 and reject integers beyond either endpoint, including decimal/exponent equivalents and nested values. Reject NaN/Infinity and overflow to non-finite values. Finite fractions are not globally prohibited; never round a fraction into a valid integer or coerce a string to a number. |
| P07 | `Empty` / §3 | Accept `{}` only; reject nonempty objects, arrays, scalar values and `null`. |
| P08 | `UInt` / §3 | Accept integer numbers from 0 through 4294967295; reject negatives, fractions, out-of-range numbers, decimal strings, booleans and nulls. Do not invent a lexical ban on valid JSON number spellings with integral mathematical value. |
| P09 | `U64` / §3 | Accept decimal strings `"0"` through `"18446744073709551615"`; reject empty strings, leading zeros, signs, whitespace, decimals, exponents, non-ASCII digits, numeric JSON values and maximum plus one. Round-trip exact digits, including values above JSON's safe-integer ceiling. |
| P10 | `Time` / §3 | Accept only valid UTC calendar timestamps in exact `YYYY-MM-DDTHH:mm:ss.sssZ` form. Cover valid/invalid leap dates, month/day/time limits, exactly three fractional digits, uppercase separators, offsets, missing fractions, whitespace and impossible dates. Do not silently normalize invalid values. |
| P11 | `Id` / §3 | Accept lowercase canonical UUIDv4 with correct version and variant; reject uppercase, other UUID versions, wrong variant, nil UUID, missing/extra hyphens, braces, prefixes and whitespace. |
| P12 | `Bytes` / §3 | Accept canonical unpadded RFC 4648 base64url, including empty bytes where the containing contract allows them. Reject padding, standard-base64 alphabet, whitespace, impossible lengths, invalid characters and nonzero unused bits. Preserve arbitrary binary bytes, not just UTF-8 text. |
| P13 | `Cid` / §3 | Accept canonical CIDv1 lowercase base32 with `b` prefix, no padding, sha2-256 and its 32-byte digest. Reject CIDv0, uppercase, alternate bases, wrong multihash/digest length, malformed/truncated binary content, noncanonical varints/base encoding and trailing material. Do not limit the generic wire CID to raw/dag-pb: Bundle TIDs use dag-cbor. |
| P14 | `Path` shape / §3 | Accept `/` as root; otherwise require leading slash and no trailing slash. Reject empty string, empty segments, `.`, `..`, backslash, NUL and control characters; no drive, URL, soft-link or host-path interpretation. |
| P15 | `Path` limits / §3 | Cover 4095/4096/4097 total UTF-8 bytes, 255/256/257 segments, and 254/255/256 bytes per segment. Empty segment is invalid; multibyte characters prove byte counting, including separator bytes in total length. |
| P16 | `Path` identity / §3 | Require NFC segments, preserve case and distinguish case variants; reject decomposed non-NFC input rather than silently rewriting it. JSON paths do not percent-decode: `%2F` is literal text, not a separator, and `+` is literal. Do not impose Bundle-only forbidden characters on ordinary tree paths. |
| P17 | GET target query / §§2.2,3 | `root=head` corresponds to null, otherwise a valid CID; root and path are required. Percent-decode UTF-8 bytes once, leave `+` literal, reject malformed percent escapes/invalid decoded UTF-8 and then enforce Path rules. `%252F` remains `%2F`; encoded separators/control bytes are validated after decoding. Reject duplicate/unknown parameters and wrong-case sentinel names. |
| P18 | `Target` and `Cursor` / §3 | Target has exactly required `root:Cid\|null` and `path:Path`. Cursor is a single string `<boot UUID>:<U64>` with exactly one literal colon; accept sequence zero/max, reject omitted parts, extra separators and malformed primitives. Include a non-v4 UUID: §3 specifies UUIDv4 for `Id`, not the boot UUID. Syntax alone cannot establish boot identity or retention validity. |
| P19 | Range syntax / §§2.2,4.3 | Accept one `bytes=a-b`, `bytes=a-` or `bytes=-n` with ASCII decimal positions; RFC 9110 range units are case-insensitive. Reject unsupported units, missing digits, signed or fractional positions, reversed endpoints and multiple ranges (`protocol.invalidRange`, 400). Leading zeros and large digit counts alone are not syntax errors; compare endpoints before clipping. |
| P20 | Range resolution / §4.3 | Against a supplied length, cover first/last byte, one-byte file, clipped end, open end, suffix shorter/equal/longer than file, and U64 arithmetic boundaries without overflow. No Range means full 200, including empty file. Valid intersecting Range means 206 and exact inclusive endpoints/length; empty-file ranges, zero suffix and start at/beyond length mean 416 with `bytes */N`. |
| P21 | Bundle-relative path contract / §4.1 | Require nonempty relative file paths under §3 after adding `/`, at most 1024 UTF-16 code units before prefixing (include supplementary characters); additionally forbid colon, asterisk, question mark, double quote, angle brackets, vertical bar and segment-final dot/space. Preserve literal percent and hash. Cover lowercase-comparison collisions/ancestor relations among entry/type/preview and `.bundle.yaml`/`.bundle-ignore`. Resolution to existing files and source normalization remain Phase 2. |

For P20, with length 10, `bytes=1-18446744073709551616` selects 1–9, `bytes=-18446744073709551616` selects 0–9 (both 206), and `bytes=18446744073709551616-` is unsatisfied (416). Header-size enforcement remains Phase 5.

## 3. Domain Wire Contracts Matrix

Field lists below are exhaustive within the referenced shape; inherited/shared fields are explicitly named. A conforming output must survive a wire round trip without dropped fields, changed values or altered union alternatives. Method semantics requiring live state are deferred as specified in §1.

### 3.1 Kernel — ABI §3

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| K01 | `kernel.ping({}): Empty` | Both sides are empty closed objects; no RPC envelope, request ID, storage-dependent result or parameter-controlled success variant. Independence from actual storage is a Phase 5 obligation. |
| K02 | `Head`, `KernelInfo` | Head contains `headCid:Cid,cursor:Cursor`. KernelInfo additionally contains `abiVersion,implementation:{name:string,version},deviceId:Id`; versions are independent SemVer strings, ABI major 1 for `/v1`, no matching implementation-major requirement. Cover prerelease/build metadata and invalid leading zeros. Reject missing fields, invalid IDs/CIDs/cursors and flattened/extra implementation keys; head never null. |
| K03 | `kernel.inspect({}): KernelInfo` | Exact empty request and full response shape. Capture a single root/watermark pair in fixtures; atomic live snapshots, persisted device identity and empty-directory initialization are later obligations. |

### 3.2 Content — ABI §§4.2–4.5

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| C01 | `Manifest`, `Node` | Manifest has nonblank `title`, `description` (possibly empty), `entry,type` and explicit nullable `preview`, all strings when nonnull; apply P21 to the three paths. Reject `version` in this view. Node alternatives are exactly file (`size`), block (`codec:"raw",size`), directory (`entries,invalidManifest:boolean`) and bundle (`entries,tid:Cid,manifestCid:Cid,manifest:Manifest`), each with its `kind`. Reject unknown kinds/codecs and mixing alternatives; sizes/direct logical child counts are U64. Distinguish DAG-CBOR TID from original UnixFS manifest file CID. Source defaults/validity are Phase 2. |
| C02 | `Resolved`, `Inspection`, `Entry`, `Page` | Resolved is `rootCid:Cid,cid:Cid`; Inspection adds `node:Node`; Entry is `name:string,cid:Cid,kind` with a supported Node kind and legal single path-segment name. Page extends Resolved with `entries:Entry[],next:string\|null`. Root/endpoint distinction survives round trip; pages use logical child names, never physical HAMT bucket labels. |
| C03 | `content.inspect` | Request is `{target}`; response is Inspection. Cover explicit null root, explicit snapshot/subtree/node CID, and root path `/`; reject host-path/extra-root shortcuts. Capturing HEAD once and traversal errors are Phase 2. |
| C04 | `content.list` | Request is `{target,after:string\|null,limit:UInt}`; response is Page. Limits 1–1024; empty directories and final pages use explicit null next. Fixtures assert UTF-8-byte name ordering, names strictly greater than `after` (null initially), at most limit entries, next as last name only when more remain, and subsequent `{root:previous page cid,path:"/"}` identity. Do not invent an extra Path restriction for the opaque `after` string. Runtime directory/Bundle-only listing is Phase 2. |
| C05 | `Receipt`, `Presence`, `Availability` | Receipt is `cid,protectedUntil`; Availability is `states,protectedUntil`; Presence is only missing/partial/complete. Validate timestamps and unknown states; preserve input-aligned status order. Actual closure/protection claims are Phase 2. |
| C06 | `content.probe` | Request `{cids}` accepts 1–4096 valid CIDs, including repeats; response states is exactly input length and order. Cover empty, max and max-plus-one batches; no deduplication that removes output positions. |
| C07 | `Condition`, `Change` | Condition alternatives: any, absent, equal with required cid. Change alternatives: bind with `path,cid,expect`, remove with `path,expect`. Reject unknown tags, missing condition/CID and fields belonging to another alternative. |
| C08 | `content.commit` | Request `{expectedHead:Cid\|null,changes:Change[]}`; response `headCid,cursor,previousHead:Cid`. Accept 1–1024 changes, reject empty/oversized batches, root `/`, repeated paths and ancestor overlap in either array order. `/a` versus `/ab` is not overlap; case-distinct names remain distinct; compare segment boundaries, not decoded percent text. |
| C09 | Commit wire invariants | Fixtures distinguish head conflict from zero-based first path conflict, absent/equal/any, missing actual CID as null, and unchanged-head results. Single precommit snapshot, comparison order, ABA allowance, no-op remove, no event on no change, and all-or-nothing publication are Phase 2/5 obligations, not pure parser claims. |
| C10 | Data-route contracts | File/CAR upload success is Receipt, never Head. Both downloads require `Ipab-Root-Cid` (origin) and `Ipab-Node-Cid` (endpoint). File GET covers logical file and raw block, quoted endpoint CID `ETag`, `Accept-Ranges: bytes`, exact `Content-Length` and for 206 `Content-Range: bytes a-b/N` consistent with P20. CAR/File processing and protection durations remain Phase 2; HTTP emission remains Phase 5. |

### 3.3 Session — ABI §5

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| S01 | `Exit`, `State`, `Process`, `Snapshot` | Exit: code with UInt code, signal with UInt signal, killed, unknown. State: running, stopping, exited with required endedAt/exit. Process: sessionId,appCid,argv,startedAt,state; Snapshot: process,cursor. Reject mixed/unknown alternatives, missing terminal data and invalid primitives. |
| S02 | `session.start` | Request `{appCid,argv}`; response Snapshot at `running` publication, even for immediate subsequent exit. Reject target/env/workdir/interpreter or other undeclared input. Exact caller argv appears unchanged in Process snapshots and state-change event fixtures; successful start is not a business-readiness assertion. |
| S03 | `argv` limits | Accept empty arrays/arguments if otherwise valid; require strings, no NUL, at most 256 items, total argument UTF-8 content at most 8 KiB, and compact JSON array encoding at most 9 KiB. Cover each independent threshold and escape-heavy/multibyte cases; never append runtime/entry arguments to ABI snapshots. |
| S04 | `session.inspect` | Request `{sessionId}`; response Snapshot. Same shape handles active or exited records; unknown IDs fail with session.notFound in later integration. |
| S05 | `session.list` | Request Empty; response `{processes,cursor}`. Include empty/mixed-state fixture tables; sort expectation is startedAt then ID ascending. Default resource inventory is 128 active and 256 tombstones with 60-second retention; actual retention/enforcement is Phase 4. |
| S06 | `session.stop`, `session.kill` | Both requests `{sessionId}`, both responses Snapshot; do not replace with Empty or success boolean. Fixtures permit accepted stopping and unchanged tombstone snapshots; completion is not implied by acceptance. Grace period, escalation, idempotence and tree cleanup are Phase 4. |
| S07 | `Payload`, `session.request` | Payload is `{data:Bytes}`, decoded limit 64 KiB. Request is `{sessionId,payload,timeoutMilliseconds:UInt}`, response Payload; timeout 1–120000 ms. Cover decoded 65535/65536/65537 bytes, binary/non-UTF-8 payloads, and timeout below/at/above bounds. Business payload is opaque. |
| S08 | `session.notify` | Request `{sessionId,payload}`, response Empty; apply same payload bound as request. Acceptance means complete-frame write, not application processing; actual write deadline is 5 seconds in Phase 4. |
| S09 | `session.readLogs`, `LogWindow` | Request `{sessionId,offset:U64\|null,limit:UInt}`; response `first:U64,next:U64,end:U64,data:Bytes,cursor:Cursor`. Limits 1–262144 bytes; explicit null offset selects first. Fixtures satisfy first ≤ next ≤ end and decoded length equals next minus effective starting offset, never exceeding limit; old offsets clamp to first, offset=end yields empty data, offset>end means session.invalidOffset. No unsigned underflow at high offsets. Live ring behavior is Phase 4. |
| S10 | `Down` | Only request (`kind,id,payload`), notify (`kind,payload`) and stop (`kind`) alternatives. ID required only for request; reject all cross-alternative fields. |
| S11 | `Up` | Only response (`kind,id,payload`) and message (`kind,payload`). Reject unknown tags, missing response IDs and message IDs; business errors do not introduce an ABI error variant. Correlation/discarding late or duplicate replies is Phase 4. |
| S12 | Child frame limits | One UTF-8 Down/Up object plus LF, at most 128 KiB including LF. Check exact threshold and excess with legal JSON padding, separately from the 64 KiB decoded payload bound. Reject blank records and concatenated objects on one line. Detecting unterminated or fragmented lines, serializing writes and damaged-channel cleanup belong to Phase 4. |
| S13 | Log event limits | Session log bytes are binary, not strings interpreted as UTF-8; event slice decoded size is at most 16 KiB. Cover exact bound and excess; distinguish per-event slice from up-to-256-KiB readLogs window. Absolute offsets can exceed 32 bits; actual 256 KiB ring/offset publication consistency is Phase 4/5. |

### 3.4 Events — ABI §6

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| V01 | `content.headChanged` | Exact payload `{previousHead,headCid}`; both valid CIDs, no cursor field smuggled into data. Event ID supplies Cursor separately. |
| V02 | `session.stateChanged` | Exact Process payload; cover every State/Exit alternative and unchanged argv; no Snapshot wrapper. |
| V03 | `session.message` | Exact `{sessionId,payload}`; arbitrary bounded bytes; no request/response ID or reply variant. |
| V04 | `session.log` | Exact `{sessionId,offset,data}` with canonical primitives and S13 decoded bound; offset is absolute U64. |
| V05 | `events.checkpoint` | Exact Empty payload; checkpoint is unfiltered flow control, uses an existing watermark and allocates no business sequence number. Fixtures cannot advance past unsent/unfiltered events. Initial checkpoint, catch-up and 15-second scheduling are Phase 5. |
| V06 | Topic filters | Required topics parameter: `*` or nonempty comma list, at most 128 entries, exact supported event names or full domains plus `.*`. Cover exact limit, empty elements, partial wildcards, unknown names/case variants and mixing `*` into a list. Include events.checkpoint without allowing filters to suppress it. |
| V07 | Session filters | Required sessions parameter: `*` or nonempty comma list of valid Ids, at most 128 entries. Groups use union internally/intersection between topics and sessions; session IDs restrict session-domain events only, not content/checkpoints. Reject unknown/duplicate query parameters; duplicate list members must not change set semantics. |
| V08 | SSE cursor/frame contract | Pair each exact `event` name with its single-line JSON `data` and Cursor `id`; reject mismatched payloads. Phase 5 emits a blank line terminator. No `Last-Event-ID`: current checkpoint then follow. With that header: malformed Cursor → 400 invalidRequest; valid position → replay strictly greater IDs then follow, allowing filter gaps. Wrong boot, future or strictly below the largest evicted sequence → 409 before streaming with earliest/current; equality at earliest or current is valid. Replay, ring and publication order are Phase 5. |

### 3.5 Trust — ABI §7

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| T01 | `KeyId`, `Signed`, public JWK | KeyId is canonical Bytes for a SHA-256 thumbprint (32 decoded bytes in credential contexts); Signed represents JWS Compact, not an arbitrary object. JWK is exactly `kty:"OKP",crv:"Ed25519",x:Bytes` with 32 decoded bytes; reject private/extra keys, other algorithms/curves and malformed encodings. Fingerprint computation is Phase 3. |
| T02 | `Header`, JWS structural bounds | Header exactly alg EdDSA, kid KeyId, typ ipab-roster-v1+jws or ipab-decision-v1+jws. Require matching typ, payload and context (Roster for install/Authority, Decision for apply/Evidence). Each Signed string at most 64 KiB including both dots; exactly three nonempty canonical unpadded segments, strict decoded UTF-8 JSON header/payload and 64-byte signature. Reject extra headers, embedded keys/URLs, unknown alg/typ and noncanonical encodings. Preserve compact text; verification over original ASCII segments is Phase 3. |
| T03 | `Member`, `Roster` | Member is deviceId plus public key; Roster is root,generation,epoch,members. At most 128 members, ASCII device-ID ordering, unique devices and keys, no root key as member; accept empty roster unless another normative condition prevents its use. Require 1 ≤ epoch ≤ generation for installed roster credentials, exact U64 max and no wrapping. Root-key identity and authoritative transition checks are Phase 3. |
| T04 | `Subject`, `Decision` | Shared root,epoch,appCid,deviceId explicit nullable; revoke adds action,counter only, approve additionally requires barrier. Counter is positive U64; barrier is canonical 32-byte Bytes. Reject zero counter, missing approval barrier, barrier on revoke, unknown action and generation substituted for epoch. Membership/current-epoch validation is Phase 3. |
| T05 | `Authority`, `trust.inspect` | Request Empty; Authority is `root:KeyId,generation:U64,epoch:U64,roster:Signed\|null`. No-roster fixture is `"0","0",null` with root still required; installed fixtures match outer root/generation/epoch to signed Roster and roster header kid to its root. Comparing to configured root and detecting root-key membership require Phase 3. No optional field omission or online root/private-key configuration route. |
| T06 | `trust.install` | Request `{roster:Signed}`, response Authority. Preserve original compact signature text; reject response/request wrapper substitution and oversized credentials. Same-payload idempotence, rollback/fork detection, expansion versus epoch reset are Phase 3. |
| T07 | `Verdict`, `trust.evaluate` | Request `{appCid,deviceId}` with nonnull target ID; response `{trusted:boolean,epoch:U64,barrier:Bytes}` with 32-byte barrier. Both true/false carry epoch/barrier; null target is not shorthand for current device. |
| T08 | `trust.apply` | Request `{decision:Signed}`, response `{changed:boolean}`; reject naked trusted/approve flags or structured unsigned Decision in place of Signed. Preserve signatures for downstream verification; changed=false remains a successful shape. |
| T09 | `Evidence`, `trust.list` | Request `{appCid,deviceId:Id\|null,after:KeyId\|null,limit:UInt}`; response `{epoch,records:Signed[],next:KeyId\|null,revision:U64}`. Limit 1–16 issuers, not signatures; cover empty page and 32 signatures from 16 issuers. Fixtures match epoch, app and exact scope; ASCII issuer order, exclusive after (null initially), revoke before approve per issuer, next = last issuer only if more, else null. Database pagination is Phase 3. |
| T10 | Trust wire distinctions | Preserve generation versus epoch versus counter versus revision; no numeric coercion or cross-counter substitution. Global null target and targeted ID remain distinct. Revision changes across pages require reread downstream; stale approval barriers must not be inferred to prove missing revocations. |
| T11 | Credential rejection classification | Distinguish malformed credential structure/limits from cryptographically invalid signatures and authoritative generation/epoch/counter conflicts. Apply §8 codes at the owning boundary; protocol parsing must not claim signature authenticity, current membership or trust. |
| T12 | Trust-owned runtime limits | Preserve contracts for 128 roster members, 64 KiB per JWS and 1–16 issuers/page. No Phase 1 assertion about DB capacity, time-based expiration or online signing; logical integer and exact-CID identities remain unaffected by physical time or content import. |

### 3.6 Route & method mapping — ABI §2.2

| ID | Contract | Required coverage and acceptance |
|---|---|---|
| R01 | All 19 control mappings | Exactly POST `/v1/kernel/{ping,inspect}`, `/v1/content/{inspect,list,probe,commit}`, `/v1/session/{start,inspect,list,stop,kill,request,notify,readLogs}`, `/v1/trust/{inspect,install,evaluate,apply,list}`; each domain.action has exactly its corresponding path and declared request/success type. Case-sensitive spelling, especially readLogs. |
| R02 | Control wire surface | Direct JSON body/results, 200 success and application/json; Empty still sends `{}`. Reject RPC envelopes, batch arrays, request IDs, alternate-version paths and undeclared control query parameters. Do not conflate content.inspect control route with content/file data route. |
| R03 | Data/event mappings | POST `/v1/content/file` (`application/octet-stream`) and `/v1/content/car` (`application/vnd.ipld.car; version=1`) have no query and return 200 `application/json` Receipt. Bodyless GET on those paths requires exactly `root,path` and returns the respective binary media type (file 200/206, CAR 200). Bodyless GET `/v1/events` requires exactly `topics,sessions` and returns 200 `text/event-stream`. |
| R04 | Negative route/HTTP contract | Unknown route → 404 protocol.unknownRoute; known route/wrong verb → 405 protocol.wrongMethod plus correct Allow (POST control, GET/POST data, GET events). All responses no-store. Protocol-facing bounds: request line+headers 32 KiB, control body 2 MiB, JSON success 4 MiB, error 16 KiB. Full framing/duplicate length/TE/encoding/header rejection and size enforcement are Phase 5, not a Phase 1 HTTP-server claim. |

## 4. Error Envelope & HTTP Status Mapping Matrix

### 4.1 Failure and detail contracts — ABI §8

| ID | Area | Required coverage and acceptance |
|---|---|---|
| F01 | `Failure` | Before success headers on every route, non-2xx `application/json` exactly `{error:{code,message,detail}}`; all fields required, message a string, detail explicitly null or one declared alternative. Reject flattened errors, success+error hybrids, missing error/detail, unknown codes/tags/keys and wrong types at any depth. For E10–E12 and E14–E16 test null and wrong detail kinds as contract violations. Every mapping below round-trips exact code text. |
| F02 | `detail:null` | Default when no extra information specified; do not substitute `{}`, omit detail or invent a null-tag object. Diagnostic messages have no machine-stable wording requirement and must not expose host paths, keys or raw payloads; runtime sanitization is later integration. |
| F03 | `field` | Exactly `{kind:"field",pointer:string}`; pointer is RFC 6901, including empty root pointer and valid `~0`/`~1` escapes; reject invalid pointer syntax/escapes. |
| F04 | `head` | Exactly `{kind:"head",actual:Cid}`; actual required and nonnull for headConflict. |
| F05 | `path` | Exactly `{kind:"path",index:UInt,actual:Cid\|null}`; index zero-based, null means absent. Reject negative/fractional index, omitted actual and invalid CID. |
| F06 | `missing` | Exactly `{kind:"missing",cids:Cid[]}`; at most first 64 reported CIDs, preserve order. Cover zero/one/64/65 structurally; incomplete-operation fixtures have actual missing content, never fabricate complete closure from truncated diagnostics. |
| F07 | `cursor` | Exactly `{kind:"cursor",earliest:Cursor,current:Cursor}`; both valid primitives. Same-boot earliest ≤ current in fixtures; actual retention watermark determination is Phase 5. |
| F08 | `authority` | Exactly `{kind:"authority",generation:U64,epoch:U64}`; required for generation/epoch conflicts. Preserve zero pre-install values and large logical integers without coercion. |

### 4.2 Exhaustive ErrorCode mapping — ABI §8

“1-to-1 verification” means **each of the 35 codes has exactly one specified status**, not that HTTP statuses are unique across codes. Verify both exact status and exact code identity, rejection of unknown codes, no 2xx failure mapping, and no accidental aliasing between codes sharing a status.

| ID | ErrorCode | HTTP | Additional contract where specified |
|---|---|---:|---|
| E01 | protocol.invalidRequest | 400 | Field/path/overlap/frame errors. |
| E02 | protocol.invalidRange | 400 | Range syntax or reverse/multiple ranges; not 416. |
| E03 | trust.invalidSignature | 403 | Invalid signing chain/issuer. |
| E04 | trust.untrusted | 403 | Program not approved. |
| E05 | protocol.unknownRoute | 404 | Unknown path. |
| E06 | content.notFound | 404 | Missing node. |
| E07 | session.notFound | 404 | Missing session. |
| E08 | protocol.wrongMethod | 405 | Allow required. |
| E09 | protocol.timeout | 408 | Request-reading timeout. |
| E10 | content.headConflict | 409 | head detail. |
| E11 | content.pathConflict | 409 | path detail. |
| E12 | content.incomplete | 409 | missing detail, up to 64 CIDs. |
| E13 | session.notRunning | 409 | Not accepting messages. |
| E14 | events.invalidCursor | 409 | cursor detail; reject before SSE starts. |
| E15 | trust.generationConflict | 409 | authority detail. |
| E16 | trust.epochConflict | 409 | authority detail. |
| E17 | trust.counterConflict | 409 | Counter reuse; no extra detail mandated. |
| E18 | protocol.tooLarge | 413 | Body/block/depth/batch/envelope excess. |
| E19 | protocol.unsupportedMedia | 415 | Unsupported media or encoding. |
| E20 | content.unsatisfiedRange | 416 | Content-Range `bytes */N`. |
| E21 | content.wrongKind | 422 | Wrong node type. |
| E22 | content.invalidGraph | 422 | Invalid CAR/DAG layout. |
| E23 | content.digestMismatch | 422 | Digest mismatch. |
| E24 | session.invalidProgram | 422 | Invalid executable program. |
| E25 | session.invalidOffset | 422 | Log offset beyond end. |
| E26 | trust.invalidCredential | 422 | Malformed credential. |
| E27 | protocol.headersTooLarge | 431 | Request headers too large. |
| E28 | kernel.internalError | 500 | Internal failure. |
| E29 | storage.failure | 500 | Storage failure. |
| E30 | session.startFailed | 502 | OS execution failure. |
| E31 | session.channelFailed | 502 | Process/channel failure. |
| E32 | kernel.busy | 503 | Resource saturation. |
| E33 | trust.unavailable | 503 | Unreliable security state. |
| E34 | session.timeout | 504 | Message timeout, not 408. |
| E35 | storage.full | 507 | Space/quota exhausted. |

Failure headers/bodies apply only before successful streaming headers. Midstream truncation is not a JSON Failure and must not be reclassified as success. Read retries can pin CID; response loss on commit/start/notify/request does not imply cancellation or permit automatic replay. Runtime recovery behavior belongs to later phases.

## 5. Cross-Language / Golden Vector Compatibility Checks

Locked fixtures are read-only inputs. Phase 1 consumes only protocol-relevant values and expected wire assertions; it does not regenerate vectors or claim Phase 2/3 algorithms passed. The engineering plan's documented inventory is a planning reference, not evidence that vector execution has occurred.

| ID | Source | Protocol-level acceptance |
|---|---|---|
| G01 | `spec/golden-vectors/unixfs-v1.json` | Accept expected canonical raw/dag-pb CIDs, exact U64 sizes/offsets and legal names; use expected file lengths/range slices to cross-check pure Range endpoints and lengths. No UnixFS re-encoding, block hashing or HAMT traversal in Phase 1. |
| G02 | `spec/golden-vectors/bundle-tid.json` | Accept expected CID/TID forms including mandatory `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`; match normalized five-field ABI Manifest values with explicit preview null and description string. Source omission/version/schema normalization and TID hashing remain Phase 2. |
| G03 | `spec/golden-vectors/trust-jws.json` | Check public-JWK/KeyId/Signature/Barrier encodings and decoded lengths, closed Header/Roster/Decision shapes, U64 generation/epoch/counter, global versus targeted null, and exact original compact strings. Structural negative vectors must be distinguished from verification/state negatives deferred to Phase 3. |
| G04 | Cross-language wire corpus | Match TypeScript-style ABI contracts without requiring TypeScript execution during Phase 1: explicit null versus omission, U64 strings beyond 2^53−1, UInt bounds, base64url unused-bit rejection, Unicode/NFC and byte versus UTF-16 lengths, exact enum/code spellings. Object key order/insignificant JSON whitespace must not affect ordinary wire equality; signed original bytes must remain untouched. |
| G05 | Fixture coverage accounting | Record applicable vector IDs, assertions/results and deferred owners. Do not deserialize vector metadata as closed ABI messages or treat generic vector negative expectations as parser failures when they concern graph/crypto/state semantics. Missing relevant fixture coverage is a visible gap, not permission to edit locked sources. |

## 6. Exit Criteria for Phase 1 Acceptance

### Before TDD begins

- [x] Chief Architect has reviewed and explicitly approved this WHAT-only plan.
- [x] Test authors can trace all 19 request/response contracts, five SSE types, all shared unions, six nonnull detail alternatives plus null, and all **35** ErrorCodes to the frozen ABI.
- [x] No implementation recipes, Rust snippets, subsystem simulation requirements or owner-unapproved ABI extensions have entered the plan.

### Phase 1 QA pass/fail gate after implementation

- [ ] Every coverage ID has passing evidence or an explicitly approved later-phase ownership record; no Phase 1 requirement remains skipped, ignored or expected-failing.
- [ ] Every closed request/response/event/failure variant passes positive round trips and negative missing/extra/type/null/tag cases; duplicate keys remain rejected through all supported parsing entry points.
- [ ] All primitive, contextual-size, path, filter and Range boundaries pass, including overflow, multibyte/escape-heavy text, canonical output and required-null preservation.
- [ ] All 19 control mappings and five data/event method-route pairs are accounted for, with exact success contracts; every one of 35 error codes has exactly its ABI status and required detail/header expectations.
- [ ] Applicable golden-vector protocol assertions pass without modifying locked fixtures; deferred algorithmic tests are explicitly assigned to Phase 2/3.
- [ ] `ipab-protocol` maintains the Layer 0 pure dependency boundary and introduces no runtime I/O, storage, process, network or signing responsibilities.
- [ ] Engineering-plan gates pass: workspace formatting check, workspace all-target Clippy with warnings denied, workspace tests, and Ubuntu Rust 1.85.0 all-target workspace check. Linux/macOS/Windows stable CI is green; test counts and exact commands/results are recorded in the Phase 1 handoff.
- [ ] No unrelated regressions or unresolved normative mismatches remain; QA evidence, review approval and eventual Phase 1 handoff are persistent.

## Architect Review Sign-Off

**APPROVED FOR TDD** — Chief Architect (`gpt-6.3-astra`). Reviewed against ABI §§2–8 and the engineering plan. All 19 controls, five data/event route pairs, five SSE payloads and 35 error/status mappings are covered. This approves test authoring only; the implementation and QA gates above remain open.
