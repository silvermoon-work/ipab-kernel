# Phase 0 — Golden vectors

Locked 70 vectors in `spec/golden-vectors/` (see its README). Node v26.15.0,
`../ipab` revision `9cebf40569173e29828bb38a0324213c1a4c0d34`,
`@ipab/bundle` 0.2.0-rc.0, `ipfs-unixfs-importer` 17.1.1. The one-off
generator was removed after `node spec/golden-vectors/build.mjs` and
`node spec/golden-vectors/build.mjs --verify` produced byte-identical JSON.
Additional inline Node checks independently encoded DAG-PB, invoked the
bundle normalizers and checked decision setup. No Rust implementation was
required or tested. Changes require a fresh reference comparison and updates
to all consuming tests, not automatic snapshot replacement.

From the repository root, verify the exact tested files:

```sh
shasum -a 256 -c <<'EOF'
20c5396f79e36a68e782c50a94b7ae04809bf3f02a6a9e9ac49cd68df177714c  spec/golden-vectors/bundle-tid.json
81b32190c52d8335c1f309a45d2c2052d168a6ab5c9d7bd4573665f5db821659  spec/golden-vectors/trust-jws.json
67c4b4b875d94c6bdb4b2e7cf508cdb025d80d5759e46c2b9c2bc9c4bbb8b60a  spec/golden-vectors/unixfs-v1.json
EOF
```

## Phase 1 — protocol

In each crate's `tests/golden_vectors.rs`, use e.g.
`include_str!("../../../spec/golden-vectors/trust-jws.json")` and `serde_json`.
Check `schemaVersion: 1`, `specVersion: "1.0.0"`, suite and unique IDs;
dispatch by `input.kind`. Assert canonical CID, UUIDv4, Bytes and decimal
U64 strings on wire values (fixture byte counts are JSON numbers). Decode
JWS segments strictly, **without** reserializing before verification. Check
§8 codes at the appropriate layer; malformed manifests map to
`session.invalidProgram` on execution, not a failure to store the directory.

## Phase 2 — store

**`unixfs-v1.json` (11).** Generate file byte `i % 251` from zero-based
absolute offset `i`. For directories use literal `entries.names` or format
`0..count` (exclusive) as zero-padded decimal of `decimalWidth`, appending
`lastSuffix` only to the final name. Each links to the same `fileId`.
Use the importer from the bundle tests with these explicit overrides:

```js
{
  cidVersion: 1, rawLeaves: true, reduceSingleLeafToSelf: false,
  chunker: fixedSize({chunkSize: 262144}),
  layout: balanced({maxChildrenPerNode: 174}),
  wrapWithDirectory: isDirectory, shardSplitThresholdBytes: 262144,
  shardSplitStrategy: "block-bytes", shardFanoutBits: 8
}
```

The default singleton reduction and link-size estimate are **not** §4.1.
Walk reachable blocks only (ignore an unlinked empty raw write), checking
each CID's codec and SHA-256, re-encoded bytes and each `PBLink.Tsize`.
`blockCount` counts distinct reachable CIDs; `tsize` includes the current
block and recursively counts repeated edges. Compare all root fields, the
175th chunk's singleton parent, and inclusive range slices across boundaries.
The flat encoding is `4 + 5461 × 48 + suffix length` bytes; only 262145
shards. An independent minimal-varint links-first encoder matched all 11
roots and sizes plus all three manifest CIDs. It grouped by successive bytes
of `murmur3128.encode(UTF8(name)).slice(0,8)`, prefixed uppercase two-digit
buckets, and reversed the minimal bitmap (bit `i % 8` in byte `i / 8`,
integer division) for storage. File and directory sort rules differ: keep
file order; sort directory names by UTF-8 bytes.

**`bundle-tid.json` (27).** Use the exact UTF-8 `yaml`, including final LF.
All 7 type definitions matched `normalizeBundleType` via `parseBundleType`,
`encodeSchema` and `decodeSchema`, including the ABI's application/json
hex and TID. Hash the full canonical DAG-CBOR object (shorter encoded keys
first), never the YAML. All 3 positive and 17 negative manifests matched
`parseBundleManifest` with the ABI limit. The TS result may retain `version`
and omit `preview`; project to the five ABI fields. `manifestCid` hashes the
original UnixFS file, not this view. These are parser tests; supply existing
referenced files for integration tests.

Repeat the bundle checks with the sibling package built:

```sh
node --input-type=module <<'JS'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import * as b from '../ipab/packages/bundle/dist/index.js'
const suite = JSON.parse(readFileSync('spec/golden-vectors/bundle-tid.json'))
for (const {input, expected: e} of suite.vectors) {
  const bytes = Buffer.from(input.yaml)
  if (input.kind === 'type') {
    const type = b.parseBundleType(bytes)
    assert.deepEqual(type, e.normalized)
    const block = await b.encodeSchema(type)
    assert.equal(String(block.cid), e.tid)
    assert.equal(Buffer.from(block.bytes).toString('hex'), e.dagCborHex)
    await b.decodeSchema(block.cid, block.bytes)
  } else if (!e.valid) {
    assert.throws(() => b.parseBundleManifest(bytes, 65536),
      err => ['PATH_INVALID', 'MANIFEST_INVALID'].includes(err.code))
  } else {
    const {version, preview = null, ...rest} = b.parseBundleManifest(bytes, 65536)
    assert.deepEqual({...rest, preview}, e.normalized)
  }
}
JS
```

## Phase 3 — trust

**`trust-jws.json` (32).** Four public test seeds only. Derive Ed25519
keys from `seedHex` (Node PKCS#8 prefix `302e020100300506032b657004220420`).
Hash UTF-8 `{"crv":"Ed25519","kty":"OKP","x":"…"}` with SHA-256; encode
unpadded base64url. `rootKeyIdRef` names a fixture, not the wire thumbprint.
For each case start fresh with `key-root`; install `previousRosterId` if
present or the decision's `rosterId`, directly from its `input.jws`.
Apply only `priorDecisionIds` in order, not their transitive prerequisites.
Then assert `valid`, `changed` or `errorCode`. Scenarios are independent,
not a single chain of cold-root edits.

For all 11 rosters and 11 decisions, Node signed the original compact
`JSON.stringify` segments joined by ASCII `.` using `crypto.sign(null, …)`.
Both Node crypto and WebCrypto verified the decoded signatures except the
intentional payload mutation (`generation` changed from `"1"` to `"9"`).
The noncanonical signature changes unused final base64url bits: identical
decoded bytes, invalid encoding. Wrong algorithm and extra header are signed.
Expansion increments generation but **retains epoch**; same generation with
different content conflicts. Lower counters and exact replays are no-ops.

Five barriers use ASCII-sorted `[issuer, decimalString]` pairs in `[G,L]`.
Compare JCS strings and unpadded SHA-256 digests (checked with both Node
crypto and WebCrypto). The sixth canonicalization case is JCS-only: recursively
sort object keys by UTF-16 units, preserve array order and Unicode spelling,
and apply ECMAScript JSON escaping. Unicode keys are not valid issuer IDs.

## QA Acceptance

**PASS — 2026-12-19, QA Acceptance Sub-Agent (`gpt-6.1-sol`).**
All 70 vectors passed independent checks against engineering-plan §5,
the vector README, HANDOFF Phase 0 and ABI §§4.1/7/8. Python rejected duplicate
JSON keys and confirmed UTF-8, LF termination and two-space formatting.
Inline Node v26.15.0 checks matched all 27 bundle vectors against
`../ipab/packages/bundle`, including the exact application/json DAG-CBOR/TID,
five-field normalization, version exclusion and negative manifests.
Node crypto independently confirmed four Ed25519 keys/RFC 7638 thumbprints,
22 original-byte JWS signatures and their expected validation outcomes,
and all six JCS/SHA-256 digests. An independent minimal protobuf/CID encoder
matched all 11 UnixFS roots, sizes, reachable block counts, singleton tail,
ranges, UTF-8 sorting and flat/HAMT threshold cases, plus three manifest CIDs.
No defects found; Phase 0 accepted and vectors approved for locking.
Verification used inline scripts only; no temporary files were created.
Rust implementation acceptance remains outside this phase.
