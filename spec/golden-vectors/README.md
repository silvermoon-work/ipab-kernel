# Golden Test Vectors

Cross-language byte-for-byte deterministic test vectors shared between `ipab-kernel` (Rust) and TypeScript SDKs (`@ipab/bundle`, `@ipab/kernel-client`):

1. **UnixFS v1 Profile (§4.1)**: empty file, 256 KiB boundary, >174-chunk balanced tree, flat directory vs HAMTShard 256 KiB threshold.
2. **Bundle Manifest & Canonical DAG-CBOR `TID` (§4.1)**: e.g. `{ contentType: "application/json" }` → `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`.
3. **Trust JWS & Causal Barrier (§7)**: RFC 7638 Ed25519 JWK thumbprints, `Roster` (`generation`/`epoch`) validation, and RFC 8785 JCS `B(G, L)` barrier digests.

See the [Phase 0 handoff](../../docs/handoffs/phase-0-golden-vectors.md) for input generators, verification commands and test setup. The seeds are public test fixtures, never operational keys.
