# IPAB Kernel (`ipab-kernel`)

Local-first Rust microkernel for **IPAB 0.3.0**, implementing the frozen **Kernel ABI 1.0.0** specification.

## Authoritative Specification

- [IPAB 0.3.0 Microkernel Transport & ABI Spec (ABI 1.0.0)](./spec/kernel-abi-1.0.md)
- [Golden Test Vectors](./spec/golden-vectors/README.md)
- [Black-Box Conformance Suite](./conformance/README.md)

## Architecture

- **Zero TCP / Zero Network**: Local-only POSIX Unix Domain Socket + Windows Named Pipe with deterministic `--state-dir` endpoint derivation and OS peer-identity verification.
- **Standard Local HTTP/1.1 Wire Subset**: Control methods (`POST /v1/<domain>/<action>`), raw file streaming with `Range` 206 (`GET`/`POST /v1/content/file`), CARv1 subtree streaming (`GET`/`POST /v1/content/car`), and unified SSE event stream (`GET /v1/events`).
- **Single-Tree Content Store**: Deterministic UnixFS v1 + `@ipab/bundle` Manifest & canonical DAG-CBOR `TID`, Merkle-pruning `content.probe`, batched CAS `content.commit`, and zero-lease write-barrier generational GC.
- **Process Sessions & Bounded Observability**: Pure `(appCid, argv)` process-tree supervision, protocol-agnostic stdin/stdout NDJSON message envelope, bounded in-memory `stderr` ring buffer, and unified `Cursor` (`<boot>:<sequence>`) snapshot/event reconciliation.
- **Offline Two-Tier CID Trust**: Cold `Owner Root JWK` signs `Roster` (`generation` vs `epoch` separation so adding devices never invalidates active approvals); per-device hot keys sign `Decision` JWS with 32-byte causal revocation `barrier` (RFC 8785 JCS), immune to clock skew and out-of-order replay.

## Workspace Layout

```text
ipab-kernel/
├── spec/
│   ├── kernel-abi-1.0.md      # Frozen 0.3.0 kernel ABI 1.0.0 specification (single source of truth)
│   └── golden-vectors/        # Cross-language deterministic CID/TID/JWS vectors
├── crates/
│   ├── ipab-protocol/         # Wire types, Cursor, Error/Detail, validation rules
│   ├── ipab-store/            # Block store, UnixFS/CARv1, Bundle/TID, write-barrier GC
│   ├── ipab-trust/            # Offline Roster (generation/epoch) & barrier JWS verifier
│   ├── ipab-session/          # Cross-platform process-tree runner, envelope, log ring
│   └── ipab-kernel/           # Daemon binary (IPC hardening, HTTP/1.1 router, SSE)
└── conformance/               # Cross-language black-box ABI conformance suite
```

## Distribution & TypeScript Integration

Prebuilt single binaries are designed to be distributed via platform-scoped npm `optionalDependencies` packages (no `postinstall` downloads) alongside GitHub Releases, and spawned on demand by TypeScript access layers (`@ipab/cli`, MCP Server, HTTP/Web Gateway).

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
```

## TypeScript Packages Workspace (`packages/`)

This repository maintains **two independent npm dependency graphs**:

- **Outer kernel workspace** (`package.json` + `package-lock.json`): owns `@ipab/kernel` and `@ipab/kernel-client` (`ci.yml`, `publish-npm.yaml`).
- **Inner TS packages workspace** (`packages/package.json` + `packages/package-lock.json`, pinned to `packages/.node-version` and `npm@11.21.3`): owns pure-TypeScript protocol/library packages (`@ipab/app-protocol`, `@ipab/bundle`, `@ipab/bundle-builder`) verified against `spec/golden-vectors/` (`ts-ci.yml`, `publish-npm.yaml`).

Run all inner TS workspace checks from `packages/`:

```bash
cd packages
npm ci
npm run check
```

### Hard Dependency Boundaries

`crates/*` (Rust microkernel) and `packages/kernel-client` must never depend on or import `@ipab/app-protocol`, `@ipab/bundle`, `@ipab/bundle-*`, or the inner TS workspace (`packages/package.json` / `packages/node_modules`). This boundary is enforced automatically by `npm run boundary-check` inside `ts-ci.yml`.

### Independent TS Package Releases (`publish-npm.yaml`)

Each inner TS package releases independently via npm OIDC Trusted Publishing (`environment: npm`, `id-token: write`, no stored `NPM_TOKEN`):

- Tag patterns (`latest` for `x.y.z`, `rc` for sequential `x.y.z-rc.n` from `rc.0`):
  - `@ipab/app-protocol`: `app-protocol-v<x.y.z[-rc.n]>`
  - `@ipab/bundle`: `bundle-v<x.y.z[-rc.n]>`
  - `@ipab/bundle-builder`: `bundle-builder-v<x.y.z[-rc.n]>` (requires its pinned `@ipab/bundle` version to already be published on npm)
- Manual `workflow_dispatch` with `tag` on `publish-npm.yaml` is dry-run only and never publishes.
- Before publishing the first release of a migrated package from this repository, the npm package owner must configure npm Trusted Publishing pointing to `silvermoon-work/ipab-kernel`, workflow `publish-npm.yaml`, environment `npm`, and retire any legacy `silvermoon-work/ipab` publisher binding.
