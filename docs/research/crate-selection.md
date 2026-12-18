# IPAB Kernel — Rust Crate Selection & Toolchain Research

**Prepared by:** Chief Architect (synthesizing `rust-ecosystem-researcher` findings + local/CI toolchain inspection)
**Target Spec:** `spec/kernel-abi-1.0.md` (IPAB 1.0.0)

---

## 1. Local & CI Toolchain Audit

Baseline observations before [ADR-0001](../adr/0001-msrv-policy.md) and [ADR-0003](../adr/0003-ci-msrv-gate.md):

| Environment | Observed Toolchain | Source |
|---|---|---|
| **Workspace `Cargo.toml`** | `edition = "2021"`, `rust-version = "1.75"` | `Cargo.toml` |
| **Local machine** | `rustc 1.75.0 (82e1608df 2023-12-21)` / `cargo 1.75.0` via `rustup` (`stable-aarch64-apple-darwin`) | `rustc --version`, `rustup toolchain list` |
| **GitHub Actions CI** | `dtolnay/rust-toolchain@stable` (latest floating stable) on `ubuntu-latest`, `macos-latest`, `windows-latest` | `.github/workflows/ci.yml` |

### Key Observation
Local stable lagged behind floating CI. The approved policy raises the workspace floor to **1.85**, retains edition 2021 and adds a pinned **1.85.0** CI check. Local stable was updated to **1.100.1**.

---

## 2. MSRV Conflict Matrix (Critical Blocker)

Keeping `rust-version = "1.75"` is **not viable** with maintained IPLD/CID crates:

| Crate | Version | Minimum Rust | Blocker / Notes |
|---|---|---|---|
| `cid` | `0.11.1` | 1.75 | **BROKEN:** transitively depends on **yanked** `core2 0.4.0`. |
| `cid` | `0.11.2` | **1.81** | Fixes yanked `core2` dependency. |
| `multihash` | `0.19.5` | **1.81** | Companion crate for `cid 0.11.2`. |
| `serde_ipld_dagcbor` | `0.7.1` | **1.81** | Canonical DAG-CBOR (length-first key ordering) for `TID` & CARv1 headers. |
| `yaml-rust2` | latest | **1.85+** | Strict YAML 1.2 parser with duplicate-key detection for `.bundle.yaml`. |
| `serde_jcs` / `serde_json_canonicalizer` | latest | **1.85+** (latest `serde_jcs`) | RFC 8785 JCS canonicalization for Trust `barrier`. |
| `clap` | `4.6` | **1.85+** | CLI argument parsing for `ipab-kernel`. |
| `ed25519-dalek` | `3.0` | **1.85+** | `ed25519-dalek 2.x` supports lower MSRV; `3.0` requires 1.85+. |

### MSRV Recommendation (ADR-0001)
- **Recommended:** Bump workspace `rust-version` to **`1.85`** (keep `edition = "2021"` unless opting into `edition = "2024"` explicitly), run `rustup update stable` locally, and add a pinned `1.85` MSRV check in CI.
- **Fallback (if 1.81 ceiling is desired):** Bump MSRV to `1.81`, use `cid 0.11.2` / `multihash 0.19.5` / `serde_ipld_dagcbor 0.7.1`, and pin `ed25519-dalek 2.x` + older `clap`/`yaml-rust2` releases compatible with 1.81.

---

## 3. Recommended Crates by Phase

### Phase 1 — `crates/ipab-protocol` (Pure ABI, Zero I/O)
| Capability | Recommended Crate(s) | ABI Compliance & Guardrails |
|---|---|---|
| Wire serialization | `serde`, `serde_json`, `serde_with` | All wire structs use `#[serde(deny_unknown_fields)]`. **Never** rely on plain `Option<T>` for required-nullable fields (plain `Option<T>` silently accepts omitted fields); use a custom `required_nullable` helper/attribute. Use `serde_with` for typed maps where explicitly allowed. |
| Strict JSON pre-validation | Custom recursive `serde::de::Visitor` over `serde_json::Deserializer` | Reject duplicate object keys **before** `serde_json::Value` construction (which silently overwrites duplicates), reject UTF-8 BOM, invalid Unicode, non-finite floats, and unsafe integers (`> 2^53 - 1` where `number` is used). |
| CID parsing & validation | `cid` (`0.11.2+`), `multihash` (`0.19.5+`) | Wrap in newtype `Cid` enforcing §3: CIDv1 only, lowercase unpadded base32 (`b` prefix), `sha2-256` multihash (`0x12`, 32-byte digest). |
| Typed errors | `thiserror` | Map cleanly to §8 closed `ErrorCode` enum, `Detail`, and HTTP status codes. |
| Identifiers & Unicode | `uuid` (v4 lowercase validation), `unicode-normalization` (or lightweight NFC check) | Enforce §3 lowercase UUIDv4 `Id` and NFC-normalized `Path` segments. |

### Phase 2 — `crates/ipab-store` (Content Store, UnixFS v1, CARv1, Bundle/TID, GC)
| Capability | Recommended Crate(s) | ABI Compliance & Guardrails |
|---|---|---|
| Canonical DAG-CBOR (`TID` & CAR headers) | `ipld-core`, `serde_ipld_dagcbor` (`0.7.1+`) | Enforces DAG-CBOR length-first canonical map key ordering required by §4.1 `TID` (`bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`). |
| DAG-PB & UnixFS v1 | `prost` (+ `prost-build` or pre-generated proto2 structs) | Compile standard DAG-PB & UnixFS v1 proto2 schemas and enforce the strict §4.1 profile (shortest varints, ascending field numbers, unpacked `blocksizes`, explicit `filesize`, explicit empty link `Name` on file nodes, mandatory `PBLink.Tsize`, 256 KiB chunking, 174-ary balanced tree, 256 KiB HAMTShard threshold with `murmur3-x64-64`). **Avoid `wnfs-unixfs-file`**: its single-chunk raw leaf shortcut and omitted empty link names violate §4.1. |
| CARv1 framing | `iroh-car` | Use strictly for CARv1 framing only; layer ABI §4.3 validation on top (single root, ≤4 KiB header, check record length before allocation, per-block CID & codec verification, closure verification against local+uploaded union). |
| `.bundle.yaml` parsing | `yaml-rust2` | Configure strict duplicate-key rejection; enforce §4.1 64 KiB manifest limit, single-document UTF-8, and reject non-JSON YAML types (anchors/aliases/tags/timestamps/non-string map keys). |
| Metadata / integrity / GC index | `rusqlite` (`bundled` SQLite: `WAL` + `synchronous=FULL`) | [ADR-0002](../adr/0002-embedded-storage-engine.md) recommends transactional secondary indexes over application-managed indexes in `redb`; native runners absorb the C build. |

### Phase 3 — `crates/ipab-trust` (Offline Two-Tier Trust)
| Capability | Recommended Crate(s) | ABI Compliance & Guardrails |
|---|---|---|
| Ed25519 verification | `ed25519-dalek` (`verify_strict`) | Must use `verify_strict` to reject malleable/small-order signatures. |
| Hashing & Base64url | `sha2`, `base64` (unpadded `URL_SAFE_NO_PAD`) | Enforce canonical unpadded base64url decoding (reject trailing non-zero bits). |
| RFC 8785 JCS (`barrier`) | `serde_json_canonicalizer` | Pre-validate strict JSON (no duplicate keys, no non-finite/unsafe numbers) before canonicalization; verify UTF-16 code unit key ordering against `spec/golden-vectors/trust-jws.json`. |
| JWS / JWK profile | Thin, audited in-crate layer over `ed25519-dalek` + `sha2` + `base64` | Avoid heavyweight JOSE crates with algorithm negotiation. Strictly implement RFC 7515/8037/7638 subset: verify raw ASCII `<b64(header)>.<b64(payload)>`, fixed `alg:"EdDSA"`, closed header/JWK schemas, reject extra headers / embedded keys / URLs / private keys. |
| Isolated Trust DB | `rusqlite` (bundled, recommended in ADR-0002) | **Physically isolated** directory & DB handle from `ipab-store`; fail-closed on unreadable or corrupt state (never fall back to an empty trust DB). |

### Phases 4–5 — `crates/ipab-session` & `crates/ipab-kernel` (IPC, HTTP/1.1, Process Supervision)
| Capability | Recommended Crate(s) | ABI Compliance & Guardrails |
|---|---|---|
| Async runtime | `tokio` | I/O & timers only (`§2.3`); offload hashing, UnixFS, CAR, signature verification, and blocking DB I/O to bounded blocking/worker pools. |
| Local HTTP/1.1 server | `hyper` (`1.x`), `hyper-util`, `http-body-util` | Direct Hyper over Tokio UDS / Windows Named Pipes gives exact control over §2.2 HTTP/1.1 subset: reject pipelining, duplicate/conflicting `Content-Length` & `Transfer-Encoding`, trailers, upgrades, header >32 KiB, and enforce connection classification & backpressure. |
| Unix IPC & Process Groups | Tokio `UnixListener` (`peer_cred`), `nix` / `libc` | Directory traversal symlink/sticky-bit/owner checks, `SO_PEERCRED` / `getpeereid` UID check, `setpgid` process groups, exec-error pipe, group `SIGKILL`. |
| Windows IPC & Job Objects | `windows-sys` | Named Pipe exclusive user SID DACL, `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, client SID verification (**impersonation MUST be synchronous and revert immediately — never hold impersonation across an `.await` point**), suspended process creation + `KILL_ON_JOB_CLOSE` Job Object with breakaway disabled. |
| CLI & Observability | `clap`, `tracing`, `tracing-subscriber` | Structured diagnostics without leaking host paths, keys, or raw payloads in ABI error `message` fields (`§8`). |

---

## 4. Dependency Policy

1. **Prefer Mature Primitives, Never Heavyweight Frameworks:** Use focused, audited crates (`hyper`, `ed25519-dalek`, `prost`, `serde`) rather than full web/JOSE/IPFS frameworks that bring hidden defaults, algorithm negotiation, or spec drift.
2. **Audit Every New Dependency:** Every crate added to a `Cargo.toml` must justify its ABI role, license compatibility (`MIT` / `Apache-2.0`), MSRV compatibility with `workspace.package.rust-version`, and minimal feature flags (`default-features = false` where practical).
3. **Centralize Versions in Workspace `[workspace.dependencies]`:** Declare shared dependency versions in root `Cargo.toml` so all 5 crates stay aligned. Defer storage dependencies until ADR-0002 is approved.
4. **No `unsafe` Without Justification:** Workspace sets `unsafe_code = "warn"`; `unsafe` is prohibited in `ipab-protocol`, `ipab-store`, and `ipab-trust`, and strictly isolated to minimal audited OS FFI wrappers in `ipab-session` and `ipab-kernel`.
5. **Reproducible Builds:** Commit `Cargo.lock` and verify `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` after every dependency change.
