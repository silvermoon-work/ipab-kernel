# IPAB Kernel (`ipab-kernel`)

本地优先的 Rust 微内核，当前候选实现冻结的 **Kernel ABI 2.0.0**。只监听本机 IPC：Windows Named Pipe 与 Linux/macOS Unix Domain Socket，不提供 TCP 入口。

## 协议与候选版本矩阵

- [冻结 ABI 2.0.0 规范](./spec/kernel-abi-2.0.md)
- [Golden Test Vectors](./spec/golden-vectors/README.md)
- [Black-Box Conformance Suite](./conformance/README.md)
- [TypeScript SDK 接入与迁移](./packages/kernel-client/README.md)

| 组件 | K7 候选 | 配套要求 |
|---|---|---|
| Rust `ipab-kernel` | `0.4.0-rc.2` | 仅 ABI `2.0.0` |
| `@ipab/kernel` 与六个可选平台包 | `0.4.0-rc.2` | 精确同版本；Node.js 22+ |
| `@ipab/kernel-client` | `0.4.0-rc.2` | 仅 `/v2/`；Node.js 22+；无运行依赖 |

`0.3.1-rc.1` 的 SDK 仍使用旧线型，不能与 v2 内核混用。K7 不发布 npm 包、不移动标签；供 Phase 2 引用的候选提交、平台二进制、npm tarball 和向量 SHA-256 见任务 52 实现证据及对应 CI `k7-candidate-*` 构件。CI 打包的是受验 debug 二进制，不是发布件。合入后按主线实际 SHA 重建并固定整组摘要。

## Architecture

- **Zero TCP / Zero Network**: Local-only POSIX Unix Domain Socket + Windows Named Pipe with deterministic `--state-dir` endpoint derivation and OS peer-identity verification.
- **本机 HTTP/1.1**：控制面 `POST /v2/<domain>/<action>`、文件与 CAR 流、支持 `roots` 过滤的 SSE。
- **多根内容存储**：永久 `main`、内核分配的可续租根、按根条件提交、固定 CID 读取，以及受控的分代 GC。
- **Process Sessions & Bounded Observability**: Pure `(appCid, argv)` process-tree supervision, protocol-agnostic stdin/stdout NDJSON message envelope, bounded in-memory `stderr` ring buffer, and unified `Cursor` (`<boot>:<sequence>`) snapshot/event reconciliation.
- **Offline Two-Tier CID Trust**: Cold `Owner Root JWK` signs `Roster` (`generation` vs `epoch` separation so adding devices never invalidates active approvals); per-device hot keys sign `Decision` JWS with 32-byte causal revocation `barrier` (RFC 8785 JCS), immune to clock skew and out-of-order replay.

## Workspace Layout

```text
ipab-kernel/
├── spec/
│   ├── kernel-abi-2.0.md      # 当前冻结规范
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

## 启动配置：GC 保护窗口与自动清扫

| `ipab-kernel` 启动参数 | 默认值 | 合法范围（整数毫秒） | 作用 |
|---|---:|---:|---|
| `--gc-staging-ttl-ms` | 3600000（60 分钟） | 1–2592000000 | 上传结束后的未绑定块和 probe 暂存保护 |
| `--gc-old-head-grace-ms` | 900000（15 分钟） | 1–2592000000 | 从旧 HEAD 实际换出、删除或到期摘除时起，保护其闭包 |
| `--gc-interval-ms` | 900000（15 分钟） | 100–2592000000 | 运行期间的自动 GC 定时周期；不改变启动清扫、压力触发或失败退避 |

三项独立，仅接受 ASCII 十进制整数；非法值在写入状态前报错退出。`--allow-manual-gc` 独立控制本机同用户的 `/v2/gc/run` 权限，默认关闭，不影响自动 GC。

**短窗口仅用于隔离的 CI/测试状态目录。** 在已有合法启动命令上追加 `--gc-staging-ttl-ms 2500 --gc-old-head-grace-ms 5000 --gc-interval-ms 250` 即可验证自动清扫；验证手动清扫时省略周期并添加 `--allow-manual-gc`。显式缩短窗口后不再提供 ABI 2.0.0 §4.5 的生产最短保留承诺，调用方不可依赖一小时重试窗口。到期仅解除该项保护，不保证立即删除；probe 命中可延长保护。重启恢复默认不会补长已写入的保护截止，也不会恢复已回收的块。

## 开发与原生 IPC 验证

```bash
npm ci --omit=optional
npm run build
cargo build -p ipab-kernel
cargo test -p ipab-protocol --test abi_v2 -- --nocapture
cargo test -p ipab-kernel --test v2_wire sdk_gc_busy_and_physical_reclaim_over_native_ipc
npm run typecheck
npm test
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
