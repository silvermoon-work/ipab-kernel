# Golden Test Vectors

Cross-language byte-for-byte deterministic test vectors shared between `ipab-kernel` (Rust) and TypeScript SDKs (`@ipab/bundle`, `@ipab/kernel-client`):

1. **UnixFS v1 Profile (§4.1)**: empty file, 256 KiB boundary, >174-chunk balanced tree, flat directory vs HAMTShard 256 KiB threshold.
2. **Bundle Manifest & Canonical DAG-CBOR `TID` (§4.1)**: e.g. `{ contentType: "application/json" }` → `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`.
3. **Trust JWS & Causal Barrier (§7)**: RFC 7638 Ed25519 JWK thumbprints, `Roster` (`generation`/`epoch`) validation, and RFC 8785 JCS `B(G, L)` barrier digests.

See the [Phase 0 handoff](../../docs/handoffs/phase-0-golden-vectors.md) for input generators, verification commands and test setup. The seeds are public test fixtures, never operational keys.

## Kernel L0 ABI 2.0.0

[`kernel-abi-2.0.json`](kernel-abi-2.0.json) 是 [`/v2/` 规范](../kernel-abi-2.0.md)的静态用例，不替换既有向量，也不调用运行中的内核。Rust 与 TypeScript 直接读取同一文件。每条含唯一 `id`、`kind`、`input` 和完整 `expected`；JSON 消息以 `bodyText` 原文（无效 UTF-8 则为 `bodyBytes`）保存，HTTP 查询保留在原始 `target`，不能预解析后替换。

| `kind` | 裁决与 ID 示例 |
|---|---|
| `route` / `request` | 比较方法解析及实际参数，或精确状态/码/`Allow`：`route-v1-before-method`、`content.file-encodedRepeat` |
| `success` / `event` / `failure` | 比较完整解码值（错误信封含 HTTP 状态），或 `invalidEnvelope`：`gc-u64-overflow`、`event-old-head`、`failure-root.limit-non-null` |
| `filter` | 区分查询拒绝、帧拒绝与合法不投递：`filter-recreated`、`filter-other`、`filter-trust` |
| `decision` | 合法请求与抽象前态，比较允许、事件发布裁决或精确状态/码/详情：`decision-instance-reused-name-same-head`、`decision-last-slot`、`decision-gc-busy` |

从仓库根执行 `cargo test -p ipab-protocol --test abi_v2 -- --nocapture`，以及 `npm run build` 后的 `npm run test:unit`。双端须执行全量且深比较，不以 ID 或预期驱动校验；增删用例时同步检查执行数与文件 SHA-256。负例应只改变目标边界，在修改预期前先核对规范。此文件不证明租约持久化、真实并发、在线 HTTP/SSE 或 GC 运行行为。
