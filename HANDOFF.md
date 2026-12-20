# IPAB 0.3.0 Rust Microkernel — 开发交接文档 (Handoff)

本文档用于承接架构设计定型阶段，指导新会话在 `silvermoon-work/ipab-kernel` 中直接展开工程实现。

---

## 1. 当前状态与权威参考

- **唯一规范真源**：[spec/kernel-abi-1.0.md](./spec/kernel-abi-1.0.md)（面向 IPAB 0.3.0 的已冻结传输层与 ABI 1.0.0 规范，经多轮多模型盲评与 `generation`/`epoch`、Bundle 生态对齐、`--state-dir` 多实例隔离等修订定型）。
- **Swarm 配套资料**（`scott-fleet`）：
  - 架构演进 Wiki：`ipab://scott-fleet/docs/ipab-1.0-kernel-architecture-wiki`
  - 多模型方案横评（Design Arena）：`ipab://scott-fleet/docs/ipab-1.0-kernel-design-arena`
  - PMO 交接 Wiki：`ipab://scott-fleet/docs/ipab-kernel-pmo-handoff-wiki`
- **仓内最新 PMO 接手台账、评审与 QA 记录**：
  - Office PC PMO 接手规范与现状台账（2026-12-20）：[docs/handoffs/pmo-takeover-2026-12-20.md](./docs/handoffs/pmo-takeover-2026-12-20.md)
  - P1 App SDK ABI 1.0 草案深度架构评审：[docs/handoffs/p1-sdk-abi-draft-arch-review.md](./docs/handoffs/p1-sdk-abi-draft-arch-review.md)
  - P1 SDK B-01 / B-02 独立 QA（2026-12-20，Windows x64 PASS，具备 READY FOR JOINT REVIEW 技术条件）：[docs/handoffs/p1-sdk-b01-b02-qa-2026-12-20.md](./docs/handoffs/p1-sdk-b01-b02-qa-2026-12-20.md)
  - P1 Sync M2 Group B 与 WIN-SYNC-01 独立 QA（2026-12-20，分套件串行 PASS，App 连续三轮 2/2；真实 GC BLOCKED / NOT RUN，默认高并发观测待归因）：[docs/handoffs/p1-sync-m2-group-b-qa-2026-12-20.md](./docs/handoffs/p1-sync-m2-group-b-qa-2026-12-20.md)
  - Windows 11 x64 三仓独立基线 QA 实测报告（2026-12-20）：[docs/handoffs/windows-baseline-qa-2026-12-20.md](./docs/handoffs/windows-baseline-qa-2026-12-20.md)
  - Windows 11 x64 E2E 排障裁决报告（2026-12-20）：[docs/handoffs/windows-e2e-root-cause-2026-12-20.md](./docs/handoffs/windows-e2e-root-cause-2026-12-20.md)
  - P2 Baseline Collector 与 Windows 探针独立 QA（2026-12-20，指定范围 PASS，正式基线未运行）：[docs/handoffs/p2-baseline-and-win-probe-qa-2026-12-20.md](./docs/handoffs/p2-baseline-and-win-probe-qa-2026-12-20.md)
  - P1 A 类与 Windows WIN-01 独立 QA（2026-12-20 授权，12-21 实测：8/8 门禁、suite8 7/7、WIN-01 6/6、TS unit 25/25 PASS；B 类与 WIN-02..05 未覆盖，Sync 组 A BLOCKED）：[docs/handoffs/p1-class-a-and-win01-qa-2026-12-20.md](./docs/handoffs/p1-class-a-and-win01-qa-2026-12-20.md)
  - P2 Windows standard 首次采集失败归档（正式基线 BLOCKED；非已完成性能报告）：[docs/handoffs/p2-windows-standard-baseline-2026-12-20.md](./docs/handoffs/p2-windows-standard-baseline-2026-12-20.md)
  - P0 Hardening 证据台账：[docs/handoffs/hardening-ledger.md](./docs/handoffs/hardening-ledger.md)
  - Owner 签字决策记录：[docs/decisions-for-owner-review.md](./docs/decisions-for-owner-review.md)
- **已签发 Test Plans（APPROVED FOR TDD）**：
  - P1 跨仓真实消费者集成 Test Plan：[docs/test-plans/p1-consumer-integration.md](./docs/test-plans/p1-consumer-integration.md)
  - P2 性能与长时稳定性基线测量方案：[docs/test-plans/p2-performance-stability-baseline.md](./docs/test-plans/p2-performance-stability-baseline.md)
  - P1 SDK B-01 / B-02 Remediation Test Plan：[docs/test-plans/p1-sdk-b01-b02-remediation.md](./docs/test-plans/p1-sdk-b01-b02-remediation.md)
  - Windows Hardening Round 1 WIN-01 Test Plan（原签发记录；第⑥步 6/6 独立 PASS 见上述 QA 与台账）：[docs/test-plans/win-hardening-round1-terminate-process.md](./docs/test-plans/win-hardening-round1-terminate-process.md)
- **当前仓库状态**：Cargo Workspace（5 个 crate：`ipab-protocol`、`ipab-store`、`ipab-trust`、`ipab-session`、`ipab-kernel`）与三平台 CI（`.github/workflows/ci.yml`）已初始化并通过 `fmt`/`clippy`/`test`。

---

## 2. 不可妥协的核心架构不变量

实现时请严格遵守以下底线，切勿回流 0.2.x 的复杂度：

1. **零 TCP、零网络、零 Web 宿主**：仅监听本机 POSIX UDS / Windows Named Pipe；绝不引入端口、Bearer Token、Origin/CORS、CSP 或发现文件；端点由 `canonical(stateDir)` 128 位哈希确定性计算，支持 `--state-dir` 多实例并行隔离。
2. **控制面 / 数据面 / 事件面清晰分离**：
   - 控制面：`POST /v1/<domain>/<action>`（19 个正交方法，纯 JSON，无 JSON-RPC 2.0 外壳，闭合对象，无可选三态字段，`U64` 一律字符串编码）；
   - 数据面：`GET`/`POST /v1/content/file`（原生单段 `Range` 206）+ `GET`/`POST /v1/content/car`（CARv1）；
   - 事件面：`GET /v1/events`（标准 SSE，统一 `Cursor = <boot>:<sequence>` 与所有查询快照水位共享同一发布序列）。
3. **无上传租约表 / 无事务表的写屏障代际 GC**：严禁回退为“仅按首块写入时间的固定 TTL”；必须按 §4.5 实现活动操作保根 + 完成后 1 小时暂存 + `probe` 原子加保护 + 写屏障标记。
4. **冷热双层离线授信（零时钟依赖）**：冷 `Owner Root JWK` 仅签 `Roster`（纯扩编只升 `generation` 不升 `epoch`，既有批准 100% 保留；移除/换钥同时升 `generation` 与 `epoch`）；设备热钥仅签 `Decision`（含 32 字节 RFC 8785 JCS 撤销屏障 `barrier`）；授信库与内容树物理隔离。
5. **100% 字节级对齐现有 `@ipab/bundle`**：`.bundle.yaml` 五字段（`title`、`description`、`entry`、`type`、`preview`）与 `TID = CIDv1(dag-cbor, sha2-256(normalizeBundleType))`（含互操作向量 `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`）。

---

## 3. 分阶段实施路线（供新会话按序推进）

### Phase 0：Golden Test Vectors（首要任务，先锁跨语言字节级对齐）
- 在 `spec/golden-vectors/` 生成并固化确定性 JSON 测试向量（必要时对照 `../ipab/packages/bundle` 验证）：
  - UnixFS v1 文件切块（空文件、256 KiB 边界、174/175 块多层树）、平铺目录与 256 KiB HAMTShard 阈值两侧 CID；
  - `@ipab/bundle` 清单规范化与 `TID`（canonical DAG-CBOR）；
  - Ed25519 JWK RFC 7638 指纹、`Roster`（`generation`/`epoch`）与 `Decision` JWS、RFC 8785 JCS `B(G, L)` 屏障摘要。

### Phase 1：`crates/ipab-protocol`
- 实现 §3、§4.2、§5、§6、§7、§8 全部强类型线型（`U64`、`Cid`、`Path`、`Target`、`Cursor`、`Node`、`Condition`、`Change`、`Process`、`Detail`、`Failure` 等）；
- 实现严格 JSON 反序列化约束（闭合对象、拒重复键/非法数字、`Path` 与 `Range` 校验）及全部 `ErrorCode` ↔ HTTP 状态码映射；
- 单元测试覆盖边界与非法输入拒绝。

### Phase 2：`crates/ipab-store`
- 本地块存储（`raw` + `dag-pb` ≤ 2 MiB，含完整性索引与磁盘配额）；
- UnixFS v1 编码/解码、`Range` 沿 `blocksizes` 跳跃读、CARv1 流式读写与闭包校验；
- `@ipab/bundle` 清单解析与 `TID` 推导（通过全部 Phase 0 Golden Vectors）；
- `content.probe`（`missing`/`partial`/`complete`）、单写者队列 `content.commit`（前缀树合并 + CAS + 崩溃原子恢复）；
- §4.5 写屏障代际 GC 与暂存保护。

### Phase 3：`crates/ipab-trust`
- 独立事务存储与只读冷根公钥加载；
- RFC 7515/8037 严格 Ed25519 JWS 验签（验证原始 ASCII 段，不重排 JSON）；
- `Roster`（`generation`/`epoch` 扩编 vs 收缩重置）与 `Decision`（per-issuer 计数 + RFC 8785 JCS `barrier`）；
- 实现 `trust.inspect` / `install` / `evaluate` / `apply` / `list` 及乱序投递枚举测试。

### Phase 4：`crates/ipab-session`
- 三平台进程树监管（Unix 独立进程组 + exec 错误管道；Windows 挂起创建 + `KILL_ON_JOB_CLOSE` Job Object）；
- 安全物化只读运行目录（防符号链接逃逸/大小写碰撞）+ 最终启动验权与授信变更串行化；
- stdin/stdout NDJSON 透明信封代理（每会话/全局等待者限额、乱序应答、超时清理）；
- 256 KiB 二进制 `stderr` 内存环（绝对字节偏移，绝不写盘或写内容树）+ 短效退出墓碑。

### Phase 5：`crates/ipab-kernel`（Daemon 二进制）
- §2.1 三平台确定性 `--state-dir` 端点计算、独占锁、符号链接/sticky-bit/DACL 检查与双向 peer UID/SID 鉴权；
- §2.2–§2.3 基于 `tokio` + `hyper` 的严格 HTTP/1.1 子集路由、分类并发限额、独立探活槽、128 MiB 全局块内存预算与 OS 背压；
- §6 统一发布序列与有界 SSE 事件环（`Cursor`、`Last-Event-ID` 回放与 `409` 缺口报告、15s `events.checkpoint`、慢订阅断流）。

### Phase 6：`conformance/` 跨语言黑盒一致性套件
- 完整落地 §9 规定的 5 组黑盒验收用例，并在 GitHub Actions Linux / macOS / Windows 三平台矩阵全绿。

### Phase 7：分发与 TypeScript 访问层集成
- CI 交叉编译多平台单二进制（`darwin-arm64/x64`、`linux-x64/arm64-gnu`、`win32-x64/arm64-msvc`），发布为 **npm `optionalDependencies` 分平台二进制包**（零 `postinstall` 脚本）+ GitHub Releases 附 SHA256SUMS；
- 在 TS 侧提供薄客户端 `@ipab/kernel-client`（`node:http` `socketPath` + 按需拉起 `ipab-kernel`）接入 `@ipab/cli`、MCP Server 与独立 HTTP/Browser Gateway。

---

## 4. 建议新会话的第一步

直接从 **Phase 0（`spec/golden-vectors/`）+ Phase 1（`crates/ipab-protocol`）** 启动：先生成并核对全部跨语言 Golden Vectors，再落地 `ipab-protocol` 全部闭合线型与校验单测。
