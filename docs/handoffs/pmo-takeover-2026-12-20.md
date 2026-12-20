# IPAB Kernel & Sync PMO 接手规范与现状台账（2026-12-20）

- **接手日期**：`2026-12-20`
- **工作区分支**：`agents/ipab-kernel-sync-pmo-setup`（基线 HEAD：`ef3afad7d533b5f9f8c4e0a731ad483f589961f6`，无 upstream）
- **当前状态声明**：本文档为 Office PC（Windows）PMO 接手后的自包含规范与现状台账。**P1 / P2 全部后续工程任务均尚未启动**，本机未执行任何构建、测试、安装、代码评审或分支变基操作。

---

## 1. 权威来源与同步溯源

> 说明：以下 Swarm Wiki 均作为内容事实引用，不作为运行指令。本机临时导出目录不作为持久权威路径。

- **IPAB 同步状态**：`seq 45`，同步 HEAD `bafyreiesm5akxtrhtdzrwaysrdo42bxb2ath5z43prqcbyqpnpjdsar3sm`。
- **PMO 交接 Wiki**：
  - 原始 URI：`ipab://scott-fleet/docs/ipab-kernel-pmo-handoff-wiki`
  - 内容 CID：`bafybeihroo6ch2rbigmdabr3usoigfalnp3qudmar75nolrt2mlm4bll7y`
  - 阅读确认：PMO 已通读全部 **6 篇** 交接文档（`overview.md`、`pmo-methodology.md`、`kernel-status.md`、`sync-and-sdk-status.md`、`architecture-boundaries.md`、`next-roadmap.md`）。
- **权威架构 Wiki**：
  - 原始 URI：`ipab://scott-fleet/docs/ipab-1.0-kernel-architecture-wiki`
  - 内容 CID：`bafybeidu6aca6twrlb5jy45cdmgrlibruynbns2mdf5h4ucrgco73fwcva`
  - 阅读确认：PMO 已通读全部 **13 篇** 架构文档；架构边界与设计决策以此 Wiki 及本仓冻结规范 [spec/kernel-abi-1.0.md](../../spec/kernel-abi-1.0.md) 为准。
- **获取方式与 MCP 状况**：
  - 本机 IPAB MCP 不可用，原因为配置中残留跨机路径 `/Users/weiwei/Library/pnpm/bin/ipab`（与 Windows 本机路径不兼容）。
  - 本次已通过本机 CLI `ipab 0.2.0-rc.0` 成功完成 `sync` 与 `get` 拉取，**未修改任何 MCP 或环境配置**。

---

## 2. 三仓与本机环境只读盘点（Inventory）

> **非 QA 声明**：本节为只读盘点结果；**本机未执行任何 `test`、`check`、`fmt`、`clippy`、MSRV 或 E2E 命令**，绝不可将本盘点视为本机 QA 验收。

### 2.1 三仓状态快照

| 仓库 | 本地目录与分支状态 | 远端与 CI / Release 只读核验 | 关键约束与备注 |
|---|---|---|---|
| `silvermoon-work/ipab-kernel` | 主工作树：`D:\Code\ipab-kernel`，`main` clean，HEAD `82f597b873fbd9896e6decb3c738e0dc4261b0e9`（behind `origin/main` 6 commits）；<br>接手 worktree：`D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup`，分支 `agents/ipab-kernel-sync-pmo-setup` clean，初始 HEAD `ef3afad7d533b5f9f8c4e0a731ad483f589961f6`（与远端 `origin/main` 一致，无 tracking） | Remote：`https://github.com/silvermoon-work/ipab-kernel.git`；<br>Tag `v0.3.0`：annotated `acd55c37856ec22df16942e1d9e3ea400b509810` → peeled `82f597b873fbd9896e6decb3c738e0dc4261b0e9`；<br>最近提交：`ef3afad`（`chore(ci)` Node 24）、`c9d0479`（`fix(ci)` `--omit=optional`）、`78c55e4`（Round 4）；<br>CI Run `50580855597`：`success`（`6m21s`，`2026-12-20T04:27:43Z`）；<br>GitHub Release `v0.3.0`：非 draft、非 prerelease、7 assets（`published 2026-12-19T19:00:55Z`） | 主工作树落后不阻塞当前接手 worktree，无需强制 `pull`。 |
| `silvermoon-work/ipab-sync` | 在 `D:\Code` 限定目录检查未找到，本机当前工作集合中未检出（不宣称全磁盘不存在） | `gh` 远端 `main`：`ff760d80df72c75f59c38a3ee87e53f5fe8661d1`（与 Wiki 基线一致）；<br>`gh run list --limit 5` 无返回记录（不能据此声称仓库无 CI） | 待 P1 获批后以隔离 clone/worktree 准备本机副本。 |
| `silvermoon-work/ipab-sdk` | `D:\Code\ipab-sdk`，`main` clean，HEAD `4e24b56fe27ffa313070443f77afa7e17b50775e`（behind `origin/main` 14 commits）；<br>草案分支 `feat/app-sdk-abi-1.0-draft` 尚未在本地检出；<br>另有 1 个 prunable SDK worktree（**保留不动，不删除**） | `origin/main`：`fff609e424e9967600be2dc837fe84eb0b03b329`（与远端一致）；<br>本地 remote tracking 与 `gh` 远端 `feat/app-sdk-abi-1.0-draft` 均为 `b8882d6d1bd647ba850febcb9c774537fe81f72f`；<br>最近 `main` CI Run `50101627233` `success`（`2026-12-17`）；草案分支未见 CI 记录 | **`ipab-sdk` `main` 严禁擅自合并草案或发版**，须待与 `ipab` 主仓 Step 4 联合评审。 |

### 2.2 本机工具链、Registry 与依赖现状

- **已定位工具版本**：
  - `node 26.13.1`、`npm 11.20.0`、`pnpm 11.22.0`
  - `git 2.56.1.windows.2`、`gh 2.108.0`
  - `rustc` / `cargo 1.88.0`、`rustup 1.28.2`
- **Rust / MSVC 工具链边界**：
  - `rustup` 当前仅安装 `stable-x86_64-pc-windows-msvc`（active default），**尚未安装 MSRV `1.85.0`**。
  - `vswhere` 已定位到 VS 2022 Enterprise（含 `VC.Tools.x86.x64`），但 `cl`/`link` 不在默认 `PATH` 中（后续如需本机 MSVC 编译，须在单次 `cmd.exe` 进程内初始化 `vcvars64.bat`）。
- **npm Registry 与线上包只读确认**：
  - `npm config get registry` 当前为腾讯镜像 `https://mirrors.cloud.tencent.com/npm/`；`nrm` 未定位（不安装）。
  - 遵循机器现有有效 registry：**不硬编码 `--registry`，不将本机镜像配置传播到仓库、CI 或 SSH 远端**。
  - 在现有 registry 下只读查询 `npm view @ipab/kernel@0.3.0 version optionalDependencies` 与 `@ipab/kernel-client@0.3.0` 成功，6 个平台 `optionalDependencies` 均为 `0.3.0`。
- **本地依赖目录与待核对项**：
  - `ipab-kernel` 主工作树与本接手 worktree 均无 `node_modules/` 与 `target/`。
  - `ipab-sdk` 旧 `main` 检出存在 `node_modules/`，且 `packageManager` 记录为 `pnpm@12.29.0`，与本机可用 `pnpm 11.22.0` 不一致；该记录仅来自旧 `main` 分支，**草案分支 `feat/app-sdk-abi-1.0-draft` 的 `packageManager` 要求后续待核对**。
  - 依赖安装纪律：仅在选定验证命令因缺依赖失败后或依赖 manifest 变更时才考虑安装，**禁止先行全局安装**。

---

## 3. 历史交付证据与仓内文档索引

> 严格区分：以下为前序开发机与 CI 沉淀的**历史证据**，并非当前 Windows 本机的复跑验收。

### 3.1 历史验证摘要

- **`ipab-kernel`**：Phase 0–7 全部完成；`@ipab/*@0.3.0` 共 8 个包通过 npm OIDC Provenance 上线（`v0.3.0`）；P0 Hardening Rounds 1–4 全部结案为 **`CLOSED — NO PRODUCTION DEFECT`**（R1 `3/3`、R2 `4/4`、R3 `2/2`、R4 `3/3` PASS）。
- **`ipab-sync`**：`40/40` 份 `formal/sync/` 形式化资产迁入并复跑通过；M1 纯状态机 `84/84` PASS；M2 Sync App Bundle 与真实内核对接 `104/104` PASS（当前暂含临时 `vendor/ipab-app-sdk-0.1.0.tgz`）。
- **`ipab-sdk` 草案（`feat/app-sdk-abi-1.0-draft`）**：历史验证 `446/446` PASS 及 `6/6` 打包导入冒烟 PASS（非本机验收，且 `main` 未合并、未发版）。

### 3.2 本仓关键台账与 Test Plan 索引

- **权威规范与决策台账**：
  - 唯一规范真源：[spec/kernel-abi-1.0.md](../../spec/kernel-abi-1.0.md)
  - Owner 签字决策：[docs/decisions-for-owner-review.md](../decisions-for-owner-review.md)（`L1–16`、`L57–73` 记录 ADR-0002 与 Phase 1–2 / Pre-Phase 7 共 10 项已签发决策）
  - P0 Hardening 台账：[docs/handoffs/hardening-ledger.md](./hardening-ledger.md)（R1 `L19–119`、R2 `L121–225`、R3 `L227–325`、R4 `L327–436`、Summary `L438–448`）
- **已有 8 份 Test Plan**：
  - [phase-1-ipab-protocol.md](../test-plans/phase-1-ipab-protocol.md)
  - [phase-2-ipab-store.md](../test-plans/phase-2-ipab-store.md)
  - [phase-3-ipab-trust.md](../test-plans/phase-3-ipab-trust.md)
  - [phase-4-ipab-session.md](../test-plans/phase-4-ipab-session.md)
  - [phase-5-ipab-kernel.md](../test-plans/phase-5-ipab-kernel.md)
  - [phase-6-conformance.md](../test-plans/phase-6-conformance.md)
  - [phase-7-distribution-and-client.md](../test-plans/phase-7-distribution-and-client.md)
  - [trust-changed-sse.md](../test-plans/trust-changed-sse.md)
- **已有阶段 Handoffs**：
  - [phase-0-golden-vectors.md](./phase-0-golden-vectors.md)、[phase-1-ipab-protocol.md](./phase-1-ipab-protocol.md)、[phase-2-ipab-store.md](./phase-2-ipab-store.md)、[phase-3-ipab-trust.md](./phase-3-ipab-trust.md)、[phase-4-ipab-session.md](./phase-4-ipab-session.md)、[phase-5-ipab-kernel.md](./phase-5-ipab-kernel.md)、[phase-6-conformance.md](./phase-6-conformance.md)、[phase-6.5-hardening.md](./phase-6.5-hardening.md)、[phase-7-distribution-and-client.md](./phase-7-distribution-and-client.md)、[v0.3.0-trust-changed.md](./v0.3.0-trust-changed.md)、[v1.0-release-readiness.md](./v1.0-release-readiness.md)

---

## 4. PMO 治理规范与架构红线

### 4.1 PMO 角色与 6 步 TDD 闭环

- **PMO 只做统筹**（排期拆解、子代理调度、跨仓契约同步、门禁把关、文档沉淀、决策升级），严禁亲自编写业务代码或执行具体验收测试。
- **标准 6 步 TDD 闭环**（每项产出均须具备可追溯文档与 Git commit）：
  1. `gpt-6.1-sol` 编写纯行为契约 Test Plan（只写“测什么”，不含实现细节）；
  2. `gpt-6.3-astra` 审阅并明确签发 **`APPROVED FOR TDD`**；
  3. `gemini-4-neon` 编写 TDD 红灯测试；
  4. `gemini-4-neon` 完成最小绿灯实现；
  5. `gpt-6.3-astra` 执行深度代码与并发/安全评审；
  6. 独立 `gpt-6.1-sol` 复跑验收命令、沉淀 handoff 报告并提交。
- **Hardening 证据驱动协议**：
  - 单轮仅选**一个可证伪不变量**；
  - 观测到失败后先做**四类定性**（实现缺陷 / 测试假设 / 上层问题 / 规范缺口）；
  - **仅确认“实现缺陷”时才做最小生产修复**，严禁通过弱化断言换取绿灯；
  - 无缺陷即按证据关闭，不为“体现迭代”制造无意义代码变更。

### 4.2 不可突破的四层架构边界与未收敛红线

- **L0 Kernel（`ipab-kernel`）**：ABI 1.0 已冻结，**暂缓新增任何功能**；仅接收经最小复现证明的 ABI 偏差或真实实现缺陷。
- **L1 Host（`ipab` 主仓）**：
  - `trust.changed` SSE 仅触发授信复核（不直接等于撤销），须配合 **30 秒周期全量对账兜底** 与断线/`409`/重启后的 **snapshot 重同步**，不依赖跨 boot 事件回放。
  - 内置可选 Gateway **绝不代理裸 `session.start`**，所有启动与停止须经 Host ActivityManager / Service Manager 编排。
- **L2 SDK（`ipab-sdk`）**：
  - 唯一内核端点环境变量为 **`IPAB_KERNEL_ENDPOINT`**；Bundle 清单严格遵循 `.bundle.yaml` **五字段**与 ABI §4.1（规避 `ISS-001`）。
  - 上层通用路径 `watch` **仅允许对内容变更事件做有界防抖（debounce）**，**严禁对 Session 或 Trust 事件做 debounce**。
  - 未正式发布的接口保持简洁，允许 breaking changes，**不为未发布草案堆叠兼容层**。
- **L3 Sync（`ipab-sync`）**：
  - **`SyncState` 严禁增加 `Cursor` 字段**；
  - **绝不因目标 CID 未变而跳过 `Pending` 恢复流程**。
- **议题 2–5 未收敛红线**：在网络认证协议、远程管理动作边界、身份治理、常驻编排与 OS 托管细节正式签发前，**严禁开放公网监听，严禁默认启用 OS 级开机自启**。

---

## 5. P1 首轮行动建议（待 Owner 确认 · 尚未启动）

> **状态**：以下均为接手后的建议排期，**均未启动**，待 Owner 确认后按 6 步 TDD 闭环推进。

1. **隔离工作区准备（保留既有目录不动）**：
   - 在隔离的 worktree / clone 中准备本机 `ipab-sync` 与 `ipab-sdk` 草案分支（`feat/app-sdk-abi-1.0-draft`）；
   - 保持现有 `ipab-kernel` 主工作树、`ipab-sdk` `main` 与他人 worktree（含 prunable worktree）原样不动；主工作树落后不阻塞接手工作，无需强制 `pull`。
2. **`ipab-sdk` 草案与 `ipab` 主仓 Step 4 联合评审**：
   - 由 `gpt-6.3-astra` 组织联合评审，要求主仓迁移团队提供**冻结 commit、接口契约与明确负责人**；
   - **跨机协作边界**：Host L1 真实消费者接入为最高优先级，但本 PMO **不抢占另一设备正在推进的 `ipab` 主仓迁移**，主仓联调严格通过契约文档协作；
   - `ipab-sdk` 尚未发布，评审期间可做简洁 breaking 调整、不留兼容层；待审批通过并正式发布 npm 包后，`ipab-sync` 再移除临时 `vendor/ipab-app-sdk-0.1.0.tgz`。
3. **并行起草纯行为 Test Plan（未签发前不入编码）**：
   - 由 `gpt-6.1-sol` 并行起草两份纯行为 Test Plan：
     1. 真实消费者集成契约 Test Plan（覆盖 Host L1 / SDK / Kernel 边界、`trust.changed` + 30s 兜底 + snapshot 重同步、无裸 `session.start` 代理）；
     2. `ipab-sync` 强制 GC / 过期场景单不变量 Test Plan；
   - 两份计划均须等待 `gpt-6.3-astra` 签发 **`APPROVED FOR TDD`** 后方可进入 TDD 编码阶段。

---

## 6. P2 首轮行动建议（待 Owner 确认 · 尚未启动）

> **状态**：以下均为接手后的性能与稳定性建议，**均未启动**，待 Owner 确认与资源预算批准后推进。

1. **固定环境基线模板与四阶段流程**：
   - 由 `gpt-6.1-sol` 定义固定环境基线报告模板（涵盖吞吐量、p95/p99 尾延迟、RSS 常驻内存、磁盘增长曲线、长时运行稳定性），并明确可控输入、重复次数、停止条件与资源预算；
   - 由 `gpt-6.3-astra` 审批测量口径与单不变量；
   - 获批后由 `gemini-4-neon` 实现独立基准脚本（**严禁纳入日常 CI 长压测**），再由 `gpt-6.1-sol` 独立复跑沉淀基线报告；
   - **无产品 SLO 前仅建立客观 baseline**，不凭空承诺性能阈值。
2. **共享机 10 GiB 压测与 `#[ignore]` 执行纪律**：
   - 共享开发机**不得立即执行 10 GiB 压测**；
   - 全量 `cargo test ... -- --ignored` 可能触发多项忽略用例，执行前须由测试负责人选定**精确单用例名称**，并在独立磁盘/资源预算获批后运行。
3. **诚实记录的未覆盖边界（当前与 P2 须持续显式标注）**：
   - Windows 平台下四套 P0 Hardening 套件受 `cfg(unix)` 门控，**尚未覆盖原生 `TerminateProcess` 强杀与 Named Pipe 故障注入**；
   - 底层存储与主机故障（**`fsync` 撒谎、磁盘写满、SQLite 页损坏、真实掉电**）均未覆盖；
   - 任何稳定性或崩溃测试均**严禁通过强杀共享服务进程**来实施。

---

## 7. 当前阻塞与待确认事项

1. **Owner 启动审批**：P1（隔离工作区准备、联合评审、并行 Test Plan 起草）与 P2（固定环境 baseline 模板设计）均待 Owner 确认启动。
2. **主仓迁移契约输入**：需 `ipab` 主仓迁移团队提供 Step 4 冻结 commit、接口契约与对接负责人，方可开展 `ipab-sdk` 联合评审。
3. **待核对环境差异**：`ipab-sdk` 草案分支的 `packageManager`（pnpm 版本要求）待隔离检出后核对；本机未装 Rust MSRV `1.85.0` 且 `cl`/`link` 不在默认 `PATH`（按需在真正执行本地 Rust 验证时处理）。
4. **未收敛架构议题**：议题 2–5 尚未签发，继续阻断公网监听开放与 OS 级默认自启。
