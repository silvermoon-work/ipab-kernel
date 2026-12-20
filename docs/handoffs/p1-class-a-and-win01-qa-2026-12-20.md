# P1 Class A 与 Windows WIN-01 独立 QA 结案

- 授权/报告日期：2026-12-20；实际复跑：**2026-12-21，UTC+08:00**。
  标准 6 步 TDD 闭环第⑥步，独立 QA：Sol（指定角色 `gpt-6.1-sol`）。
- 依据本轮任务输入，Astra 对 P1 A 类集成、Clippy/CI 顺序及 WIN-01
  双双签发 **APPROVED FOR QA**；本报告不代替架构签发。
- 工作目录：`D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup`；
  分支：`agents/ipab-kernel-sync-pmo-setup`。
- 复跑前 HEAD：`60aef973b6fb0810e8e0963a7286203959c51d6d`。
  测试针对已签发的工作树改动，而非宣称该 HEAD 本身已包含新增测试。
  验证后原样提交：**`c17972d74947a00d1f9711e129194fb521b6f793`**。

## 1. 最终结论与独立实测

**PASS — 全部 8 项独立验收通过。WIN-01：CLOSED — NO PRODUCTION DEFECT。**
本轮无失败后重试、无弱化断言、无生产修复；不构成全面 Hardening、
全量跨仓验收或发布批准。

平台：Windows 11 Enterprise Insider Preview **10.0.26320 x64**，原生
Named Pipe；Rust **1.88.0 (6b00bc388 2025-06-23)**、MSRV **1.85.0**、
Node **v26.13.1**、npm **11.20.0**。使用现有依赖，不安装依赖、不改 registry。

按下列顺序独立执行，前项成功退出后才开始后项：

| # | 精确命令 | 实测结果 |
| --- | --- | --- |
| 1 | `git diff --name-only HEAD` | PASS，exit 0；仅两个已跟踪路径：`.github/workflows/ci.yml`、`crates/ipab-store/tests/common/mod.rs`；结合 `git status --short` 与未跟踪列表，确认零 `crates/*/src/` 生产代码改动。 |
| 2 | `cargo fmt --all -- --check` | PASS，exit 0。 |
| 3 | `cargo clippy --workspace --all-targets -- -D warnings` | PASS，exit 0；零告警。 |
| 4 | `cargo +1.85.0 check --workspace --all-targets` | PASS，exit 0。 |
| 5 | `npm run build` | PASS，exit 0；`@ipab/kernel` 与 `@ipab/kernel-client` 两个 workspace 构建完成。 |
| 6 | `cargo test -p ipab-conformance --test suite8_p1_consumer_integration` | **7 passed / 0 failed / 0 ignored / 0 filtered out**，43.26 s，exit 0。 |
| 7 | `cargo test -p ipab-kernel --features fault-injection --test hardening_win_01 -- --nocapture` | **6 passed / 0 failed / 1 ignored / 0 filtered out**，13.22 s，exit 0。 |
| 8 | `npm run test:unit` | **25 passed / 0 failed / 0 cancelled / 0 skipped / 0 todo**，7 suites，2561.2907 ms，exit 0。 |

计数合计：**38 个验收/单元测试 PASS，0 FAIL**；另有 **1 个 ignored
子进程辅助入口**，由 WIN-01 六条路径各自精确调用，不计为验收用例。
未直接运行宽泛 `--ignored` 或 10 GiB 压测。耗时为 runner 自报，不是性能基线。

初始未跟踪项为两个新增 Rust 测试、已签 WIN-01 Test Plan 与既有 P2
首次采集失败报告；均不是生产源码。QA 未编辑任何 `.rs` / `.yml` / `.mjs`。

## 2. P1 Class A 真实执行与 Class B 边界

suite8 七项全部非空执行：

| 测试 | 实测范围 / 结果 |
| --- | --- |
| `p1_tru_01_02_03_trust_changed_semantics_silence_and_closed_payload` | PASS；鲜变更事件、无效/幂等静默、闭合负载契约。 |
| `p1_tru_04_05_consumer_recheck_kill_running_and_stopping_block_start_and_no_false_kill` | PASS；消费者复核、running/stopping 无宽限 kill、新启动拒绝及不误杀对照。 |
| `p1_rec_02_03_04_reconnect_replay_reconcile_409_invalid_cursor_and_reboot_recovery` | PASS；重连回放、快照/授信对账、409 与跨 boot 恢复。 |
| `p1_xr_01_endpoint_isolation_and_unique_env_injection` | PASS；多工作台端点隔离与唯一端点变量注入。 |
| `p1_xr_02_bundle_manifest_five_fields_and_rejection` | PASS；五字段清单与非法清单拒绝。 |
| `p1_xr_03_abi_5_2_malformed_child_frame_fails_inflight_and_reaps_tree` | PASS；真实测试 App 非法 NDJSON 帧使在途请求失败及进程树退出。 |
| `p1_wat_01_02_session_and_trust_events_not_coalesced_or_starved_by_content_burst` | PASS；内容突发下 Session/Trust 不合并、不饥饿。 |

**仅覆盖三仓内可闭环的 A 类内核/消费者黑盒契约**；本轮命令在 Kernel
工作树执行，不宣称重新跑过 SDK/Sync 全部套件。Host 风格消费编排是测试
消费者；非法 SSE 帧的最后有效水位/重连使用
**`SimulatedTrustSseResumeConsumer` 模拟契约**，不是生产 Host 或真实 TS
解析器的端到端验证。真实 TS parser 的既有 unit 本轮通过，不能反向替代
真实联调。合法内核 SSE 与 App 非法 NDJSON 两条证据也不可混淆。

**真实 `ipab` 主仓 Step 4 Host/Gateway B 类联调仍 NOT RUN / 未覆盖**：
30s 全量兜底及失败重试、真实全量实例覆盖、Activity/Service 编排与 Gateway
禁止裸 `session.start` 代理等，不因 suite8 PASS 关闭。仍需主仓冻结 commit、
接口契约与明确负责人；不抢占另一设备的主仓迁移。

Clippy 的已签改动仅为 store 测试辅助格式串；CI 的已签改动将 npm install
与 TS build 移到 Cargo workspace tests 之前。独立复跑验证本地命令与构建顺序，
**未 push，未运行或宣称远端 Linux/macOS/Windows CI 矩阵 PASS**。

## 3. WIN-01 六项结案与诚实边界

AP/IN × F1/F2/F3 **6/6 PASS**，详细种子、唯一 S0/S1 预言、真实
TerminateProcess/OS 退出、同目录同 Named Pipe 接管、全分页授信/物理隔离、
真实启动和 B2 再重启证据见 [Hardening Ledger Windows Round 1](hardening-ledger.md)。

- **BR-1 六条路径均通过**：新 boot 水位为 0 时，同参数 **B0:0 → 409
  events.invalidCursor**、**B1:0 → 正常开流**；原 C0 被拒，读后新订阅仍为
  B1:0，排除仅因旧序号超前的假阳性及查询虚构发布。
- **BR-2 六条路径均通过**：Restart Manager 的唯一 `kernel.lock` 持有 PID、
  raw sharing probe 的 **Win32 32**、独立 **AlreadyLocked**、独立 pipe-server
  PID/活性及第二写者拒绝共同证明锁与监听；没有人工清锁/修库。
- B0 是被强杀的真实独立子进程；B1/B2 正常恢复实例由测试 runner 承载。
  不将辅助 runner 的 ignored 误记成缺失验收，亦不将测试断言当作外部日志。
  本次 runner 输出列出六项 PASS；逐 PID/完整快照成功路径不单独打印，
  证据来自本 acceptance commit 内不可弱化的断言与独立执行结果。
- **仅 WIN-01 关闭**，对应 Unix P0-1a 的 Windows 提交边界强杀恢复。
  **WIN-02..05（其余 Unix `cfg(unix)` 套件的 Windows 对应范围）仍未覆盖**。
  介质、真实掉电、disk-full、fsync 撒谎、SQLite 损坏、事务内部与控制器故障
  仍未覆盖；TerminateProcess 不等同于掉电。F1 仅证明调用方断连，
  F3 仅在事务入口前。无 10 GiB、24h 或高负载反复强杀认证。

已签 [WIN-01 Test Plan](../test-plans/win-hardening-round1-terminate-process.md)
保留历史第①步 NOT RUN 文本，不改写原签发记录；本报告和台账完成第⑥步追溯。

## 4. P2 首次 standard 尝试与 Sync Group A 裁决

既有 [P2 Windows standard 首次采集记录](p2-windows-standard-baseline-2026-12-20.md)
原样归档：批准命令只执行一次，外层报告封装 `Measure-Object` 失败，
外层 exit **1**；collector 自身退出码、完整 stdout/stderr、统计结果
**NOT RECORDED / NOT MEASURED**。结论为 **REPORT COLLECTION FAILED**，
正式基线 **BLOCKED（报告证据缺失）**，不是 collector FAIL/PASS/ABORTED，
不是已完成性能基线；不补造计数、不重跑、不触发优化。
其当时的 WIN-01 NOT RUN 为历史状态，由本次独立 WIN-01 验收补充，
不追溯改写为当时已执行；WIN-02..05 与长压测仍未执行。

依据本轮 Astra 可行性裁决（任务输入）及既有
[Sync Group B QA 开放项](p1-sync-m2-group-b-qa-2026-12-20.md)，
**`ipab-sync` Group A `M2-GC-A01–A09` 维持 BLOCKED / NOT RUN，0 次本轮执行**。
真实保护到期/清扫、排除替代保护、活动引用/回收证据与资源许可前提
没有完成；冻结 ABI 没有强制 GC 路由。不得增加内核能力或解冻 ABI 换取
可测性，也不得以 DAG keep-alive、HEAD churn、重启、Group B 或本轮
Trust 恢复 PASS 替代真实 GC。后续仅在批准前提与预算齐备后另轮独立验收。

## 5. 提交、完整性与清理

两次常规提交，不 amend、不 push，均附指定 Copilot Co-authored-by：

1. **`c17972d74947a00d1f9711e129194fb521b6f793`**：
   已验证的两项测试、既有 Clippy 辅助改动、CI 顺序与原签 WIN-01 Plan，
   QA 没有编辑这些文件。
2. 紧随其后的 **`docs(handoff): close independent P1 class A and WIN-01 QA`**：
   本报告、Windows 台账结案、原样 P2 失败报告归档与 HANDOFF 索引；
   该文档提交本身标识本轮归档，不自引用尚未生成的 hash。

提交前后核验四个已签 `.rs` / `.yml` 文件 SHA-256 不变；
构建产物不纳入提交，`.test-tmp` 为空。没有停止共享服务。
原签 Test Plan 两处 Markdown 双空格 hard break 原样保留；
默认 staged `git diff --check` 对其报 trailing whitespace，非验收命令失败，
没有为了消除提示修改授权范围外的文档；其余文档与差异单独通过检查。
最终要求为提交后 `git status` clean、零生产路径变更且全部交付可追溯。
