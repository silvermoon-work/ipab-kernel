# P2 Baseline Collector 与 Windows Readiness Probe 独立 QA（2026-12-20）

- **执行角色**：独立 QA 负责人 Sol；标准 6 步 TDD 闭环第⑥步。
- **前置授权**：Astra 对 `6238bae` 签发 `APPROVED FOR QA`（依据本次任务授权）。
- **实测时间**：2026-12-20，约 19:24–19:29（UTC+08:00）；报告随后归档。
- **工作目录**：`D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup`。
- **分支 / 受验 HEAD**：`agents/ipab-kernel-sync-pmo-setup` / `6238baefb8e45e8170d7a52098ac6c216e5713dc`。
- **最终结论**：**本次指定范围 QA PASS（有明确覆盖边界）**。10 项指定检查均符合预期；这是探针正向串/并行回归、预算拒绝门禁及 smoke 脚本自检通过，**不是正式 P2 性能基线 PASS，不是 Windows 全覆盖，也不是全仓门禁全绿**。
- **补充检查**：严格 clippy **FAIL**（既有测试辅助代码告警）；JS 真实 E2E **BLOCKED / 命令失败**（非提权 `icacls /setowner` 限制）。未修复、未豁免。

## 1. 冻结范围与环境

初始 `git status --short` 和暂存区均为空。独立执行：

```text
git diff --name-only 8f616ff..HEAD
```

exit 0，全部变更为：

```text
HANDOFF.md
conformance/tests/common/mod.rs
crates/ipab-trust/tests/listing_pagination.rs
docs/handoffs/windows-e2e-root-cause-2026-12-20.md
scripts/p2-baseline.mjs
```

**零 `crates/*/src/` 生产代码改动**。本轮仅新增本报告并补充 `HANDOFF.md` 索引，不修改源码、测试或脚本。

| 项目 | 实测 |
|---|---|
| OS | Windows 11 Enterprise Insider Preview，`10.0.26320`，x64 |
| CPU | Intel Core i9-10900X @ 3.70 GHz，Node 报告 20 个逻辑核心 |
| 总内存 | 34,140,872,704 bytes（约 31.8 GiB） |
| 默认 Rust / Cargo | rustc `1.88.0`；cargo `1.88.0` |
| MSRV | `cargo +1.85.0 check` 成功 |
| Node / npm | `v26.13.1` / `11.20.0` |
| IPC / ABI | Windows Named Pipe / `1.0.0`；内核自报 `ipab-kernel 0.3.0` |
| smoke 二进制 | 工作树既有 `target\debug\ipab-kernel.exe`，debug，14,338,560 bytes |
| 二进制 SHA-256 | `4E63099C6907F65D9C555E2CE555D0C86D4F5A239381EE75157ACD031CB7B933` |

本轮未额外执行 release 构建；复用既有二进制与 JS `dist`。脚本记录的 `gitCommit` 是工作树 HEAD，不能单独作为既有二进制的构建溯源证明。环境并非独占固定性能测量环境，另有其他工作树进程活动。历史报告提及 Node `26.15.0` 偏差；本工作树不存在 `.node-version`，独立读取返回找不到文件，因此不将历史版本要求误记成本工作树已确认的版本门禁。

## 2. 指定命令逐项实测

下列命令在上述工作目录执行；未加入 `--ignored`，未提供有效正式预算审批。

| # | 命令 | 实际 exit | 判定 / 证据 |
|---|---|---:|---|
| 1 | `git diff --name-only 8f616ff..HEAD` | 0 | PASS；完整文件清单见 §1，生产代码零变更 |
| 2 | `cargo fmt --all -- --check` | 0 | PASS；无格式错误 |
| 3 | `cargo +1.85.0 check --workspace --all-targets` | 0 | PASS；`Finished dev profile`，约 1m 06s |
| 4 | `cargo test -p ipab-conformance --test suite1_ipc_http_streaming -- --test-threads=1` | 0 | PASS；4 passed / 0 failed / 1 ignored，40.79s |
| 5 | `cargo test -p ipab-conformance --test suite1_ipc_http_streaming` | 0 | PASS；4 passed / 0 failed / 1 ignored，31.13s |
| 6 | `npm run test:unit` | 0 | PASS；25 tests / 7 suites，25 passed / 0 failed / 0 cancelled / 0 skipped，约 2.805s |
| 7 | `node --check scripts/p2-baseline.mjs` | 0 | PASS；语法检查无错误 |
| 8 | `node scripts/p2-baseline.mjs --profile standard` | 1 | PASS（预期拒绝）；未启动正式测量 |
| 9 | `node scripts/p2-baseline.mjs --profile standard --budget-approved` | 1 | PASS（预期拒绝空审批人）；未启动正式测量 |
| 10 | `node scripts/p2-baseline.mjs --profile smoke` | 0 | PASS（仅脚本自检）；32.5s，8 项行为检查全部 true |

### 2.1 Windows 探针串 / 并行回归

两轮各自通过的测试完全相同：

```text
ipc_01_02_03_deterministic_endpoint_hardening_and_exclusive_lock
ipc_05_multi_instance_isolation
ipc_06_07_08_strict_http11_errors_fragmentation_and_truncated_upload
ipc_10_bounded_memory_multi_mib_streaming_upload_and_download
```

两轮 `ipc_10_opt_in_10_gib_stress_transfer` 均由默认 runner 标记 ignored，**不是通过、不是执行过**。两轮未出现 readiness 超时。本次证据说明当前 Windows 正向串/并行验收通过；不宣称穷尽复现历史并发故障，也不宣称已动态覆盖探针超时 panic、stderr 诊断和全部资源竞争分支。

### 2.2 预算门禁的实际拒绝信息

无审批：

```text
Error: Refusing to start --profile standard without explicit budget approval (P2 §5).
Pass --budget-approved <approval-id-or-approver> after confirming dedicated disk/memory/handle/wall-clock safety limits.
```

仅传空审批标志：

```text
Error: --budget-approved requires a non-empty approver or approval ID
(e.g. --budget-approved owner-2026-12-20).
```

两项均在参数解析阶段报错并 exit 1，无测量阶段日志。这是安全门禁预期成功，不应把非零退出计作验收失败；也未测试或虚构有效审批人。

## 3. smoke 实测证据与独立清理核验

- **报告 ID**：`p2-smoke-2026-12-20T11-27-28-203Z`。
- **报告时间**：`2026-12-20T11:28:00.706Z`（19:28:00.706，UTC+08:00）。
- **配置**：seed `20261220`；控制面每轮 120 请求、并发 1/4、1 轮预热 + 2 轮测量；数据面 524,288 bytes（512 KiB）、并发 1/2、unique/duplicate、1 轮预热 + 2 轮测量；SSE 5 次提交。
- **启动就绪**：4,777.784ms，146 次探测。
- **异常 / 清理**：`unexpectedError=null`，`stopReason=null`，`cleanupErrors=[]`，`preservedStateDir=null`，`manualCleanupHint=null`，`residualPid=null`，`integrityEvidence=[]`。

实际 JSON 的行为检查：

```json
{
  "zeroUnexpectedScriptErrors": true,
  "notAborted": true,
  "controlZeroFailures": true,
  "dataByteAndHashIntegrity": true,
  "duplicateCidConsistencyVerified": true,
  "sseAllCommittedEventsDelivered": true,
  "daemonCleanShutdownNoOrphan": true,
  "tempStateDirCleanedUp": true
}
```

### 3.1 CID、字节完整性与 SSE

两种 duplicate 并发配置使用同一预置内容 CID：

```text
bafybeidzwdk5dpa637n53qu2oc22umhnjpbyo647p47pscy4gagmpskmo4
```

| 并发 | uploadsChecked | cidMatches | cidConsistencyVerified | observedDuplicateRatio |
|---:|---:|---:|---|---:|
| 1 | 2 | 2 | true | 1 |
| 2 | 4 | 4 | true | 1 |

unique 两配置报告重复比例均为 0；数据上传 / 下载字节与 SHA-256 检查通过。CID 一致性不等价于磁盘零增长：duplicate 测量阶段 stateDir 分别增加 115,360 / 230,720 bytes，不能将此报告夸大为零元数据开销证明。

SSE `planned=5`、`committed=5`、`receivedHeadChanged=5`、`allDelivered=true`；传播延迟 p50 771.713ms、p95/p99 870.517ms。仅 5 个样本，脚本明确 `lowConfidenceP99=true`。

### 3.2 进程与临时目录

脚本回收结果：PID **40600**，`exitedCleanly=true`、`signalCode=SIGTERM`、`forceExitTimedOut=false`、`pidAliveAfterStop=false`、`residualPid=null`。随后独立查询 PID 40600 不存在；按本工作树二进制路径 / 命令行筛选，残留 daemon 数为 **0**。`.p2-baseline-work` 执行前不存在，执行后仍不存在。

诚实记录共享机器观察：执行前存在 7 个其他工作树 daemon；执行后有 6 个，其中新出现 PID **44252**。其路径和 state-dir 明确属于 `D:\Code\ipab-sync` 的另一项 `fault-matrix` 工作，父 PID 4100，**不是本次 smoke PID，也不是本工作树残留**。本轮没有终止任何其他工作树进程。

最初 QA PowerShell 包装器用全机“新增任意 daemon”作为判错条件，因此该包装器 exit 1；其中实际 smoke 子命令为 **exit 0**。独立追查确认新增 PID 来自其他任务后，按 PID / 工作树归属检查得到残留 0，后续核验 exit 0。不能隐去包装器失败，也不能将其误记为 smoke 失败或全机没有 daemon。

补充 E2E 的本次目录 `.test-tmp\e2e-18576-1797766120228` 随后也确认不存在。

### 3.3 仅供诊断的轻量观测（不是正式性能验收）

| 观测项 | 实际值 |
|---|---|
| 控制面并发 1，合并 240 成功请求 | p50/p95/p99 = 0.772 / 1.151 / 1.810ms；两测量轮 1116.33–1161.57 ops/s |
| 控制面并发 4，合并 240 成功请求 | p50/p95/p99 = 1.365 / 2.279 / 3.176ms；两测量轮 2613.02–2807.90 ops/s |
| 资源采样 | 26 次，间隔 1000ms；短于采样间隔的瞬时尖峰可能遗漏 |
| 客户端 RSS 峰值 | 153,026,560 bytes |
| daemon Working Set / Private Bytes 峰值 | 19,406,848 / 7,225,344 bytes；不得无条件地与 Unix RSS 比较 |
| stateDir 起始 / 峰值 / 结束 | 242,752 / 8,071,457 / 8,071,457 bytes |
| stateDir 净增长 | 7,828,705 bytes |
| 最小观测可用磁盘 | 1,624,869,847,040 bytes |

数据面各组仅 2 或 4 个测量样本，尾延迟低置信度；debug 构建、共享机器负载和未知 OS page cache 状态均不支持正式性能结论。脚本实际输出：

```text
scriptSelfCheckStatus: PASS
formalBaselineVerdict: NOT APPLICABLE (smoke profile is a script self-check only; never certifies any P2 baseline item)
```

`P2-BAS-01` 至 `04` 全部为 `NOT RUN (smoke self-check only)`；`P2-BAS-05/06` 及三个 `P2-GAP` 均为 `NOT RUN`。**没有任何正式 P2 基线项被本轮认证为 PASS。**

## 4. 补充检查：真实失败，不修改或掩盖

### 4.1 既有 clippy 告警

独立执行 `cargo clippy --workspace --all-targets -- -D warnings`，**exit 101**：

```text
crates/ipab-store/tests/common/mod.rs:223:28
clippy::uninlined_format_args
let mut name = format!("{i:0width$}", width = decimal_width);
```

`-D warnings` 将告警提升为 error，涉及共享此辅助代码的多个 store 测试 target。`git diff 8f616ff..HEAD -- crates/ipab-store/tests/common/mod.rs` 为空，本轮亦未修改此文件。不能宣称全仓 clippy 零告警；此前交接文件的“0 warnings”表述不代表当前独立实测结果。

### 4.2 非提权 JS E2E 限制

独立执行 `npm run test:e2e`，**exit 1**。`packages/kernel-client/test/e2e.test.mjs:136` 的 before hook 调用 `icacls.exe <stateDir> /setowner *<当前 SID>` 返回 **status 5 / Access is denied**。

Runner 报告：6 tests / 1 suite，**0 pass / 0 fail / 6 cancelled**，约 0.924s；父 suite / hook 失败。六项真实二进制 E2E 尚未完成，不得把 cancelled 记为业务断言失败或成功。未请求提权、未绕过所有权安全检查、未修改脚本；需在有合法权限的测试环境独立补跑。

## 5. 明确保留的覆盖边界与后续验收

1. **Windows 未覆盖的 9 个 `cfg(unix)` 套件**：本轮核验其文件级条件编译属性，但未额外运行它们；在 Windows 不可计为通过：
   - `hardening_p0_1a`、`hardening_p0_1b`、`hardening_p0_1c`、`hardening_p0_2`；
   - `control_and_data_planes`、`events_sse`、`http_framing`；
   - `ipc_and_security`、`lifecycle_and_isolation`。
2. **10 GiB `--ignored` 压测 NOT RUN**：两轮默认 conformance 均 ignored；本轮绝未调用 `--ignored`。
3. **正式 `--profile standard` NOT RUN**：仅验证两种拒绝路径；有效审批与专用资源预算获批后，方可执行正式采集。
4. **L3 24h、L4、故障注入、Windows 原生故障与断电 NOT RUN**。smoke 不覆盖完整 CARv1、限速、Range 206、流中取消、L2 大文件、慢 SSE 驱逐、多订阅者隔离或混合负载饱和等正式基线子分支；conformance 中局部通过不等于完成这些性能基线。
5. **GC 回收曲线未测**：ABI 1.0 无 forced-GC 路由；真实至少 1h 保留期过期与回收重叠需专用窗口，不能用短时 stateDir 增长替代。
6. **clippy 与真实 JS E2E 尚未全绿**：见 §4；不属于本轮允许修改范围。
7. 未执行全 workspace 测试、Linux/macOS 验收、其他仓库消费者复测或探针失败注入；不更新先前跨三仓 FAIL 为全绿结论。

## 6. QA 签发与交付纪律

**签发：指定范围 QA PASS / 正式 P2 基线待预算审批 / Windows 全覆盖未达成。**

本轮履行第⑥步独立验收与报告归档，仅 stage 本文件和 `HANDOFF.md`，以独立文档提交交付并包含规定的 Copilot co-author trailer；不 push、不 amend，不修改任何源码或脚本。文档提交 hash 以最终返回及仓库 `git log -1` 为准，受验代码基线仍为上文 `6238bae`，避免自引用提交 hash。

相关依据：
- [Windows E2E 排障裁决](./windows-e2e-root-cause-2026-12-20.md)
- [既有 Windows 三仓基线 QA（保留历史 FAIL）](./windows-baseline-qa-2026-12-20.md)
- [P2 性能与长时稳定性 Test Plan](../test-plans/p2-performance-stability-baseline.md)
