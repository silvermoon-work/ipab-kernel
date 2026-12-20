# P2 Windows 11 x64 standard 首次采集记录（2026-12-20 授权；报告采集失败）

**无产品 SLO，仅建立固定环境基线，不设达标/不达标结论，不触发盲目优化。**

独立 QA：gpt-6.1-sol。依据 `docs/test-plans/p2-performance-stability-baseline.md`。
授权：`owner-2026-12-20`。仅执行一次下列命令，不重试、不放宽预算：

```powershell
node scripts/p2-baseline.mjs --profile standard --budget-approved owner-2026-12-20
```

执行目录：`D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup`。
不修改代码或脚本、不执行 git commit、不运行任何 `--ignored`、10 GiB 或 24h 测试。
报告文件沿用授权日期；本机实际执行时间跨入 2026-12-21，以下使用实际时间。

## 测量定义与实验设计偏差

- 固定种子 20261220；控制面 ping/inspect=80%/20%，并发 1/4，每组合 5 轮 × 10000 请求。采集器实际控制预热仅 500 请求（不是计划要求的同规模 10000）；如实保留，不修改实现。
- 数据面 8/64 MiB × 并发 1/4 × unique/duplicate，每组合 1 轮预热、5 轮测量；duplicate 每大小先种入固定内容。唯一/重复为独立组合，不是混合比例。文件生成与 SHA-256 验证包含在活动窗口内。
- 数据组合共享同一个隔离 Daemon/state，**不是每轮新建状态**；后轮有累积内容和缓存干扰。新状态不代表冷 OS 页缓存；缓存命中率、可信冷缓存控制均 NOT MEASURED。不清共享机缓存。
- 逻辑吞吐是完整上传+下载成功字节 / 同轮完整活动窗口；`wireUploadBytesPerSec` 是上传正文应用层字节计数，不是抓包测得的 Named Pipe/HTTP 帧总量，重复上传仍发送完整正文，不能宣称去重省传。纯上传/下载独立窗口吞吐及实际线路总字节 NOT MEASURED。
- 延迟为单调 `hrtime`、最近秩 `ceil(p*N)`；逐轮结果和请求加权合并分位数保留。控制请求从 worker 开始调用计时，worker 外等待/完整排队延迟 NOT MEASURED。固定并发，不是固定到达速率。跨轮 median/min/max/p95 仅描述离散，不构成置信区间；未预先声明区间估计，置信区间 NOT MEASURED。
- SSE 单健康订阅、20 次提交；延迟从提交调用前到匹配 headCid 事件处理（包含提交耗时），不是持久提交后纯传播耗时。样本量 20，p99 低可信。订阅初始等待 150ms，非独立同步屏障；payload 含当前时间，不是完全固定输入。
- 采集器约每 1s 采样，阶段边界加采样；磁盘文件长度扫描也在这些点运行（比计划 10s 更频繁）。stdout 仅含资源汇总与样本数，不含内部原始时间序列；不添加 `--out` 或第二个文件。下方若有时间序列，来自独立只读 PowerShell/.NET 观察，不冒充采集器内部样本。
- 独立观察每约 1s 读 client/daemon 的 Windows Working Set、Private Bytes、句柄、线程；每约 10s 扫描自有 state 文件长度。记录观察耗时与间隙。客户端 Node `rss` 在 Windows 按 Working Set 理解；不得直接与 Unix RSS 混比。瞬时峰值可能遗漏，采样开销会影响数值。

## 诚实范围与待补齐

| 编号 | 标准档覆盖范围 / 未覆盖子分支 |
| --- | --- |
| P2-BAS-01 | 空载 ping/inspect；混合 control+data、L2、饱和及预算耗尽准入拒绝未覆盖 |
| P2-BAS-02 | 文件上传/下载、SHA-256/长度核对、预种 duplicate CID；CARv1、限速、Range 206、取消、L2 256 MiB/1 GiB、L4 未覆盖 |
| P2-BAS-03 | 单健康 content.headChanged SSE；慢订阅驱逐/256 KiB 待写界、多订阅隔离、Session/Trust 混合饱和未覆盖 |
| P2-BAS-04 | 状态目录文件长度增长及 duplicate 增量；换根、取消、真实 ≥1h 保护期到期、GC 进度/回收/在途重叠未覆盖；强制 GC 无 ABI 路由，BLOCKED |
| P2-BAS-05 / L3 | NOT RUN，3×24h、30min 预热及每 6h 静止窗未执行，短观测不证明长期无泄漏 |
| P2-BAS-06 | NOT RUN，异常中断与恢复/故障注入未执行 |
| P2-GAP-01 / L4 | NOT RUN，10 GiB（10×2^30）及 `ipc_10_opt_in_10_gib_stress_transfer` 未执行 |
| P2-WIN-01–05 | 全部 NOT RUN，强杀授信、最终启动验权、慢订阅、发布/GC 强杀、Job 监管树故障未覆盖 |
| P2-GAP-03 | NOT RUN，底层掉电、fsync 撒谎、实际磁盘写满、SQLite 损坏、控制器丢写未执行 |

其他 NOT MEASURED：另外两仓与外部消费者冻结 commit（本次仅访问当前工作树）；Daemon 二进制是否精确由 HEAD 构建（记录版本/路径/哈希不等于来源证明）；杀毒排除项和索引配置；压缩/加密全卷设置（只读查询权限不足）；真实 NTFS 分配量、内容/索引/临时文件分类占用、累计物理新增/删除及 GC 回收速率；受管 App（本负载不启动）、连接/Session/订阅资源曲线、稳态/静止窗斜率与估计区间。缺项不填零，不将非执行项解释为 PASS。

预检确认共享机有 copilot-runtime、WindowsTerminal、VS Code、Defender 等后台负载；物理内存约 32 GiB 不代表可用内存同量，预检仅约 3.5 GiB 可用。High performance 电源方案；D: NTFS、约 1.625×10^12 bytes 空闲；Defender 与 Windows Search 运行。不停止或调整其他用户进程/服务。此次是已知共享背景下的固定环境首测，未来复跑应固定同一构建/负载/背景，并另行登记噪声与责任。

**结果：REPORT COLLECTION FAILED / 不构成已完成的固定环境基线报告。**
批准命令仅运行一次；报告封装阶段失败，完整 stdout JSON、stderr 和采集器自身退出码未成功落盘，不能补造或据此宣称采集器 PASS、FAIL 或 ABORTED。下方仅记录可核实证据与明确缺口。没有再次执行。

## P2-RPT-01 身份与实际环境证据

| 字段 | 实测 / 缺口 |
| --- | --- |
| 执行日期 | 授权日期 2026-12-20；实际本地运行 2026-12-21，UTC+08:00 |
| 当前仓 HEAD | `60aef973b6fb0810e8e0963a7286203959c51d6d`；执行前、执行后相同 |
| OS | Microsoft Windows 11 Enterprise Insider Preview，10.0.26320，build 26320，64-bit |
| CPU | Intel Core i9-10900X @ 3.70GHz；10 物理核心 / 20 逻辑处理器；MaxClockSpeed 3696 MHz |
| 电源 | High performance；GUID `8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c` |
| 内存 | 预检 2026-12-21T00:00:03.7708023+08:00：TotalVisibleMemorySize 33340696 KiB；FreePhysicalMemory 3652212 KiB |
| D: 卷 | NTFS；Size 2000382062592 bytes；预检 SizeRemaining 1625063309312 bytes；Healthy |
| 存储 | WDC WD20EZBX-60AYRA0 / ATA WDC WD20EZBX-60A，约 2 TB，HDD；另有 MTFDHBA1T0TDV-1AZ1AABHA 约 1 TB SSD。全卷压缩/BitLocker 查询权限不足，NOT MEASURED |
| IPC / 状态 | 原生 Windows Named Pipe；本轮隔离目录 `.p2-baseline-work\run-49612-1797782555366\state`；OS 缓存状态未知 |
| 包版本 | `@ipab/kernel` 0.3.0；`@ipab/kernel-client` 0.3.0 |
| 二进制 | 当前树仅发现 `target\debug\ipab-kernel.exe`，14338560 bytes，修改时间 2026-12-20 18:35:56；没有指定替代二进制，实际 collector 版本字段未保留 |
| 二进制 SHA-256（执行后） | `4E63099C6907F65D9C555E2CE555D0C86D4F5A239381EE75157ACD031CB7B933` |
| Collector SHA-256（执行后） | `280FECD18BC270305687C203290FD2CA589F53EC158935B8982F90747F0DE7C9` |
| 工具链 | Rust/Node/npm 精确版本 NOT MEASURED：原始报告未落盘；不能用之后查询替代当时运行版本 |
| 杀毒 / 索引 | WinDefend、WSearch 运行；配置/排除项 NOT MEASURED |
| pagefile | AllocatedBaseSize 20186 MiB；CurrentUsage 2952 MiB；PeakUsage 3134 MiB（预检） |
| 背景负载 | copilot-runtime Working Set 3342999552 bytes；WindowsTerminal 2780770304 bytes；Code 1382543360 bytes；MsMpEng 543293440 bytes。只是预检快照，不是活动窗口峰值 |

## P2-RPT-02 工作负载、安全预算与单次执行

执行的 Node 参数与批准命令完全一致；没有 `--out`、`--ignored`、L3 或 L4，也没有重跑。
通过 PowerShell/.NET ProcessStartInfo 执行并在内存中同时读取 stdout/stderr，避免额外文件。collector/client PID **49612**，自有 Daemon PID **45252**，父子关系由 Win32_Process 复核；进程创建时间及隔离目录对应约 **2026-12-21 00:02:35 +08:00**。

批准的 standard 安全预算：状态最大 **4 GiB**、卷最小空闲 **4 GiB**、client+daemon 内存最大 **4 GiB**、Daemon 句柄 **8192**、线程 **512**、最长 **3600s**、无进展期限 **60s**，由原采集器监控。没有调整或放宽。无受管 App。外部观察者与 OS/共享背景内存不在该合计内。

数据与控制组合、种子、预热和统计定义见前文。采集器完成轮数、实际活动时长、累计请求/字节、失败/超时/取消/拒绝及停止原因均 **NOT MEASURED（原始 JSON 未落盘）**。

## P2-RPT-03 控制、数据与 SSE 基线：证据缺失

| 必填结果 | 状态 / 原因 |
| --- | --- |
| 控制吞吐、逐轮与合并 p50/p95/p99、样本量、请求结果计数 | NOT MEASURED；内存中的 stdout 没有持久化 |
| 8/64 MiB unique 与 duplicate 吞吐、逻辑与正文传输字节 | NOT MEASURED；不能由计划档位推算实测结果 |
| 下载字节/SHA-256 与 duplicate CID 一致性 | NOT MEASURED；不能把程序包含检查当作检查已通过 |
| SSE 传播 p50/p95/p99/max、实际提交/交付数 | NOT MEASURED；无持久化结果，不填零 |

## P2-RPT-04/05 资源与磁盘：仅可核实的单点及清理

运行超过首个 600s 工具等待窗口后，独立只读查询确认两进程仍存在：

| 进程 | PID | CPU 累计 s | Windows Working Set bytes | Private Bytes bytes | Handles |
| --- | --- | --- | --- | --- | --- |
| collector/client Node | 49612 | 143.15625 | 214323200 | 115060736 | 219 |
| Daemon | 45252 | 498.96875 | 25694208 | 13045760 | 132 |

这只是一次活动窗口快照；不是峰值、稳态、时间曲线或长期稳定性证据。CPU 是进程累计 CPU 时间，不是墙钟。独立外部观察序列在内存中采集，封装失败后未落盘，因此样本数、句柄/线程曲线、同点内存合计峰值、采样开销、开始/峰值/结束磁盘长度均 **NOT MEASURED**。不把独立单点冒充采集器自身资源汇总。

执行后独立复核：

```json
{
  "CapturedAt": "2026-12-21T00:14:40.4174850+08:00",
  "Commit": "60aef973b6fb0810e8e0963a7286203959c51d6d",
  "CollectorSHA256": "280FECD18BC270305687C203290FD2CA589F53EC158935B8982F90747F0DE7C9",
  "BinarySHA256": "4E63099C6907F65D9C555E2CE555D0C86D4F5A239381EE75157ACD031CB7B933",
  "WorkBaseExists": false,
  "OwnedClientAlive": false,
  "OwnedDaemonAlive": false,
  "FreeDiskBytes": 1622925324288
}
```

本轮两个明确 PID 均已不存在，`.p2-baseline-work` 不存在，确认没有本轮残留 Daemon/collector 或隔离目录。没有执行手动终止或清理其他用户进程。此证据不等于异常监管树/Job 故障认证。卷空闲量下降包含共享机并行工作，不能归因于本轮或用作本轮净磁盘增长；真实物理空间归还、GC 曲线与保留到期均未测。

## P2-RPT-06/07 失败、退出码与诚实范围

### 采集封装失败原始错误（并非 collector stderr）

在 Node 进程结束、读取 stdout/stderr、解析 JSON 之后，外部报告封装对 `OrderedDictionary` 时间序列执行 `Measure-Object -Property CombinedWorkingSetBytes` 失败。错误发生在把内存数据追加到唯一报告文件之前；命令会话结束后该内存数据不可恢复。

```text
Measure-Object : The property "CombinedWorkingSetBytes" cannot be found in the input for any objects.
At line:123 char:74
+ ... onSamples | Measure-Object -Property CombinedWorkingSetBytes -Maximum ...
+                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : InvalidArgument: (:) [Measure-Object], PSArgumentException
    + FullyQualifiedErrorId : GenericMeasurePropertyNotFound,Microsoft.PowerShell.Commands.MeasureObjectCommand
```

- **外层 PowerShell 工具退出码：1**，来自报告封装错误。
- **批准 Node 命令自身退出码：NOT RECORDED**。不能将外层 1 当作 collector 的退出码。
- **完整 collector stdout JSON：NOT RECORDED**；没有删改或重构原始数据，但未能成功保存。
- **完整 collector stderr：NOT RECORDED**。上面的错误是外层封装错误，不是安全预算 ABORTED 原因。
- **collector 是否 ABORTED / 自检结果 / 精确结束时间：NOT MEASURED**，不从清理成功推断。
- **正式基线：BLOCKED（报告证据缺失）**；前文 P2-BAS-01–04 仅说明计划可覆盖的 PARTIAL 子分支，不能作为本次已观测状态。
- P2-BAS-05/L3、P2-BAS-06、L4/10 GiB、P2-WIN-01–05、底层故障均 **NOT RUN**。没有故障注入或额外压测。

唯一报告文件已创建并保留本次失败证据；没有修改代码/脚本、构建或 git commit。执行前工作树干净；复核时出现其他并行代理的代码/测试文件变更，本 QA 未操作这些文件，不回滚、不提交。HEAD 未移动。

**本次任务未达到“完整首份标准基线报告”的交付要求。**不重试掩盖、没有新的基线结果可比较，不触发优化。下一轮只能由 Owner/Astra 明确授权新的独立轮次，并先保证原始 stdout/stderr/退出码在任何摘要计算前持久化；本报告保留作为失败轮证据。
