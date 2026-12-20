# P1 Sync M2 Group B 与 WIN-SYNC-01 跨仓 QA 交接

- 日期：2026-12-20；标准 6 步 TDD 闭环第⑥步，独立 QA（Sol；指定角色 `gpt-6.1-sol`）。
- Astra 授权：`D:\Code\ipab-sync` / `main` / `0f5812c`，**APPROVED FOR QA**。
- 实测基线：`0f5812ca4e957214940efa14b40e0a4e83d72491`，首次检查工作区 clean。
- Sync 完整报告：`D:\Code\ipab-sync\docs\handoffs\m2-group-b-and-win-sync-01-qa-2026-12-20.md`。
- Sync 纯文档交付 commit：`e2af536738349be15abe1b45ec5472f5b0bd3679`；父基线为上述授权 HEAD，未 push。
- PMO 本次为交接归档，不重新签发架构批准，不修改 Kernel 或 Sync 实现。

## 1. 最终结论

**PASS — 本轮批准范围：M2 Group B 与 WIN-SYNC-01。**

typecheck、build、core、local 首次成功；App 独立连续三轮均 2/2 PASS，无失败后重试或最佳轮次筛选。原 10s / 5s 门禁及套件内部调度保持不变。此结论不等于整个 M2、真实 GC 或默认高并发 `npm test` 通过。

## 2. 独立实测与计数口径

环境：Windows x64，Node `v26.13.1`，npm `11.20.0`；现有依赖，不更改 registry、不安装或更新依赖。

先执行 `git rev-parse HEAD`、`git status --short`，确认批准 HEAD 与 clean；下表每条命令均等上一条成功退出后才启动，没有跨套件并跑。

| 串行顺序 | 命令 | 结果 | 测试 / suites | runner duration_ms |
| --- | --- | --- | --- | --- |
| 1 | `npm run typecheck` | PASS，exit 0 | 不适用 | 不适用 |
| 2 | `npm run build` | PASS，exit 0 | 不适用 | 不适用 |
| 3 | `npm run test:core` | 84/84 PASS，exit 0 | 84 / 11 | 611.3771 |
| 4 | `npm run test:local` | 30/30 PASS，exit 0 | 30 / 4 | 155360.5116 |
| 5 | `npm run test:app` 第 1 轮 | 2/2 PASS，exit 0 | 2 / 1 | 17374.4759 |
| 6 | `npm run test:app` 第 2 轮 | 2/2 PASS，exit 0 | 2 / 1 | 17269.4956 |
| 7 | `npm run test:app` 第 3 轮 | 2/2 PASS，exit 0 | 2 / 1 | 21053.3427 |

所有测试运行的 fail / cancelled / skipped / todo 均为 0。**116 个不同测试、16 个不同 suites；含 App 重复轮次累计 120 次测试执行、18 次 suites 执行，120 PASS / 0 FAIL。** 不将这些独立运行合并宣称为一次全量并行 PASS；耗时是 runner 自报，不含 npm 前置构建，不是性能基线。

local 分解：Group B **12/12**（B01–B10 与 Astra Issue 1 / Issue 3 回归）、双端回执 / 故障 / 回滚 **8/8**、状态 CAS / DAG keep-alive **5/5**、UnixFS / CAR **5/5**。

Group B 覆盖同代回执 CAS、stop / 原写两个赢家顺序、S CID 不变的未决恢复、结算 CAS 竞争、连续三轮丢响应、父 / 子义务跨重启、partial-scope 左右镜像、父整体替换、故障与损坏证据，以及初次 probe 失败 peer 的重验证与损坏 persisted topology 拒绝。完整逐编号范围在 Sync 报告中；不宣称穷举调度。

WIN-SYNC-01 的三轮真实三工作台 E2E 均通过 ready、Trust gate、notify_scan、同步、受控回滚、重启及 graceful stop（exit 0）；另一个自包含 Bundle 用例也均通过。三轮 Bundle root CID 一致：

`bafybeibuqps6247o2tercrrntglkw6rgcfdw4zgevxxa6c3rwgvtkzmn5a`

完整报告记录 manifest、TID、字节数及每轮 E2E 耗时。完整 E2E 耗时不能被误读为 notify_scan 耗时，不据此放宽 5s 门禁。

## 3. PMO 必须继续保留的开放项

| 项目 | 本轮状态 | 后续要求 / 不可误报 |
| --- | --- | --- |
| `M2-GC-A01–A09` | **BLOCKED / NOT RUN** | 未满足真实到期 / 清扫、替代保护排除、活动引用及资源许可门禁，未执行任何 A 轮次。现有 DAG keep-alive / HEAD churn / 重启 PASS 不构成真实 GC 证据。由 Kernel / Sync 与 PMO 落实批准计划前提后另行独立 QA。 |
| 默认高并发 `npm test` | **本轮 NOT RUN；既有并发环境观测待归因** | Astra / PMO 提供的既有现象为 13 个 `ipab-kernel.exe` 同机并行、Windows 并发 I/O 争用背景下 notify_scan 5s 超时。本轮未独立重现，不登记全量并行 PASS，也不认定 I/O 因果已证实或确证产品缺陷。保持 10s / 5s，受控并发归因并保留失败证据，不重试择优。 |
| `vendor/ipab-app-sdk-0.1.0.tgz` | **保持原文件，待联合评审 / 正式发版** | 仍保留，待 `ipab-sdk` 联合评审与正式发版后替换，届时复验依赖及 override。QA 没有触碰 tarball。 |
| 原 M2 其他未覆盖边界 | **继续开放** | 原 handoff 的未穷举编解码 / 故障 / 单写者 / 任意回滚检测、owner-controlled rollback 前提不因本轮 PASS 关闭；未扩大到跨机、公网或 OS 自启。 |

SDK tarball SHA-256 前后相同：

`a7634106ca7fc980d5d2f3f787d74ba15d5fbfc86058efba2a6118d8485b231e`

本报告补充而不覆盖历史 [Windows 基线 QA](windows-baseline-qa-2026-12-20.md) 与 [Windows E2E 排障裁决](windows-e2e-root-cause-2026-12-20.md)；历史 104 测试计数不作为当前 M2 Group B 后的基线。

## 4. 交付与完整性

Sync 全部测试后仍处于授权 HEAD、clean；`.test-tmp` 空，`ipab-kernel.exe` 进程查询无返回条目。构建仅产生现有忽略产物，未纳入提交。Sync 新 commit 只含完整 QA 报告。

PMO 本轮只新增本摘要并在 [HANDOFF.md](../../HANDOFF.md) 增加索引；采用独立纯文档 commit，附 `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>`。两仓均不 push、不 amend；不修改任何源码、测试、配置、lockfile、vendor，不改 npm registry，不传 `--registry`，不停止共享服务。
