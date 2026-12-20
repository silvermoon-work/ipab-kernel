# Windows 11 x64 E2E 排障裁决报告（2026-12-20）

- **架构裁决人**：Astra（`gpt-6.3-astra`）
- **前置实测依据**：[Windows 11 x64 三仓独立基线 QA 实测报告](./windows-baseline-qa-2026-12-20.md)（Sol, `gpt-6.1-sol`, 2026-12-20）
- **内核冻结声明**：本次排障与后续测试层改进**严禁修改 `crates/*/src/` 下任何生产代码**；Kernel ABI 1.0 与生产实现保持绝对冻结。

---

## 1. 排障裁决总表

| 编号 | 涉及仓库 / 位置 | 原始现象 | Astra 裁决归属 | 处置原则 |
|---|---|---|---|---|
| **WIN-CONF-01** | `ipab-kernel` — `conformance/tests/common/mod.rs` | `cargo test --workspace` 并行执行时 6 例 Conformance 报 `timed out waiting for ipab-kernel readiness` | **测试假设暂定**（待探针诊断与串/并行对照确认，不预设为内核缺陷） | **不放大 10s 外层 deadline、不放宽 HTTP 200 成功标准、不改生产代码**；将单次探测（connect/write/HTTP read）纳入统一剩余时间预算，超时 panic 时输出最后错误、探测次数、实际耗时与子进程 stderr，随后执行串行/并行对照复跑 |
| **WIN-SYNC-01** | `ipab-sync` — `dist/test/app/sync-bundle-e2e.test.js:146:20` | 真实三工作台 E2E 在 `readyRes.ok` 断言失败（`false !== true`） | **上层问题**（非 `ipab-kernel` 内核缺陷） | `ipab-kernel` 按安全隔离契约对子进程使用 `env_clear()`，不继承宿主 `PATH`；上层子进程在 Windows 上直接调用 `powershell.exe` 触发 `ENOENT`。保持内核 `env_clear()` 冻结，由上层消费者自行处理 Windows 可执行路径/依赖 |

---

## 2. 逐项根因分析与技术证据

### 2.1 `WIN-CONF-01`：Conformance Readiness 探针预算穿透与诊断盲区

1. **原始探针缺陷（`conformance/tests/common/mod.rs`）**：
   - `DaemonProcess::spawn` 外层循环设定了 `10s` deadline，但每次循环内部：
     - `connect_ipc(&endpoint)` 在 Windows Named Pipe 遇到 `ERROR_PIPE_BUSY` 时内部自带最高 `5s` 重试循环；
     - `try_read_http_response(&mut stream)` 内部 `read_line` 使用固定 `15s` 超时；
   - 上述内部等待未受外层 `deadline` 剩余时间约束，单次探测可穿透 10s 外层预算；
   - 外层超时触发 panic 时仅输出 `timed out waiting for ipab-kernel readiness at <dir>`，未收集并打印最后一次连接/HTTP 错误、已尝试探测次数、实际墙钟耗时以及子进程 `stderr`，导致高负载/并发竞争下的真实失败原因不可观测。
2. **改进约束**：
   - 保持 `10s` 外层 deadline **不放大**；
   - 保持 `POST /v1/kernel/ping` 返回 **HTTP 200** 成功标准 **不放宽**；
   - 将单次探测的连接、请求写入、flush 与响应读取整体包裹在 `tokio::time::timeout(remaining, ...)` 中，严格服从外层剩余时间预算；
   - 超时 panic 前终止并回收子进程，读取子进程 `stderr`，连同 `elapsed`、`probes` 与 `last_err` 一并输出。
3. **验证方式**：
   - 对 `suite1_ipc_http_streaming` 执行串行（`--test-threads=1 --nocapture`）与默认并行两轮对照，记录实测结果以验证或证伪并发资源竞争假设。

### 2.2 `WIN-SYNC-01`：`ipab-sync` E2E 因 `env_clear()` 不继承 `PATH` 触发 `powershell.exe ENOENT`

1. **故障链路**：
   - `ipab-kernel` 受管会话启动子进程时严格执行 `env_clear()`，仅注入规范允许的最小环境变量集合，不透传宿主进程的 `PATH`；
   - 在 Windows 上，`ipab-sync` 上层受管逻辑尝试通过裸命令名调用 `powershell.exe`，由于缺少 `PATH` 查找路径，OS 进程创建直接返回 `ENOENT`；
   - 该启动/运行失败向上传播，最终表现为 `dist/test/app/sync-bundle-e2e.test.js:146:20` 处 `readyRes.ok` 为 `false`。
2. **边界裁决**：
   - **`env_clear()` 是 `ipab-kernel` 的明确隔离不变量，非缺陷，严禁为兼容上层裸命令调用而在内核生产代码中放宽环境变量透传**；
   - `WIN-SYNC-01` 正式归类为 **上层问题**，转交 `ipab-sync` 侧在消费者/App 层修复（避免依赖未声明的宿主 `PATH` 隐式解析 `powershell.exe`）。

---

## 3. 配套测试层与基线清理项

除上述两项裁决外，本次同步跟进以下非生产代码项：
1. **Rust 1.88 Clippy 静态门禁**：修复 `crates/ipab-trust/tests/listing_pagination.rs:168` 的 `clippy::needless_range_loop`，恢复 `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings 通过。
2. **JS 工作区前置构建与测试**：在 Windows 上完整执行 `npm run build && npm test`，确认 `dist/` 构建后 `@ipab/kernel` 与 `@ipab/kernel-client` 单测及真实二进制 E2E 链路状态。
3. **P2 性能与长时稳定性基线采集脚本**：依据已签发 `APPROVED FOR TDD` 的 [P2 性能与长时稳定性基线测量方案](../test-plans/p2-performance-stability-baseline.md) 落地独立脚本 `scripts/p2-baseline.mjs`（不进入 `.github/workflows/ci.yml` 日常 CI，不含 10 GiB 压测），供 Sol 后续在固定环境独立跑数。
