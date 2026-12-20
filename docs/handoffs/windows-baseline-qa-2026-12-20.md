# Windows 11 x64 三仓独立基线 QA 实测报告（2026-12-20）

- **执行角色**：独立测试 / QA 负责人 Sol（`gpt-6.1-sol`）
- **实测时间**：`2026-12-20 18:16–18:45 (UTC+08:00)`
- **总体结论**：**不通过（FAIL）——不能宣布三仓基线全绿，也不能宣布 Windows 平台全覆盖。**
- **状态说明**：本报告仅记录 Windows 11 x64 本机独立实测事实与初步分类研判，**不代表任何问题已修复或根因已最终定案**。

---

## 1. 实测环境与三仓基线

### 1.1 本机环境

| 项目 | 实测版本 / 规格 | 备注 |
|---|---|---|
| 操作系统 | Windows 11 Enterprise Insider Preview `10.0.26320` AMD64 | 本机物理/虚拟内存约 32 GiB RAM |
| Rust 工具链 | `1.88.0`（默认）+ `1.85.0`（MSRV 检查） | — |
| Node.js | `26.13.1` | `.node-version` 要求 `26.15.0`，存在版本偏差 |
| npm | `11.20.0` | — |
| pnpm（SDK） | `12.29.0` | 用于 `ipab-sdk` 工作区 |

### 1.2 三仓基线 Commits

| 仓库 | 实测 Commit |
|---|---|
| `silvermoon-work/ipab-kernel` | `1d5088d3c1be44f7741f5ba9b2012e7bbd7b8350` |
| `silvermoon-work/ipab-sync` | `ff760d80df72c75f59c38a3ee87e53f5fe8661d1` |
| `silvermoon-work/ipab-sdk` | `b8882d6d1bd647ba850febcb9c774537fe81f72f` |

---

## 2. 分仓实测结果

### 2.1 `ipab-kernel`（`1d5088d3c1be44f7741f5ba9b2012e7bbd7b8350`）

| 检查项 / 命令 | 结果 | 实测详情 |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** | 格式校验通过 |
| `cargo clippy --workspace --all-targets -- -D warnings` | **FAIL** | `crates/ipab-trust/tests/listing_pagination.rs:168:14` 报 `clippy::needless_range_loop` |
| `cargo build -p ipab-kernel` | **PASS** | 内核二进制构建成功 |
| `cargo +1.85.0 check --workspace --all-targets` | **PASS** | MSRV 1.85.0 检查通过 |
| `cargo test --workspace`（首次） | **FAIL** | 编译阶段遭遇 Windows paging file 错误 `1455` 失败 |
| `CARGO_BUILD_JOBS=1 cargo test --workspace --no-fail-fast`（追加） | **FAIL**（294 pass / 6 fail / 1 ignored） | 见下方分套件明细 |
| `npm test` | **FAIL**（0 pass / 2 fail） | 缺少 `dist/` 前置构建产物 |

#### Rust 测试分套件明细（`CARGO_BUILD_JOBS=1 cargo test --workspace --no-fail-fast`）

| 套件 | 通过 | 失败 | 忽略 | 说明 |
|---|---:|---:|---:|---|
| Protocol | 95 | 0 | 0 | 全绿 |
| Session | 68 | 0 | 0 | 全绿 |
| Store | 55 | 0 | 0 | 全绿 |
| Trust | 56 | 0 | 0 | 全绿 |
| Kernel Windows pipe | 1 | 0 | 0 | 全绿 |
| Conformance | 19 | **6** | 1 | 6 例失败均在 `conformance/tests/common/mod.rs:505:17` 报 `timed out waiting for ipab-kernel readiness`；1 例 ignored 为 10 GiB 用例 |
| **合计** | **294** | **6** | **1** | — |

#### Windows 明确未覆盖项（不可计入“已验证”）

1. **`crates/ipab-kernel/tests/` 下 9 个集成测试套件**在 Windows 上实测均为 `0-test (cfg(unix), NOT COVERED on Windows)`：
   - `hardening_p0_1a`
   - `hardening_p0_1b`
   - `hardening_p0_1c`
   - `hardening_p0_2`
   - `control_and_data_planes`
   - `events_sse`
   - `http_framing`
   - `ipc_and_security`
   - `lifecycle_and_isolation`
2. **10 GiB 压力传输用例** `ipc_10_opt_in_10_gib_stress_transfer` 为 `1 ignored`，本次未执行。

---

### 2.2 `ipab-sync`（`ff760d80df72c75f59c38a3ee87e53f5fe8661d1`）

| 检查项 / 命令 | 结果 | 实测详情 |
|---|---|---|
| `npm test` | **FAIL**（103 pass / 1 fail） | 84 Core + 18 Local + 1 App 静态用例通过；真实三工作台 E2E 失败：`dist/test/app/sync-bundle-e2e.test.js:146:20` 处 `readyRes.ok` 断言报 `false !== true` |

---

### 2.3 `ipab-sdk`（`b8882d6d1bd647ba850febcb9c774537fe81f72f`）

| 检查项 / 命令 | 结果 | 实测详情 |
|---|---|---|
| `pnpm check` | **FAIL** | 静态门（`format` / `build` / `publint` / `typecheck` / `lint`）全绿；`test-ci` 因 vitest forks worker 超时失败（且 `test-ci` 按标签跳过 `release-e2e`） |
| `pnpm exec turbo run test --concurrency=1 --continue=always` | **FAIL**（348 pass / 1 fail / 8 worker errors） | `app-sdk` 为 54 pass / 1 fail：`packages/app-sdk/test/kernel-e2e.test.ts:159:5` 报 30s 超时（**两次独立复现**）；另有 8 项 vitest worker 错误 |

---

## 3. 四类初判汇总表（Sol 初判，未修复）

> **声明**：下表为基于本次 Windows 11 x64 实测证据的初步归类，用于指导后续排查排期，**不宣称已定位唯一根因，亦不宣称其中任何条目已修复**。

| 分类 | 归属性质 | 涉及仓库与实测现象 | 关键证据位置 | 当前状态 |
|---|---|---|---|---|
| **一、静态门禁缺陷** | 确定性代码/Lint 门禁失败 | `ipab-kernel` `cargo clippy --workspace --all-targets -- -D warnings` 失败（`clippy::needless_range_loop`） | `crates/ipab-trust/tests/listing_pagination.rs:168:14` | 未修复 |
| **二、Windows 真实 Kernel 启动 / 就绪 / E2E 链路失败** | 跨三仓高优先级运行时阻塞 | 1. `ipab-kernel` Conformance 6 例就绪超时；<br>2. `ipab-sync` 真实三工作台 E2E `readyRes.ok` 为 `false`；<br>3. `ipab-sdk` `app-sdk` 真实 Kernel E2E 30s 超时（两次复现） | 1. `conformance/tests/common/mod.rs:505:17`；<br>2. `dist/test/app/sync-bundle-e2e.test.js:146:20`；<br>3. `packages/app-sdk/test/kernel-e2e.test.ts:159:5` | 未修复 |
| **三、本机资源、环境偏差与前置构建依赖** | 环境 / 测试运行器 / 构建前置问题 | 1. Node `26.13.1` vs `.node-version` `26.15.0` 版本偏差；<br>2. 首次 `cargo test --workspace` 触发 Windows paging file `1455` 错误（`CARGO_BUILD_JOBS=1` 可完成编译）；<br>3. `ipab-kernel` `npm test` 缺 `dist/` 前置构建产物（0 pass / 2 fail）；<br>4. `ipab-sdk` `test-ci` 与 turbo 测试出现 vitest forks worker 超时及 8 worker errors | 本机环境盘点；`cargo test` / `npm test` / `pnpm check` / `turbo run test` 实测日志 | 未修复 |
| **四、Windows 平台覆盖盲区与未执行项** | 覆盖边界声明（不可宣称通过） | 1. `crates/ipab-kernel/tests/` 下 9 个套件为 `cfg(unix)`，Windows 实测 `0-test (NOT COVERED on Windows)`；<br>2. 10 GiB 压力用例 `ipc_10_opt_in_10_gib_stress_transfer` 为 `1 ignored`；<br>3. `ipab-sdk` `test-ci` 按标签跳过 `release-e2e` | `crates/ipab-kernel/tests/`；`conformance/`；`ipab-sdk` `test-ci` 配置 | 保持明确标注 |

---

## 4. 签发结论

1. **三仓 Windows 11 x64 本机基线 QA 判定：不通过（FAIL）。**
2. 严禁基于历史 Linux/macOS CI 绿灯或局部单元测试通过，宣称三仓基线全绿或 Windows 平台全覆盖。
3. 后续任何修复与复测均须按对应已签发 Test Plan 独立验证并留痕。
