# P1｜App SDK ABI 1.0 草案深度架构评审

> IPAB Kernel & Sync 项目群 · 首席架构师评审  
> 评审日期：2026-12-20  
> 评审性质：只读架构评审 / Step 4 联合评审前置审查  
> 决策状态：**NEEDS CHANGES BEFORE JOINT REVIEW**

---

## 1. 执行摘要

草案采用独立、Node-only 的 `@ipab/app-sdk/kernel` 入口，直接适配 Kernel ABI 1.0 §5 子进程端口。其协议分层、帧校验、并发分派和停机状态机总体方向正确，无需重新设计。

但当前草案存在 **2 项阻塞问题**：

| ID | 严重度 | 问题 | 决策 |
|---|---|---|---|
| B-01 | High | SDK 及真实内核验收仍锁定 `0.1.0`，与当前 `0.3.0` 基线不一致 | 联合评审前修复 |
| B-02 | High | Running 阶段 stdout 写入卡死没有独立超时，可能永久阻塞输出通道 | 联合评审前修复 |

**建议保留现有架构，进行最小范围修正，不扩展 Kernel ABI，不引入兼容层。**

在上述问题关闭、目标版本验收完成，并取得主仓 Step 4 冻结契约之前，不批准合并、发版或替换 Sync 当前使用的临时 SDK 包。

---

## 2. 评审基线与证据边界

### 2.1 固定版本

| 项目 | 基线 |
|---|---|
| SDK 仓库 | `silvermoon-work/ipab-sdk` |
| SDK 工作目录 | `D:\Code\ipab-sdk` |
| 评审分支 | `origin/feat/app-sdk-abi-1.0-draft` |
| 评审 Commit | `b8882d6d1bd647ba850febcb9c774537fe81f72f` |
| 对照 `origin/main` | `fff609e424e9967600be2dc837fe84eb0b03b329` |
| 变更规模 | 15 个文件，新增 2,903 行，删除 6 行 |
| Kernel ABI | 1.0，冻结 |
| Kernel / Client 目标版本 | `0.3.0` |
| SDK 草案要求的包管理器 | `pnpm@12.29.0` |

已核实本地 remote-tracking 分支指向指定 commit。

### 2.2 权威对照材料

- `D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\spec\kernel-abi-1.0.md`
- `D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\docs\handoffs\pmo-takeover-2026-12-20.md`
- `D:\Code\ipab-sdk\docs\drafts\app-sdk-abi-1.0.md`
- `D:\Code\ipab-sdk\docs\drafts\app-sdk-abi-1.0-handoff.md`

本文涉及 SDK 的文件及行号均指指定草案 commit 中的内容，不是本地旧 `main` 工作树。

### 2.3 验证范围

本次执行只读 Git 对象检查、分支差异审查、跨仓规范对照及 Kernel Client 版本差异分析。

未切换分支、安装依赖、执行构建、修改工作树或发布任何包。

草案交接文档记录的以下结果属于**历史验收证据**：

- Workspace 测试：446/446 PASS。
- App SDK 测试：55/55 PASS。
- 打包导入冒烟：6/6 PASS。
- 真实 Kernel E2E：2 项 PASS。

这些结果不是本次独立复跑结果，且真实 Kernel 验收使用的是 `0.1.0`，不能替代目标 `0.3.0` 验收。

---

## 3. Kernel ABI 1.0 §5 契约审查

### 3.1 一致性矩阵

| 审查项 | 结论 | 技术依据 |
|---|---|---|
| 唯一端点 `IPAB_KERNEL_ENDPOINT` | PASS | 显式读取、拒绝缺失及空白值，无隐式发现路径 |
| 128 KiB NDJSON，包含 LF | PASS | 固定容量缓冲及剩余字节预算 |
| 64 KiB 解码后 payload | PASS | 编码长度上限及规范化往返校验 |
| 严格 JSON 与闭合字段 | PASS | `parseStrictJson` 配合精确字段集合 |
| 非法帧、超长帧、截断 EOF | PASS | 触发 fatal shutdown，不继续处理 |
| 乱序 response 与原 ID 关联 | PASS | 每个 request 独立异步任务并捕获 ID |
| 未知、重复、迟到 response | PASS | 正确归属于 Kernel 等待者表处理 |
| notify / message 语义 | PASS | notify 不回包，message 独立上行 |
| stdout 串行完整写帧 | PASS | 单写者，等待写回调及背压解除 |
| Running 阶段写入卡死 | **FAIL** | 缺少独立写入期限，见 B-02 |
| 4 秒停机看门狗 | PASS | 单次启动，共享清理与排空预算 |
| 重复 stop / stdin EOF | PASS | 幂等停机入口 |
| stdout error / close | PASS | 拒绝待写任务，进入失败清理 |
| 目标 Client 版本一致性 | **FAIL** | 仍为 `0.1.0`，见 B-01 |

### 3.2 端点与进程边界

**文件：** `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:244–257`

实现路径为：

```text
runtime.env.IPAB_KERNEL_ENDPOINT
    → 缺失或空白检查
    → new KernelClient({ endpoint })
```

不存在：

- 第二套内核端点环境变量。
- `stateDir` 隐式回退。
- 旧 Host API 注入对象。
- 自动猜测 session ID。
- 启动时隐式业务握手。

E2E 中 Host 测试侧使用 `new KernelClient({ stateDir })` 与子进程侧使用注入端点属于不同角色，不构成违反唯一端点契约。

Kernel 侧对应实现：

`D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\crates\ipab-session\src\process.rs:16`

双方一致。

### 3.3 帧边界与严格校验

**文件：** `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\codec.ts:4–192`

实现满足以下关键不变量：

1. 帧最大长度为 `131072` 字节，明确包含 LF。
2. 未完成行最多缓存 `131071` 字节。
3. 分片读取仅检查剩余预算内的输入窗口。
4. 未找到 LF 且预算用尽时立即拒绝。
5. EOF 时存在未完成帧则拒绝。
6. 使用严格 JSON 解析器，而非仅依赖 `JSON.parse`。
7. 对每种 Down frame 及嵌套 Payload 分别执行闭合字段校验。
8. ID 限制为小写 UUIDv4。
9. Base64url 必须规范、无填充，并通过解码再编码一致性检查。

64 KiB payload 的编码长度上限为：

```text
ceil(65536 × 4 / 3) = 87382
```

结合规范化校验，该实现能够拒绝超过 65,536 字节的解码结果。

**架构结论：** 保留当前 codec，无需引入第二套 JSON Schema、业务消息协议或独立内核线型定义。

### 3.4 请求、响应与事件职责

**文件：**

- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:425–515`
- `D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\crates\ipab-session\src\channel.rs:564–568`

当前分工正确：

| 行为 | 责任层 |
|---|---|
| 生成 request ID | Kernel |
| 捕获原始 ID 并回传 | SDK Runner |
| 允许多个 handler 并发执行 | SDK Runner |
| 按 `(sessionId,id)` 关联等待者 | Kernel |
| 超时、断连、取消后释放等待者 | Kernel |
| 丢弃未知、重复或迟到 response | Kernel |
| 将主动 message 转换为 `session.message` | Kernel |
| 解释 payload 业务含义 | App / Host |

特别说明：

**SDK 不应另建一套 response 等待者表。**

Kernel 源码已经通过 `pending.remove(&id)` 实现一次性响应关联，无匹配等待者时静默丢弃。

SDK 对重复活跃 Down request ID 采取 fail-closed，与 Kernel 对重复 Up response 的丢弃并不矛盾，二者是不同方向的协议行为。

### 3.5 停机状态机

**文件：** `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:275–415`

当前状态转换：

```text
running
   │
   ├── stop
   ├── stdin EOF
   ├── protocol failure
   └── pipe failure
          │
          ▼
       stopping
          │
          ├── 停止输入分派
          ├── AbortSignal
          ├── app.stop()，最多一次
          ├── 观察活跃任务
          ├── 排空已接受的写入
          └── 共享 4s watchdog
          │
          ▼
        exited
```

确认以下行为符合预期：

- `shutdownStarted` 防止重复清理。
- 重复 stop 不刷新期限。
- 停机后不再接受新的 `emit`。
- 已取消的 request 不产生迟到新回复。
- 正常 EOF 与 stop 使用同一清理流程。
- stdout 损坏会拒绝正在执行及排队中的写操作。
- 清理完成后使用 `unref()`，仍可处理泄漏导致的进程滞留。

时间预算必须区分：

```text
Kernel：从决定 stop 起计时 5s
SDK：   从观察到 stop / EOF 起计时 4s
```

4 秒并不意味着永远有完整的 1 秒安全余量。停机帧交付延迟和事件循环阻塞仍可能使 Kernel 优先强杀。草案已正确描述这一限制。

---

## 4. Blocking Issues

### B-01｜Kernel Client 与真实内核验收锁定旧版本

**严重度：High**

**涉及文件：**

- `D:\Code\ipab-sdk\pnpm-workspace.yaml:17–18,51–58`
- `D:\Code\ipab-sdk\pnpm-lock.yaml:198,341,686–722,2969–2996`
- `D:\Code\ipab-sdk\packages\app-sdk\package.json:61–67`
- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:2,20`
- `D:\Code\ipab-sdk\scripts\package-smoke.mjs:23`
- `D:\Code\ipab-sdk\packages\app-sdk\test\kernel-e2e.test.ts:397`

#### 根因

草案实际依赖：

```yaml
"@ipab/kernel": 0.1.0
"@ipab/kernel-client": 0.1.0
```

而当前 PMO 接手基线已经是：

```yaml
"@ipab/kernel": 0.3.0
"@ipab/kernel-client": 0.3.0
```

问题不仅是版本号落后。

`KernelAppContext.client` 公开暴露了具体的 `KernelClient` 类型，将旧客户端的类型和运行时能力直接带入 SDK 公共契约。

#### 证据

对 Kernel 仓库 `v0.1.0..v0.3.0` 的实际源码差异检查确认，`0.3.0` 新增：

- `EventName` 中的 `trust.changed`。
- `TrustChangedEvent`。
- `KernelSseEvent` 中相应的判别联合成员。
- 对 `trust.changed` 数据结构的严格线型校验。

相关文件：

- `D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\packages\kernel-client\src\types.ts:330,349–360`
- `D:\Code\ipab-kernel.worktrees\ipab-kernel-sync-pmo-setup\packages\kernel-client\src\wire.ts:94`

旧版 `validateEvent()` 对未知事件执行明确拒绝：

```text
Invalid SSE cursor, event name or data
```

因此，当旧版 client 通过全主题订阅等方式收到新版 Kernel 的 `trust.changed` 时，会抛出协议错误，而不是正常交付事件。

当前真实内核 E2E 仅订阅：

```ts
topics: ["session.*"]
```

不能覆盖上述跨版本问题。

此外，`KernelClient` 含有私有成员。若 Host 与 SDK 同一 TypeScript 消费链分别解析到不同版本的具体客户端类，存在明确的类型身份不兼容风险。

#### 实际影响

- SDK 的公开 client 类型无法完整表达当前 Kernel 的事件契约。
- 上层消费者可能在正常授信变更时遭遇 SSE 协议异常。
- 历史 E2E 无法证明 Step 4 目标版本可用。
- 打包冒烟当前反而会强制要求旧版依赖。

#### 最小修改建议

1. 将 `@ipab/kernel-client` 精确对齐至 `0.3.0`。
2. 将真实 E2E 使用的 `@ipab/kernel` 同步至 `0.3.0`。
3. 同步更新 catalog、lockfile、平台包相关版本声明和 package smoke 断言。
4. 不引入 `0.1.0` / `0.3.0` 双版本适配器。
5. 使用目标版本复跑包级类型检查与真实 Kernel E2E。

#### 关闭标准

- [ ] SDK 正式依赖解析为 `@ipab/kernel-client@0.3.0`。
- [ ] 验收内核为 `@ipab/kernel@0.3.0`。
- [ ] 从打包后的 SDK 消费 `ctx.client`，通过目标版本类型检查。
- [ ] 真实 SSE 能正确交付 `trust.changed`。
- [ ] 原有 §5 请求、通知、消息及正常退出 E2E 全部通过。

---

### B-02｜Running 阶段 stdout 写入卡死没有独立期限

**严重度：High**

**涉及文件：**

- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:96–128`
- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:150–208`
- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:321–389`
- `D:\Code\ipab-sdk\packages\app-sdk\test\kernel-runner.test.ts:589–635`

**涉及符号：**

- `SerializedFrameWriter.#pump()`
- `SerializedFrameWriter.#failChannel()`
- `runBoundedShutdown()`

#### 根因

当前单写者要求同时满足：

```text
write callback 完成
AND
可继续写入或收到 drain
```

之后才推进下一个输出帧。

这一并发控制本身正确，但没有为正在写入的帧设置独立完成期限。

4 秒 watchdog 仅在 `triggerShutdown()` 后建立。

因此，Running 状态下若 stdout 持续背压，且未收到 `error`、`close`、`stop` 或 EOF，当前写入可无限期悬挂。

#### 可确定的触发路径

```text
1. SDK 正常处于 running。
2. handler 调用 ctx.emit()，或返回 request 结果。
3. stdout.write() 无法完成。
4. 写回调或 drain 长期不发生。
5. 没有新的输入，也没有 stop / EOF。
6. 输出量低于 1 MiB，活跃任务数低于 64。
7. 无任何现有机制触发失败清理。
```

此时：

- 当前写入 Promise 不结算。
- 后续输出无法推进。
- 对应 handler 可一直停留在活跃集合中。
- Kernel 侧 request 超时不会向 App 发送取消帧。
- SDK 进程可以继续存在，但输出通道已经失去进展能力。

队列容量上限只能限制内存增长，不能提供写入活性保证。

#### 现有测试为什么未发现

现有 stalled stdout 测试构造了一个永不调用写回调的 `Writable`，但随后主动发送了：

```ts
writeFrame(h.stdin, { kind: "stop" });
```

因此，该测试证明的是**停机期间的 drain 有界**，并未证明 **Running 阶段的 stdout 写入有界**。

#### 规范依据

Kernel ABI §5.2 明确要求：

> 非法帧、写入卡死或通道损坏使等待请求失败并清理进程树。

SDK 不负责直接清理 Kernel 管理的整个进程树，但必须能够识别自身输出通道无法继续推进，并以失败方式终止该通道。

#### 最小修改建议

为单写者正在执行的帧增加一个有限的本地写入期限：

1. 在实际启动写入时建立计时器。
2. 写回调与必要的 `drain` 均完成后取消计时器。
3. 超时后统一进入现有 `#failChannel()`。
4. 拒绝正在执行及排队中的全部写入。
5. 关闭损坏通道，禁止拼接下一帧。
6. 停机时仍使用原有共享 4 秒期限，不续期、不串行叠加预算。

该期限属于 SDK 本地运行策略，不应新增 Kernel ABI 字段，也不应错误解释为 Kernel request 的业务超时。

#### 关闭标准

- [ ] 不发送 stop / EOF，stdout 永不完成时，Runner 在有限时间内失败。
- [ ] 覆盖写回调不返回场景。
- [ ] 覆盖写回调完成但 `drain` 不到达场景。
- [ ] 所有已接受的写入 Promise 最终结算。
- [ ] 超时后不向部分写入帧追加新帧。
- [ ] stop 与写入超时竞争时只执行一次清理，不延长停机期限。

---

## 5. 四层架构边界与主仓四项对齐契约

### 5.1 四层职责

| 层级 | 权威职责 | 本次架构决策 |
|---|---|---|
| L0 Kernel | 内容、进程监管、透明消息、Events、Trust | 保持 ABI 1.0 冻结 |
| L1 Host | 业务编排、ActivityManager、Service Manager、授权复核、Gateway | 不下沉至 SDK Runner |
| L2 SDK | Node App 接入、§5 帧适配、生命周期、上层通用辅助能力 | 保持最小接口 |
| L3 Sync | 副本、同步状态机、Pending 恢复、业务策略 | 不反向污染 SDK 或 Kernel |

SDK 仓内现有文档所称的 `Layer 0` 属于 SDK 自身包依赖分层，不应据此改变项目群架构中 SDK 属于 L2 的定位。

### 5.2 主仓四项对齐契约

| 契约 | 当前状态 | 联合决策要求 |
|---|---|---|
| C-01：端点与 Bundle 启动 | PASS | 唯一端点；五字段清单；自包含 `.mjs` |
| C-02：消息、业务 payload 与 readiness | 待主仓冻结 | 不以 `running` 代替业务就绪 |
| C-03：Host 编排、Trust 与事件恢复 | 待主仓冻结；受 B-01 阻塞 | Host 持有编排与授信复核责任 |
| C-04：SDK 公共入口与旧协议退出 | 待主仓冻结 | 明确迁移批次及最终导出面 |

#### C-01：端点与 Bundle

草案 E2E 使用：

`D:\Code\ipab-sdk\packages\app-sdk\test\kernel-e2e.test.ts:281–318`

清单包含且仅包含：

```yaml
title:
description:
entry:
type:
preview:
```

并提供 `.mjs` 入口及随包依赖，符合当前迁移要求。

不需要增加：

- 自定义 `env` 注入。
- App 解释器路径。
- 动态在线安装。
- `target` 的 Kernel 级业务解析。
- 新的 Bundle 清单字段。

#### C-02：消息与 readiness

建议冻结以下边界：

- `session.start` 只表示进程已成功启动并纳入监管。
- readiness 采用主仓定义的业务 request / response。
- `notify` 成功不代表业务处理完成。
- `ctx.emit()` 完成不代表订阅者已收到消息。
- 业务错误编码在 `Payload` 内。
- SDK 不新增 `event`、`error`、`ready` 或 `stopAck` 等 ABI 帧。

#### C-03：Host 编排与授信

`KernelAppContext.client` 暴露原生 Kernel Client，不等于 Host API。

必须保持：

- Host Gateway 不代理裸 `session.start`。
- 启动、复用、停止等业务行为由 Host Manager 编排。
- `trust.changed` 触发复核，不直接解释为撤销。
- 30 秒周期全量对账属于 Host 责任。
- 断线、409、重启后的 snapshot 重同步属于 Host 责任。
- 不要求 SDK Runner 内置另一套 Trust 管理器。

当前草案没有实现这些 Host 业务机制，符合分层要求；不能因此认定主仓已经完成相应实现。

#### C-04：公共入口迁移

在 Step 4 期间，独立 `/kernel` 入口可以作为迁移边界。

最终是否将其提升为根入口，以及是否保留 `/kernel` 别名，应依据真实发布历史与消费者迁移情况一次性裁定，不应自动形成永久双入口策略。

---

## 6. Non-blocking Observations

### N-01｜`/kernel` 的运行时依赖图符合隔离要求

**文件：**

- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\index.ts:1–5`
- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:1–8`
- `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\codec.ts:1`

实际依赖图：

```text
@ipab/app-sdk/kernel
    ├── runner
    │   ├── Node stream
    │   ├── @ipab/kernel-client
    │   └── codec
    └── codec
        └── @ipab/kernel-client
```

未发现 Web、MCP UI、React 或旧 Host 协议运行时导入。

`@ipab/app-protocol` 仍为整个 npm 包的依赖，但没有进入 `/kernel` 运行时模块图。

**决策：** 接受当前隔离方式，不要求为此拆分第二个 npm 包。

### N-02｜旧入口保留不等于新增协议兼容层

**文件：** `D:\Code\ipab-sdk\docs\drafts\app-sdk-abi-1.0.md:120–140`

现有根入口和 `./protocol` 服务于 MCP Apps、Open、Viewer、Web App 等既有消费者。草案没有通过 §5 模拟旧 Host 通道或协商机制。

因此，当前并存不构成需要阻塞评审的兼容层缺陷。

但交接材料对 `@ipab/app-sdk@0.1.0` 是否已经正式发布存在表述差异，应在决定最终版本号和入口退出策略前核实。

**决策：**

- 不为未发布的 `/kernel` 草案增加历史兼容承诺。
- 不增加旧环境变量别名。
- 不增加旧帧协议适配。
- 未实际发布的公共入口允许直接 breaking 调整。

### N-03｜包导出明确为 ESM + TypeScript，不支持直接 CJS require

**文件：** `D:\Code\ipab-sdk\packages\app-sdk\package.json:37–51`

当前定义：

```json
"./kernel": {
  "types": "./dist/kernel/index.d.ts",
  "import": "./dist/kernel/index.js"
}
```

结论：

| 消费方式 | 状态 |
|---|---|
| ESM import | 支持 |
| TypeScript 声明 | 已声明 |
| CJS `require()` 条件 | 未提供 |
| 深层内部模块导入 | 非公共接口 |

Kernel 当前执行轮廓为 `.mjs`，因此 ESM-only 本身不构成缺陷。

**决策：** 除非主仓提供真实 CJS 消费需求，否则不增加双构建和 `require` 兼容层。正式发版前仍需通过独立的打包后 TypeScript 消费测试。

### N-04｜SDK 本地并发限制与 Kernel 等待者限制不是同一预算

**文件：** `D:\Code\ipab-sdk\packages\app-sdk\src\kernel\runner.ts:10–17`

当前 SDK 策略：

- 64 个活跃 request / notify handler。
- 1 MiB 未完成输出。

Kernel 限制：

- 每会话 32 个等待请求。
- 全局 256 个等待请求。
- 每会话 1 MiB 下行写队列。

不能简单要求将 SDK 的 64 改为 32。

notify 不产生 response 等待者，已超时 request 的 App handler 也可能继续运行。两层预算约束的对象并不相同。

需要主仓接受的实际行为是：**突发并发超过 SDK 本地预算时，当前策略会关闭整个会话，而不是返回单条业务过载响应。**

这是可见的运行策略，但不是当前 ABI 偏差。

### N-05｜通用内容路径 watch 接入点保持干净

当前 `/kernel` 未引入统一事件防抖、业务订阅器或专用 watch 实现。

建议保持以下结构：

```text
KernelClient.subscribeEvents()
    │
    ├── content.headChanged
    │       └── 内容路径解析 / 有界合并 / watch
    │
    ├── session.*
    │       └── 逐事件交付，不防抖
    │
    └── trust.changed
            └── 立即触发复核，不防抖
```

**不可突破的红线：**

- 不在通用 SSE 消费器入口做 debounce。
- 不对 Session 生命周期或消息做 debounce。
- 不对 Trust 事件做 debounce。
- 内容变更合并必须有最大等待期限，不能因持续事件无限延迟。
- 不因提供 watch 而修改 Kernel ABI 或 SyncState。

本次无需为未来 watch 提前增加抽象层。

---

## 7. 向 `ipab` 主仓 Step 4 团队确认的问题

以下 5 项要求主仓提供可冻结、可测试的明确答案。

### Q1｜冻结基线与消费者矩阵

请提供 Step 4 冻结 commit SHA、接口契约文档、对接负责人，以及实际消费 SDK 的包清单。

是否确认统一使用：

- `@ipab/kernel@0.3.0`
- `@ipab/kernel-client@0.3.0`
- Node `>=22.20.0`
- ESM-only 的 SDK `/kernel` 入口？

是否存在必须支持直接 CJS `require()` 的真实消费者？

### Q2｜业务 readiness 与消息契约

请冻结 Host 与 App 间以下接口：

- readiness request 的 payload 编码与 response。
- readiness 超时及失败处理。
- App 业务错误的 payload 表达方式。
- `notify` 与 `session.message` 各自承担的业务语义。

是否确认不新增 Kernel 信封字段、不依赖隐式启动握手？

### Q3｜Host 生命周期编排与停止责任

请提供 ActivityManager / Service Manager 实际对外接口，明确：

- 启动、复用、停止、强杀的唯一编排入口。
- stop 期间已发出 request 的处理策略。
- SDK 本地并发过载导致会话退出后的 Host 恢复策略。
- Gateway 不暴露裸 `session.start` 的验收方式。

### Q4｜Trust 与事件恢复契约

请确认主仓实际实现及验收责任：

- `trust.changed` 立即触发授信复核。
- 30 秒全量对账。
- SSE 断线、409、boot 变化后的 snapshot 重同步。
- `session.*` 和 `trust.changed` 禁止 debounce。
- 仅内容路径 watch 允许有界防抖。

请明确这些行为由哪个 Host 模块持有，以及联合测试如何观察结果。

### Q5｜SDK 最终公共入口与旧协议退出

请确认 `@ipab/app-sdk@0.1.0` 的真实正式发布状态，以及 MCP Apps、Open、Viewer、Web App 的消费者迁移批次。

迁移完成后：

- 根入口是否直接切换为 Kernel App API？
- `/kernel` 是最终稳定入口，还是未发布阶段的临时入口？
- `./protocol` 与 `@ipab/app-protocol` 在哪个明确里程碑移除？

原则：未发布接口不保留无真实消费者需求的兼容别名。

---

## 8. 联合评审与发版门禁

### Gate A｜进入正式联合评审

| 门禁 | 当前状态 |
|---|---|
| 固定 SDK 草案 commit 与 diff 基线 | PASS |
| Kernel ABI §5 基础帧及消息语义 | PASS |
| Node-only 依赖隔离 | PASS |
| B-01：目标 Kernel / Client 版本一致性 | **BLOCKED** |
| B-02：Running stdout 卡死有界失败 | **BLOCKED** |
| 主仓 Step 4 冻结 commit、接口与负责人 | **PENDING** |

**当前结论：NEEDS CHANGES BEFORE JOINT REVIEW**

允许立即开展问题澄清及契约交换，但不将当前版本登记为正式联合评审通过候选。

### Gate B｜联合评审通过后方可申请合并

- [ ] B-01、B-02 完成修复及独立复核。
- [ ] 使用冻结的 `0.3.0` 目标矩阵复跑真实 Kernel E2E。
- [ ] 边界及并发回归测试全部通过。
- [ ] `pnpm check` 通过。
- [ ] App SDK 完整测试与覆盖率门禁通过。
- [ ] `pnpm test-package-smoke` 通过。
- [ ] 打包后 ESM 和 TypeScript 真实消费验证通过。
- [ ] 主仓 Step 4 团队确认 C-01 至 C-04。
- [ ] Host 真实消费者联合验收通过。

### Gate C｜正式发版

- [ ] 公共入口、版本号及旧协议退出策略获得批准。
- [ ] 发布候选 commit 与联合验收 commit 一致，或差异已重新评审。
- [ ] 发布 CI 与 release-validation 通过。
- [ ] 获得明确发版授权。
- [ ] 正式 npm 包可安装、可导入、可运行。
- [ ] Sync 使用正式 SDK 包完成回归后，再移除临时 vendor 包。

不得以历史测试通过、草案已推送或主仓迁移进行中为理由跳过上述门禁。

---

## 9. 最终架构决策记录

| 决策 ID | 决策内容 | 状态 |
|---|---|---|
| ADR-SDK-01 | 保留独立 Node-only `/kernel` 子入口作为当前迁移边界 | 接受 |
| ADR-SDK-02 | Kernel Client 是唯一内核控制客户端，不复制线型及控制协议 | 接受 |
| ADR-SDK-03 | SDK 与真实验收内核统一对齐 `0.3.0` | 必须修正 |
| ADR-SDK-04 | 保留单写者，并补齐 Running 阶段写入活性保证 | 必须修正 |
| ADR-SDK-05 | 保留单次 4 秒停机预算，不改变 Kernel 5 秒强杀上限 | 接受 |
| ADR-SDK-06 | Host 编排、授信复核及 snapshot 恢复不下沉至 Runner | 接受 |
| ADR-SDK-07 | 内容 watch 可有界合并；Session 与 Trust 永不 debounce | 接受 |
| ADR-SDK-08 | 不为未发布接口建立冗余兼容层 | 接受 |
| ADR-SDK-09 | 不因本次 SDK 迁移扩展 Kernel ABI 1.0 | 接受 |

---

## 10. 签发结论

**NEEDS CHANGES BEFORE JOINT REVIEW**

本草案无需推倒重构。保留现有协议适配器、并发分派、严格 codec 和停机状态机，集中关闭两个明确问题：

1. **将 SDK 依赖与真实验收基线统一至 Kernel / Client `0.3.0`。**
2. **补齐 Running 阶段 stdout 卡死的有限期限及失败清理。**

完成修复、通过针对性回归，并取得主仓 Step 4 冻结契约后，可重新判定为 `READY FOR JOINT REVIEW`。

在此之前，维持 Kernel 功能冻结、SDK 不合并不发版、Sync 临时 vendor 包不替换的现有边界。
