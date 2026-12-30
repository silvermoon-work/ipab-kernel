# IPAB Kernel L0 ABI 2.0.0

**规范版本与本机 ABI：2.0.0 · 唯一线型：`/v2/`**

本规范冻结 K1 契约；此阶段不切换旧运行时或公开 SDK。实现本规范的监听器不得注册 `/v1/`、别名、版本协商或降级入口。HTTP 版本不改变 UnixFS v1、CARv1 或授信凭证格式。

## 1. 边界

每个状态目录只允许一个 Daemon。一个内核维护一个共享块库、多条独立可变根、受管进程及其短期观测记录，以及独立的授信库。根是目录指针，不是路径前缀、设备身份或权限主体。已知 CID 可独立读取；订阅过滤不是保密机制。L0 不认识 Squad、Private、Sync 或多用户 ACL；上层不向普通 Host、Gateway 或 App 透传根管理或 GC。测试和 CI 可并行启动隔离实例。

一次编辑分两步：**先写不可变内容，再原子换根**。上传不发布，发布不执行，执行不隐式打开文档，复制内容不安装授信。名称、类型关联、历史保留和应用组织都是树中普通数据；需要随树导出并被 GC 保留的对象必须通过真实 DAG 链接引用，文本里的 CID 不算链接。

内核不监听网络端口，不发起网络请求，不依赖外部服务，不处理浏览器认证、跨域、静态托管、同步或团队权限。它不接受宿主路径、URL、文件句柄或命令让自己代读写；访问壳自行打开文件。OS 用户是 IPC 隔离边界，不是应用沙箱。所有客户端均能读写树、管理进程；谁能改变授信仅由签名决定。

下文“必须”“不得”是互操作要求；资源预算标为“默认”的可按部署调整，但不得取消上界。

## 2. 一种字节流，三个独立的并发预算

### 2.1 端点与身份

`--state-dir` 是 Daemon 与本机客户端的启动配置，绝不是请求字段。双方使用相同的显式目录或同一平台默认目录，不用发现文件、端口或令牌。Daemon 先安全创建目录，再通过目录句柄检查所有者与 ACL，取得该目录内的独占锁并持有到退出。客户只解析已存在目录。库、锁、设备 ID、授信状态、运行缓存、进程表及事件水位均按实例隔离；不得通过别名启动第二个写者。

`stateHash = lowerHex(SHA-256(UTF8(canonical(stateDir))))[0:32]`，即前 128 位。Unix 使用 `realpath` 返回的绝对路径，解析符号链接与点段；Windows 对打开的本地目录句柄调用 `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_GUID)`，采用返回的实际大小写、卷 GUID 前缀及反斜杠。两端均仅在非卷根时去掉末尾分隔符，不折叠大小写、不做 Unicode 变换、不附 NUL，不能无损转为 UTF-8 或规范化失败则报错。相对路径先按各自工作目录展开；部署工具宜传绝对路径。容器映射不同路径时由部署层直接映射算出的端点。

| 平台 | 端点 | 要求 |
|---|---|---|
| Linux | `/run/user/<euid>/ipab/<stateHash>.sock`；仅当用户运行目录不存在时用 `/tmp/ipab-<euid>/<stateHash>.sock` | 文件系统 `AF_UNIX/SOCK_STREAM`，核对 `SO_PEERCRED` 的 UID |
| macOS | `/private/tmp/ipab-<euid>/<stateHash>.sock` | 同类套接字，用 `getpeereid` 核对 UID |
| Windows | `\\.\pipe\ipab-<sidHash>-<stateHash>` | `sidHash` 为规范 SID 字符串 UTF-8 的 SHA-256 小写十六进制；全双工、字节模式、重叠 I/O、多实例 |

按最长 10 位十进制 UID 计，Unix 三种路径含 NUL 均不超过 68 字节，与状态目录深度无关。短哈希只分流不鉴权；端点在用或归属存疑须失败，不抢占、不另选随机地址。管理命令和子进程 SDK 必须沿用所选实例，不能静默回落默认实例。

Unix 双方逐段检查目录，拒绝符号链接；共享临时父目录必须为系统所有且设 sticky bit，端点私有目录属当前用户、模式 `0700`，套接字 `0600`。绑定前设 `umask 077`，路径含末尾 NUL 不超过 Linux 108、macOS 104 字节。仅持锁者可清理已确认无监听、同属主且确为 socket 的残留节点。连接双方核对对端 UID。

Windows 使用不继承的当前用户 SID 专属 DACL，启用 `PIPE_REJECT_REMOTE_CLIENTS`，首次创建用 `FILE_FLAG_FIRST_PIPE_INSTANCE`；持续保留监听实例，忙时客户端短退避。客户端以 identification 级别打开并核对服务进程用户 SID；服务端读到首批字节后核对管道客户端令牌并立即恢复自身身份，验证前不分派。身份不符直接关闭，不降级到 TCP。

Node 可用 `http.request` 的 `socketPath`，Go 替换 `DialContext`，Python 替换 `HTTPConnection.connect` 的底层流；Windows 需命名管道适配及相应 OS 身份检查。客户端禁用代理、重定向和 DNS。容器、WSL 的端点映射归部署层。

### 2.2 HTTP/1.1 线缆子集

采用 RFC 9110、9112。`Host: localhost` 仅是语法占位符。请求目标为大小写敏感的 origin-form，不允许原文 `#` 片段。控制方法 `域.动作` 唯一映射到 `POST /v2/域/动作`，参数和成功结果直接为 UTF-8 `application/json`，没有 RPC 外壳、批请求或请求 ID。空对象也发 `{}`。先按原样识别路径，再检查动词，最后检查查询和正文；任何未知路径（含 `/v1/*`）为 `404 protocol.unknownRoute`，已知路径错动词为 `405 protocol.wrongMethod` 并附 `Allow`。控制与上传路由不接受查询参数。

| 路由 | 请求体 | 成功响应 |
|---|---|---|
| 控制方法 | JSON | `200` JSON |
| `POST /v2/content/file` | `application/octet-stream` | `200` JSON `Receipt` |
| `GET /v2/content/file`（见 §4.3 查询） | 无 | `200` 或 `206 application/octet-stream` |
| `POST /v2/content/car` | `application/vnd.ipld.car; version=1` | `200` JSON `Receipt` |
| `GET /v2/content/car`（见 §4.3 查询） | 无 | `200 application/vnd.ipld.car; version=1` |
| `GET /v2/events?topics=…&sessions=…&roots=…` | 无 | `200 text/event-stream` |

一个连接同时只有一个请求，不流水线。控制面可顺序复用；文件、CAR、订阅各自独占连接。所有响应 `Cache-Control: no-store`。JSON 请求及普通响应声明 `Content-Length`；上传可改用 `Transfer-Encoding: chunked`。拒绝重复长度、二者并存、其他编码、折叠头、尾部字段、升级、重复或未知查询参数。头和请求行合计最多 32 KiB；控制请求 2 MiB，JSON 成功响应 4 MiB，错误 16 KiB。不能安全恢复边界时关闭连接。

文件下载声明精确长度；CAR 下载和事件用 chunked。一次读写、一个 HTTP chunk 均不等于一条应用记录。不得依赖 EOF 或半关闭标识上传完成，尤其在 Windows 管道上。发送成功头后出错直接关闭，不补零块、不插 JSON；客户端必须检查实收长度或终止块，CAR 还要验证闭包。客户端取消即关闭该连接；取消不能撤回已提交副作用。

### 2.3 调度与背压

客户端为短调用、长调用及流分池。服务端读完头即分类，默认未分类连接 32、短控制 64、慢操作（提交、启动、等待 App 等）32、数据流 16、订阅 32；分别限额，保留独立探活执行槽，满则拒绝。头超时 5 秒，空闲控制连接 30 秒回收；流连续 60 秒无 I/O 进展才取消，不按文件总长度或传输总时长超时。

Rust 异步运行时只调度、处理 I/O 与定时器；哈希、UnixFS、CAR、验签和阻塞存储进入有界工作池，按流轮转，给短操作预留容量。每流最多两段 256 KiB I/O 缓冲；块处理另从全局 128 MiB 预算按块领取，先取得足以完成当前工作的额度，再读取或生成。无额度暂停，背压传至 OS。大目录排序、DAG 遍历去重、临时索引使用有配额的磁盘结构；不得按文件、CAR 总长度或链接总数分配内存。磁盘不足拒绝新写，不驱逐受保护块。

## 3. 公共线型与 Kernel

以下为 TypeScript 风格的线型和方法签名。所有字段必填，可空显式传 `null`；对象闭合，只有标明为映射的字段允许自定义键。拒绝重复键、非法 Unicode、BOM、非有限数和不安全整数。错误与成功分离，不以参数开关改变成功类型。

```ts
type Empty = Record<string, never>
type UInt = number          // 0..4294967295 的整数
type U64 = string           // 无符号十进制，0..2^64-1，除 "0" 外无前导零
type Time = string          // UTC，YYYY-MM-DDTHH:mm:ss.sssZ
type Id = string            // 小写 UUIDv4
type Bytes = string         // RFC 4648 base64url，规范、无填充
type Cid = string           // CIDv1，小写 base32，前缀 b，无填充，sha2-256
type Path = string
type RootId = "main" | Id    // 固定主根或规范小写 UUIDv4
type Target = {rootId:RootId, path:Path} | {cid:Cid, path:Path}
type Cursor = string        // <boot Id>:<U64>
type KernelInfo = {
  abiVersion:"2.0.0", implementation:{name:string, version:string}, deviceId:Id, cursor:Cursor
}

kernel.ping({}): Empty
kernel.inspect({}): KernelInfo
```

`ping` 不查存储。`inspect` 仅给全局事件水位，不返回 HEAD、根清单、私有标记或 GC 控制。`implementation.version` 独立使用 SemVer，不用于协议协商。设备 ID 在本机初始化时随机生成并持久化，与热钥轮换、重启及树回滚无关。`Time` 必须是真实 UTC 日期；`Id` 的版本位为 4，变体位为 8/9/a/b。`U64` 上限为 `"18446744073709551615"`，不得经 JS Number 转换。严格 UTF-8，递归拒绝重复键和额外字段，所有键（含可空键）必填。

按 `rootId` 读指定根的当前 HEAD，或按 CID 读本地快照、子树或节点；两种选择器恰用一种，旧 `root` 字段非法。起点在请求开始时只捕获并保护一次。`path` 从该起点向下，`/` 表示自身；其余以 `/` 开头、不以 `/` 结尾，最多 4096 UTF-8 字节、256 段，每段 1–255 字节、NFC、区分大小写，禁止空段、`.`、`..`、反斜杠、NUL 和控制字符。无软链、盘符或宿主路径解释。JSON 路径不做 URL 解码。

### 3.1 Root：标识和租约

```ts
type Root = {rootId:RootId, headCid:Cid, expiresAt:Time|null}
type RootSnapshot = Root & {cursor:Cursor}

root.create({initialCid:Cid|null, ttlMs:UInt|null}): RootSnapshot
root.inspect({rootId:RootId}): RootSnapshot
root.list({}): {roots:Root[], cursor:Cursor}
root.renew({rootId:RootId, ttlMs:UInt}): RootSnapshot
root.delete({rootId:RootId}): Empty
```

`root.create` 不接受调用方指定 `rootId`，带该字段的请求报 `400 protocol.invalidRequest`。`root.create` 和 `root.renew` 的成功体不得返回 `rootId:"main"`；`root.renew` 的 `expiresAt` 必须是有效的 `Time`，不得为 `null`。创建或查询持久根（包括 `main`）成功时使用 `expiresAt:null`。

- 根标识不折叠、不裁剪、不作路径解释。`main` 初始化为规范空目录，永久且可提交；续租或删除报 `root.immutable`。创建前移除过期根，再在事务内检查额度；持久与租约共计最多 1024（含 `main`），最后一槽只有一胜。列表以单一快照和游标返回全部存活根，按 `rootId` 字节严格升序（UUIDv4 在 `main` 之前），不分页。
- `initialCid:null` 创建规范空目录；否则先固定本地引用，再检查完整闭包、摘要和规范布局，只接受目录或 Bundle，无效清单仍可作为目录。缺起点、缺后代、错型、错图、摘要失败分别见 §8。内核每次创建都分配新的小写 UUIDv4 作为 `rootId`，删除、到期或重启后也不得复用。创建响应丢失时结果未知；可用 `root.list` 对账，重试不保证幂等。
- `ttlMs:null` 为持久；否则整数 1000..900000，从创建成功线性化点计算。只有存活租约可续，截止取 `max(旧截止, now+ttlMs)`，不累计、不缩短、不转持久。用单调时钟判断 `now >= deadline` 失效，解析、出队和发布前均复核。持久化 UTC 截止、最近可信墙钟和授予时长，重启仅恢复剩余时间，停机计时；倒拨或时钟不可判时拒绝相关租约操作、冻结相关回收并告警，校时后核对。
- 删除和到期只移除根引用、不删块。缺失、已过期或已删除均为 `root.notFound`，重复删除不例外。针对同一根的生命周期写入和提交共享有界 FIFO（执行者之外最多 64 个等待，满报 `root.busy`）；排队不延寿、不持 DB 锁。不同根可并行建树。语法后先入队，随后检查根是否存活，再检查操作限制。创建、续租、删除、过期不发换头或生命周期事件。

## 4. Content：内容、传输与发布

### 4.1 可互算 CID 的内容轮廓

内容树块只接纳 `raw` 和 `dag-pb`，单块编码最多 2 MiB。下述 DAG-CBOR TID 是派生类型标识，不是 UnixFS 节点。`raw` 独立寻址时永远是原始块。`dag-pb` 必须是下述 UnixFS v1 节点，采用标准 DAG-PB 规范编码；整数用最短 varint，UnixFS Data 按字段号递增、重复 `blocksizes` 不打包，不写 mode、mtime 或其他未指明字段。`PBLink.Tsize` 必填，为子 DAG 编码总字节数，重复边重复计。大小、偏移累加均检查 U64 溢出。

- **文件**：从偏移 0 每 262144 字节切 raw 叶，末块可短，不补空块。自底向上每 174 个连续孩子组成一个 `File`，尾组即使只有一个也包同层，直到单根。至少一层 `File`；空文件无链接。`Data` 中仅写类型、显式 `filesize` 和逐链逻辑 `blocksizes`；链接按文件次序，`Name` 显式空串。由此即使单字节文件也不同于一个 raw 块。
- **目录**：`Directory` 仅写类型，链接名是合法且唯一的路径段，按 UTF-8 字节升序。平铺编码大于 256 KiB 则用 UnixFS HAMTShard，fanout 256、murmur3-x64-64、每层取下一字节、两位大写十六进制桶前缀，按标准 UnixFS 位图和冲突分桶规则编码；缩小时按同一阈值还原。桶不是路径段。导入校验索引、大小、链接类型及闭包，拒绝循环、超过 1024 层的物理图和不支持的布局，不隐式改 CID。

**Bundle** 是含直接子文件 `.bundle.yaml` 且通过结构检查的目录。按 `@ipab/bundle` 解析 UTF-8 YAML 单文档（兼容 JSON），拒绝重复键、非法 Unicode 和非 JSON 数据。清单至多 64 KiB。源清单与规范化 ABI 视图区分如下：

| 字段 | 源文件要求 | ABI 结果 |
|---|---|---|
| `title` | 必填，非空白字符串 | 原字符串 |
| `description` | 可省略，出现时为字符串 | 缺省 `""` |
| `entry` | 必填，安全相对路径 | 包内入口文件路径 |
| `type` | 必填，安全相对路径 | 包内纯类型定义文件路径 |
| `preview` | 可省略，出现时为非空白安全相对路径 | 预览清单文件路径，缺省 `null` |

路径必须解析到包内已有文件，满足 §3 加前导 `/` 后的段规则，长度不超过 1024 个 UTF-16 码元；另禁 `: * ? " < > |` 这些字符及段尾的点或空格。路径是原文；`#` 和 `%` 是普通文件名字符，不进行 URI 解码。上述文件名与 `.bundle.yaml`、`.bundle-ignore` 进行小写比较，不得重名或互为路径祖先。清单及类型源文件另允许格式标记 `version: 0`，只校验不进入五字段视图或类型哈希；拒绝其他未声明字段。

**类型标识**：按 `@ipab/bundle` 的 `normalizeBundleType` 与 `encodeSchema` 语义解析 `type` 指向的文件。纯类型仅含必需的有效 MIME 字符串 `contentType` 和可选的 `schema`（JSON Schema Draft 2020-12 对象或布尔值）。保留原 MIME 拼写和参数，不展开引用、不联网。`schema` 缺失时只编码 `{contentType}`，不得补 `null`、`true` 或 `{}`；显式 `false` 也必须保留。检查 Schema 合法性及数据限制（深度 64、节点 100000、规范块至多 1 MiB），按 canonical DAG-CBOR 编码**整个规范化纯类型对象**，取 `CIDv1(dag-cbor=0x71, sha2-256(bytes))` 为 `tid`。既不是类型文件的 UnixFS CID，也不是仅对 `schema` 字段求哈希。

互操作向量：`contentType: application/json` 无 Schema 时编码为 `a16b636f6e74656e7454797065706170706c69636174696f6e2f6a736f6e`，TID 为 `bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am`。改变注释或键序不改变 TID，却会改变源文件及 Bundle 的 CID，不能继承旧授信。类型源文件随目录真实链接保留，可重新推导 TID；无需额外 GC 根。`manifestCid` 是原始清单的 UnixFS 文件 CID。标记无效的目录仍可浏览、修复，不能按 Bundle 执行。入口业务校验、渲染预览和选择打开器不属于内核。

### 4.2 控制方法

```ts
type Manifest = {title:string, description:string, entry:string, type:string, preview:string|null}
type Node =
  | {kind:"file", size:U64}
  | {kind:"block", codec:"raw", size:U64}
  | {kind:"directory", entries:U64, invalidManifest:boolean}
  | {kind:"bundle", entries:U64, tid:Cid, manifestCid:Cid, manifest:Manifest}
type Resolved = {rootCid:Cid, cid:Cid}
type Inspection = Resolved & {node:Node}
type Entry = {name:string, cid:Cid, kind:Node["kind"]}
type Page = Resolved & {entries:Entry[], next:string|null}
type Receipt = {cid:Cid, protectedUntil:Time}
type Presence = "missing" | "partial" | "complete"
type Availability = {states:Presence[], protectedUntil:Time}
type Condition = {kind:"any"} | {kind:"absent"} | {kind:"equal", cid:Cid}
type Change =
  | {kind:"bind", path:Path, cid:Cid, expect:Condition}
  | {kind:"remove", path:Path, expect:Condition}

content.inspect({target:Target}): Inspection
content.list({target:Target, after:string|null, limit:UInt}): Page
content.probe({cids:Cid[]}): Availability
content.commit({rootId:RootId, expectedHead:Cid|null, changes:Change[]}):
  {rootId:RootId, previousHead:Cid, headCid:Cid, cursor:Cursor}
```

`rootCid` 是实际捕获的起点，`cid` 是终点。`entries` 只计直接逻辑子项。`list` 接受目录和 Bundle，按名字 UTF-8 字节升序返回严格大于 `after` 的项；首页传 `null`，`limit` 为 1–1024。还有项则 `next` 是本页末名，否则为 `null`。续页使用 `target={cid:上页.cid,path:"/"}`、`after=上页.next`，不重复解析当前根，不建立游标表。多次读取同一快照需传相同起点 CID；一致性不意味着永久保存。

成功页至多 1024 项，名称按 UTF-8 字节严格递增（不重复）。非 `null` 的 `next` 必须等于本页末项名称；空页只能返回 `next:null`。

### 4.3 数据面与增量流程

查询的原始字符必须符合 RFC 3986 的 `query`（`pchar`、`/`、`?`），转义必须为 `%HH`。裸 `|`、空格或非 ASCII 字节非法；路径中的 `|` 和空格可分别用 `%7C` 和 `%20`。

两类上传都返回 `Receipt`，与 `probe` 一样只操作共享块库，无 `rootId`，不修改任何根。两类下载均返回 `Ipab-Root-Cid`（捕获起点）与 `Ipab-Node-Cid`（终点）。文件和 CAR GET 恰收 `?rootId=main&path=%2Fdocs` 或 `?cid=<Cid>&path=%2F` 两种键组合之一；`path` 必填。按 `&` 与每项首个 `=` 切分，RFC 3986 严格 UTF-8 百分号解码一次，再检查键唯一性和闭合性；次序无关。拒绝空值、旧 `root`、重复（包括解码后重复）、未知键和坏转义。`+` 为字面量，`%252Fdocs` 解码后无起始 `/` 而拒绝，`%2Fa%252Fb` 得字面 `/a%2Fb`。不提供首块、分片或差量 GET。

**文件**：POST 从无名流按 §4.1 构造文件。GET 接受文件或 raw 块，分别发送逻辑内容或原始字节；总有 `ETag: "<终点CID>"`、`Accept-Ranges: bytes` 和实际 `Content-Length`。无 Range 返回 `200`，包括长度 0。仅支持单个 `bytes=a-b`、`bytes=a-`、`bytes=-n`，闭区间，末端裁至文件尾，过长后缀取全体。语法错误、反向或多段返回 `400`；空文件区间、零后缀或起点越界返回 `416` 和 `Content-Range: bytes */N`。成功 `206` 带 `Content-Range: bytes a-b/N`。沿 `blocksizes` 跳过无交集分支，不扫描前缀。Gateway 探测后以文件 CID 读，避免拖动播放时跨版本拼接；条件请求与媒体类型归 Gateway。

**子树**：GET 以目标为单根输出标准 CARv1；DAG-CBOR 头 `{version:1,roots:[CID]}`，头及各 `CID二进制 || 块字节` 记录前置最短无符号 varint 长度。按根优先、深度优先、编码链接顺序，每 CID 输出一次。POST 同样单根，头最多 4 KiB；先检查记录长度再分配，逐块验证 CID 与编码，顺序不限，重复只存一次。允许省略本地已有块，甚至只发头；结束时必须用并集验证整个根闭包，缺块不得发成功回执。无关块不发布。CAR 可承载文件、目录、Bundle 或原始块。

**省传而非仅省存储**：SDK 可流式生成规范 DAG 和磁盘索引，自根向下每批 `probe` 1–4096 个 CID，返回与输入等长同序。`complete` 表示已验证完整闭包，可跳过整个文件或子树；`partial` 表示本块在、闭包未确认，只下探；`missing` 表示本块不在，发送本块并继续下探。将缺块组成一次增量 CAR 上传，全命中则直接提交。不愿本地计算 CID 的调用方用文件 POST，只承诺存储去重。断线后重新探测，而不恢复旧字节流。

### 4.4 一次换根

1. `changes` 为 1–1024 项（空数组非法），路径不得为 `/`、重复或互为祖先。先检查根是否存活，再比较 `expectedHead`（`null` 仅跳过头比较）。固定 bind 闭包后，以同一旧树按数组次序校验每条 `expect`。`any` 不限制，`absent` 要求不存在，`equal` 要求 CID 相等；按内容比较，同一根内允许 ABA。缺祖先视为不存在，祖先非目录为类型错误。失败报告第一个冲突及实际值，不改变 HEAD。
2. 绑定创建缺失父目录；移除不存在的项在断言成立后无操作，保留空父目录。把变更构成路径前缀树，自底向上一次生成每个受影响目录的最终版本，复用未改子树，最后重新判别 Bundle。根始终是目录结构。
3. 同一根写入串行，不同根可以并行计算，DAG 计算不持全局发布锁。先耐久安装并保护所有新块，发布事务复核根的存活状态及旧头并原子切换该根及其 GC 引用。持久成功后在同一可见性边界发布一次 `content.headChanged`，返回对应水位。合法变更未换头则返回相同的前后 HEAD 和当前水位，不发事件。崩溃恢复只允许完整旧根或新根；丢 ACK 先按 `rootId` 查询当前状态，不猜测补发或自动覆盖。跨根以固定源 CID 在目标绑定，只 CAS 目标，不保证跨根原子移动；删除源是另一次有条件提交。

例如两个客户端都在旧根下以 `absent` 绑定不同名字，`expectedHead:null` 时可依次成功；若同名则只有一个成功。若都传旧根 CID，第一次实际换根后第二次必冲突。冲突只需重算条件，**无需重发受保护内容**。

### 4.5 GC：用 CID 保留期替代上传事务

GC 从全部存活根 HEAD、受保护旧头、活动引用、上传中引用和有效暂存沿真实链接标记。固定起点与检查存在性相对清扫原子完成。快照读、导出、提交、运行程序分别保护起点、候选闭包和程序闭包，直到操作结束或进程树退出。换出、删除、到期从实际摘除起保护旧 HEAD 完整闭包至少 900000 ms，同 CID 取最晚截止，重启不丢。过期只解除保护，不代表立即释放磁盘。

- 上传每个验证通过的块（含重复块）在入库时加入该操作的保护集，使用磁盘索引，不积攒内存列表。成功先把完整根保护到**完成后至少一小时**，再释放操作引用；失败、断连时已验证块从结束时起暂存一小时。崩溃恢复时遗留操作按失败处理，舍弃半块。无关块同样只暂存。不能只按首块写入时间计算期限。
- `probe` 的命中与加保护原子完成，完整项保护闭包，部分项仅保护本块。按 CID 合并取最长期限，回执时间为共同下界。跳过的依赖在超长上传期间由 SDK 到期前再次探测；未声明的依赖不能凭空保护。提交冲突不释放暂存。过期后只补实际缺失块。运行期用单调计时，持久化 UTC 截止时间，时钟异常保守延后清扫。
- 标记期间新增保护进入写屏障；清扫每批须与引用登记互斥，先处理新增引用的传递闭包，跳过本轮新块。删除与完整性索引失效同事务，不能把概率索引命中当作完整性证明。暂存与索引受磁盘配额约束。无永久 pin、上传句柄或连接租约；长期保留由上层挂树。

恢复先验证根与闭包，按版本重放待删文件，清理半块和过期名称；可疑索引或标记失败时不清扫。逻辑删除及待删记录同事务，按块版本物理回收；失败留任务重试。恢复后低优先级调度，之后每 15 分钟或达到配置磁盘预算的 85% 唤醒（压力触发间隔至少 60 秒）；单飞、批间让出、失败告警退避至最多 15 分钟，停机在批界退出，不依赖 Host。

```ts
gc.run({}): {generation:U64, markedBlocks:U64, sweptBlocks:U64,
             reclaimedBytes:U64, skippedNewBlocks:U64}
```

`POST /v2/gc/run` 仅本机同用户管理 IPC，启动显式 `--allow-manual-gc` 才允许，默认 `403 gc.disabled`。与自动 GC 共用单飞；已有在途报 `409 gc.busy`。同步等待，断连不撤销；不接受强制过期、指定删除、调钟等参数。物理回收失败为 `500 storage.failure`，统计不可用逻辑删除冒充实际回收字节。

## 5. Session：进程和透明消息

```ts
type Exit = {kind:"code", code:UInt} | {kind:"signal", signal:UInt}
          | {kind:"killed"} | {kind:"unknown"}
type State = {kind:"running"} | {kind:"stopping"}
           | {kind:"exited", endedAt:Time, exit:Exit}
type Process = {sessionId:Id, appCid:Cid, argv:string[], startedAt:Time, state:State}
type SessionSnapshot = {process:Process, cursor:Cursor}
type Payload = {data:Bytes}
type LogWindow = {first:U64, next:U64, end:U64, data:Bytes, cursor:Cursor}

session.start({appCid:Cid, argv:string[]}): SessionSnapshot
session.inspect({sessionId:Id}): SessionSnapshot
session.list({}): {processes:Process[], cursor:Cursor}
session.stop({sessionId:Id}): SessionSnapshot
session.kill({sessionId:Id}): SessionSnapshot
session.request({sessionId:Id, payload:Payload, timeoutMilliseconds:UInt}): Payload
session.notify({sessionId:Id, payload:Payload}): Empty
session.readLogs({sessionId:Id, offset:U64|null, limit:UInt}): LogWindow
```

### 5.1 进程边界

`argv` 至多 256 项、总计 8 KiB UTF-8，无 NUL，且紧凑 JSON 编码至多 9 KiB（保证整表可在响应预算内返回）。只作为程序参数，不解析 `target`、不接受 `env`、工作目录或解释器路径。所有 `Process` 快照及事件均保留调用方原始数组，不含解释器和入口。访问层可按 `running`、精确 `appCid` 及逐项同序相等的 `argv` 自行复用；查询不锁定会话，`start` 始终新建。参数对同实例客户端可见，不应包含秘密。

首个可执行轮廓为有效 Bundle 的 `.mjs` 文件入口，依赖随包提供。用安装时固定的本机 Node 直接执行 `node -- <受控入口> …argv`，不用 shell、搜索路径、预加载选项或在线安装。Node 是 App 运行时，不是 Daemon 的服务依赖；缺少运行时不影响其他模块。内核向子进程提供本实例的本机端点配置，不接收调用方覆盖。后续轮廓可按不可变包内容和已安装的受信执行适配器确定性选择，保持 `appCid + argv`、验权、进程监管与信封契约不变；未知或歧义轮廓拒绝执行。

预留资源、检查授信、固定并验证程序闭包，在私有只读运行目录安全物化；拒绝链接逃逸、保留名、大小写及 Unicode 折叠碰撞，清理继承环境与句柄，禁止从可写父目录加载依赖。最终验权和 OS 创建与授信变更串行，不能在物化期间被撤销后仍启动。运行时及目录完整性依赖 OS 保护。

Unix 创建独立进程组，用 exec 错误管道区分执行失败与执行后退出。Windows 挂起创建，加入禁止 breakaway 且 `KILL_ON_JOB_CLOSE` 的 Job 后恢复。仅在成功执行并纳入监管后发布 `running`，再处理暂存的早期输出与退出；此前失败须清理，不建记录、不发事件。`start` 返回发布瞬间快照，不表示业务已就绪。刚执行即崩溃也有退出墓碑。

`stop` 进入 `stopping`，停止接收新消息，发送下述停止帧并关闭 stdin，应用应清理子进程退出；5 秒后仍存活则强杀。`kill` 跳过宽限，Unix 对整个组发 SIGKILL，Windows 终止 Job。重复停止不延长期限，强杀可升级优雅停止；对墓碑返回原快照。调用只确认已受理，OS 确认后才发布 `exited`。主进程退出也要清理残余成员，限时 1 秒排空管道、结算等待者，再发布终态。Daemon 正常退出清组；Unix 可用看护进程监听父管道 EOF。受管程序不得脱离组；普通 POSIX 进程组不能隔离蓄意逃逸的同用户程序。

内存表默认最多 128 个活跃进程、256 个退出墓碑；墓碑 60 秒或满时按退出顺序淘汰。`list` 按启动时间和 ID 升序复制当前表，淘汰后查询返回不存在。重启不恢复。客户端断开不停止进程。

### 5.2 子进程口

stdin/stdout 是应用消息端口，不是另一套内核 API。每帧一个 UTF-8 JSON 对象加 LF，含 LF 至多 128 KiB。`data` 解码最多 64 KiB，可承载任意字节，业务错误也由两端约定；大对象传 CID。内核只检查外层和限长。

```ts
type Down = {kind:"request", id:Id, payload:Payload}
          | {kind:"notify", payload:Payload} | {kind:"stop"}
type Up = {kind:"response", id:Id, payload:Payload}
        | {kind:"message", payload:Payload}
```

内核生成随机 ID，按 `(sessionId,id)` 关联。每会话单写者串行写整行；应答可乱序，只回原请求，不进入广播。主动 `message` 只走统一事件流。`notify` 在整行写入后确认，不保证应用已处理。请求从排队起限 1–120000 毫秒；通知写入限 5 秒。超时或断连释放等待者，迟到、未知或重复响应丢弃；已开始的帧须写完或关闭通道，不得拼接下一帧。每会话最多 32 个等待者、1 MiB 写队列，另留停止帧空间；全局最多 256 个等待者。非法帧、写入卡死或通道损坏使等待请求失败并清理进程树。

stderr 持续排空，以不超过 16 KiB 原始字节切片，不等换行、不假定 UTF-8。每会话 256 KiB 内存环，写入与日志事件共用同一偏移。`first` 是最早保留偏移，`end` 是尾后偏移，从 0 计；`offset:null` 从 `first` 开始，旧偏移截到 `first`，超出 `end` 报错。`limit` 为 1–262144 字节，`next` 是本次返回末尾的下一偏移。`first > offset` 表明有缺口。日志随墓碑释放，绝不落盘或写入内容树。

## 6. Events：一个有界的权威序列

`GET /v2/events?topics=session.*,content.headChanged&sessions=*&roots=main`。无体；查询单次解码，三键必填且各一次，不接受其他键。各组为单独 `*` 或 1..128 个逗号分隔合法值（按原项计数），拒绝空项、混用星号。`topics` 接受下表精确名或完整域加 `.*`；`sessions` 仅限制会话域，`roots` 仅限制 `content.headChanged`，各项必须为合法 `RootId`，与事件的 `rootId` 精确匹配。组内取并、组间取交，重叠只投一次；Trust 仅随 topics，checkpoint 无条件投递。先验证帧再过滤。

| SSE `event` | 单行 `data` 的 JSON 类型 |
|---|---|
| `content.headChanged` | `{rootId:RootId, previousHead:Cid, headCid:Cid}` |
| `session.stateChanged` | `Process` |
| `session.message` | `{sessionId:Id, payload:Payload}` |
| `session.log` | `{sessionId:Id, offset:U64, data:Bytes}` |
| `trust.changed` | `{revision:U64, epoch:U64, generation:U64}` |
| `events.checkpoint` | `{}`，流控制帧，不参与过滤 |

```text
id: 93aaddbe-cd94-45ca-9bb2-b25d13b792b9:42
event: session.log
data: {"sessionId":"8fd8b5c7-0077-4211-b79e-c54f82434f06","offset":"0","data":"b2sK"}

```

每帧以空行结束。每次启动生成新 `boot`，序号从 0 开始，业务事件依次加一。状态可见、追加事件和生成查询快照水位共享一个发布顺序；先持久提交再发布。事件环默认最多 32 MiB、32768 条或 120 秒，任一先到淘汰最旧。检查点不分配新序号。

仅当 `trust.install` 安装更高 `generation` 的名册（含首次安装）或 `trust.apply` 返回 `changed:true` 时，每次变更发布一次 `trust.changed`。写入失败、幂等重交或忽略过低计数均不发布、不分配业务序号。载荷仅含该次提交的本机持久 `revision` 和当前名册的 `epoch`、`generation`，均为 §3 规定的规范无符号十进制字符串。不得携带签名、设备信息、任何 CID（含 `appCid`）、决定、撤销详情或其他字段。

两种写入与 §7 的最终启动验权必须共用**同一把串行锁**，顺序为：**持久提交 → 在统一事件总线上分配业务序号并将 `trust.changed` 追加到同一事件环 → 释放串行锁**。不得在提交与发布之间放行下一次写入或最终验权，不得在 HTTP 响应后异步补发或另设授信总线。发布不等待订阅者收取；无订阅者或调用方断连也不取消已提交变更的发布。

`trust.changed` 仅提示宿主重新核对授信，不代表特定应用已被撤销。宿主仍须定期对账，并在启动或事件缺口后重新查询 §7 的授信状态；持久 `revision` 不能代替事件游标。

无 `Last-Event-ID` 时先发当前水位检查点，再读后续。带该头时从严格大于该位置处读同一环，先回放再跟随，不切换队列。异启动、超前或早于最大已淘汰序号均在开流前返回 `409`。过滤允许跳号。追平后及每 15 秒发检查点，仅能越过已发送或已过滤的事件。每订阅最多 256 KiB 待写；写超时或未读项被覆盖时直接断开，不阻塞发布者。

客户端完整处理一帧后保存 `id`，重连按水位去重。初次加载、改过滤器或遇到 `409 events.invalidCursor` 时，按 `rootId` 用 `root.inspect` 取得目标根的原子快照及 cursor；缺根时停止对该根写入，并用 `root.list` 重新对账。目录真相取 `root.list/inspect`。会话可用 `kernel.inspect` 的全局水位、`session.list` 及日志对账；从同一启动的最小快照水位订阅，按对象忽略已包含的事件。启动不同或再次溢出则重取快照。墓碑到期由查询表对账，瞬时消息超窗不可恢复；需要可靠信箱的应用自行持久化。

## 7. Trust：批准必须看见撤销

### 7.1 两级签名，一次配置

Setup 在 ABI 之外固定唯一 Ed25519 冷根公钥，可放 OS 只读系统目录；没有在线设置、替换根或签名接口。Agent 只读审查准确 CID 并建议。用户自选授信端在每台设备独立生成并保护不可导出的热私钥，确认 CID、范围和动作后签发。冷根私钥不跨设备，只签完整设备名册；热钥不离机，只签应用决定。内核只验签，无 UI、无私钥。任意客户端可搬运公开凭证，内容导入本身没有授信副作用。

采用 JWS Compact（RFC 7515），固定 Ed25519，受保护头 `alg:"EdDSA"`（RFC 8037）。公钥为仅含 `kty:"OKP",crv:"Ed25519",x:Bytes` 的公共 JWK，`x` 为 32 字节；`KeyId` 为 RFC 7638 SHA-256 指纹的 base64url。头与载荷均为严格 UTF-8 JSON；验证原始两段 base64url 以点相连的 ASCII 字节和 64 字节签名，不重排 JSON。拒绝额外头、内嵌密钥、外部 URL、私钥、非规范编码及算法协商。

```ts
type KeyId = Bytes
type Signed = string
type Header = {alg:"EdDSA", kid:KeyId, typ:"ipab-roster-v1+jws"|"ipab-decision-v1+jws"}
type Member = {deviceId:Id, key:{kty:"OKP", crv:"Ed25519", x:Bytes}}
type Roster = {root:KeyId, generation:U64, epoch:U64, members:Member[]}
type Subject = {root:KeyId, epoch:U64, appCid:Cid, deviceId:Id|null}
type Decision = Subject & (
  | {action:"revoke", counter:U64}
  | {action:"approve", counter:U64, barrier:Bytes}
)
```

每份 JWS 不超过 64 KiB。名册头 `kid` 与载荷 `root` 均须等于已配置根指纹。`members` 最多 128 项，按设备 ID 的 ASCII 升序，设备与钥各自唯一，不得含根钥。授信链为**固定冷根 → 当前名册中的热钥 → 同一安全纪元内的决定**，不信任调用者提供的公钥。

**把名册防回滚和授信失效分开。** 冷根只保留最新完整名册，持久串行签发；`generation` 是每次编辑都递增的名册版本，`epoch` 是最近一次收缩信任边界时的名册版本。两者是逻辑整数，不取物理时间，不回绕、不复用。热钥决定只签 `epoch`，绝不签当前 `generation`。

| 冷根动作 | 新名册 | 对现有决定的影响 |
|---|---|---|
| 首次签发 | `generation = epoch = 1` | 无初始批准 |
| 纯扩编 | `generation += 1`，保留 `epoch` 和全部旧 `(deviceId, 公钥)` 对 | **完整保留**批准和撤销；新成员复用全体批准，定向批准不扩散 |
| 移除、替换、重绑任一旧成员（含同时扩编） | `generation += 1`，`epoch = 新 generation` | 旧纪元整体封闭；不得重新登记已泄露的私钥对应公钥 |

接收端只安装冷根签名的完整名册，检查 `1 ≤ epoch ≤ generation`。低版本拒绝，同版本同载荷幂等、异载荷拒绝并告警。高版本允许跳跃：同 `epoch` 必须逐对包含本地全部成员；不同 `epoch` 必须满足 `本地 generation < 新 epoch ≤ 新 generation`。初次安装视本地两个数为 0。不能因跳过中间版本、看到相同设备 ID 或最终人数增加而自行推断是纯扩编。冷根不得分叉签发；跳版验证依赖冷根遵守此规则。

安装与决定写入、最终启动验权串行。跨纪元时在同一持久事务中切换当前名册和决定命名空间，立即使旧批准及任意高计数不可见；不复制旧水位，旧分区异步回收。每次验权仍须检查签发热钥和目标设备的当前成员资格。未安装名册或本机不在名册中不得启动。只搬运最新签名名册，不回放成员历史，不修改系统根配置。

**为何在收缩时仍选择整体重批？** 设甲批准 X，乙撤销 X，随后乙的钥泄露并被移除。仅删除乙的记录会复活甲的旧批准；只保留本机见过的乙撤销，又会让先收到除名、后收到乙撤销的离线副本得出相反结论。没有可信时钟，不能区分乙在除名前的真撤销和泄露后补签的“旧撤销”。本规范把收缩视为显式安全重置，代价是此时其他热钥的旧批准也需重签；不要求冷根逐 App 裁决、永久保存退休钥或同步全部历史。**日常加设备没有该代价。** 若要求除名时也无条件保留其他批准，则须另引入可信的撤销集合检查点或等价协调机制，不能只删一个成员后过滤其签名。

### 7.2 方法

```ts
type Authority = {root:KeyId, generation:U64, epoch:U64, roster:Signed|null}
type Verdict = {trusted:boolean, epoch:U64, barrier:Bytes}
type Evidence = {epoch:U64, records:Signed[], next:KeyId|null, revision:U64}

trust.inspect({}): Authority
trust.install({roster:Signed}): Authority
trust.evaluate({appCid:Cid, deviceId:Id}): Verdict
trust.apply({decision:Signed}): {changed:boolean}
trust.list({appCid:Cid, deviceId:Id|null, after:KeyId|null, limit:UInt}): Evidence
```

无名册时 `generation:"0"`、`epoch:"0"`、`roster:null`。`evaluate` 查询指定设备，启动时目标只能是本机。`list` 按精确范围、签发者指纹 ASCII 升序分页，每个签发者最多两条原签名（撤销在前），每页 1–16 个签发者，`after` 排他，首页 `null`，有后页时 `next` 为末指纹。`revision` 是本机每次实际变更递增的持久序号，跨页变化须重读。同步端先送名册、再送撤销、最后送批准。新成员的决定早于名册到达时拒绝且不缓存，由搬运方补齐名册再重交。无需先有程序内容，授信也不保活程序。

### 7.3 乱序、并发与重放

`deviceId:null` 表示全体设备，是 SDK 默认值；否则只针对指定名册成员。批准和撤销都验证 `typ`、根、当前 `epoch`、准确 `appCid`、目标与当前名册中 `kid` 对应的热钥签名。普通连接不能裸改布尔值。每把热钥在签发端持久维护正计数，每次签署前原子递增，不能复用；丢失计数或耗尽则换钥。不同签发者的数字**不比较大小**，绝不拿热钥计数推进名册版本、纪元、本机修订号或其他热钥的计数。

1. 按 `(epoch, appCid, 目标或全体, 签发者, 动作)` 仅保留最高计数与原签名。低计数或相同载荷重交不改变状态；同键同计数异内容拒绝。撤销与批准分存，较大的批准不能吞掉迟到的撤销。验证当前纪元与成员、比较及持久更新同事务完成。
2. 对同纪元同一 CID，令 `G` 为全体范围每把热钥最新撤销的列表，`L(d)` 为仅针对 d 的同类列表。每项为 `[签发者指纹,计数十进制字符串]`，按指纹 ASCII 升序，无记录不列。`B(G,L)` 是 `SHA-256(UTF8(JCS([G,L])))` 的无填充 base64url（RFC 8785）。列表只含实际撤销，不含名册版本或零分量，故纯扩编不改变任何既有屏障。
3. `evaluate(d).barrier` 为 `B(G,L(d))`。定向批准签入该值。全体批准签入 `B(G,[])`，签发端可从 `list(deviceId:null)` 计算。撤销不需引用任何批准，收到即纳入列表。批准可以先于所依赖的撤销到达；**只保存，不将摘要当作撤销证据**。
4. 目标在当前名册中，且存在一份当前纪元、签发热钥仍有效、适用于目标的批准，其 `barrier` 精确等于 `B(G,L(d))`，才是 `trusted:true`。全体批准还要求 `L(d)` 为空。否则为 `false`。因此定向撤销后只能定向重批；新全体撤销同时压过旧定向批准。任何内容位变化均需另行审查新 CID。

例如甲批准 X，乙撤销 X，丙离线时也批准 X。收到乙的撤销后，甲、丙未见该撤销的签名无论计数多高都不再放行。只有看到新屏障并重新批准才可恢复。离线节点无法预知未送达的撤销；已获签发权的恶意热钥也能主动重批，应由冷根移出名册。撤销只阻止后续启动，立即停机由管理端组合 `list` 与 `kill`。

生效库与根配置均在内容库之外，独立目录、ACL 与事务存储，不随 CAR、GC 或 HEAD 回滚。当前纪元撤销不得按时间或名册扩编淘汰。保留撤销写入余量，库不可可靠读取或持久化时禁止新启动，不以空库回退。高安全部署须保护签发端、状态写权限和防回滚锚；仅有同用户文件权限与消息签名无法抵御整机回滚或同权限任意改库。

## 8. 统一错误与恢复

成功头之前，所有路由的失败均为非 2xx、`application/json`，响应体固定如下。`code` 取下表闭合集合，`message` 仅供诊断，不含宿主路径、密钥或原始载荷。未指定附加信息时 `detail:null`。

```ts
type Detail =
  | {kind:"field", pointer:string}                  // RFC 6901
  | {kind:"head", actual:Cid}
  | {kind:"path", index:UInt, actual:Cid|null}     // 变更下标从 0 开始
  | {kind:"missing", cids:Cid[]}                    // 至多前 64 项
  | {kind:"cursor", earliest:Cursor, current:Cursor}
  | {kind:"authority", generation:U64, epoch:U64}
type Failure = {error:{code:ErrorCode, message:string, detail:Detail|null}}
```

| HTTP | `code` | 语义 |
|---|---|---|
| 400 | `protocol.invalidRequest`、`protocol.invalidRange` | 字段、路径、批内重叠、帧或区间语法错误 |
| 403 | `trust.invalidSignature`、`trust.untrusted` | 签名链或签发者无效；程序未授信 |
| 403 | `gc.disabled` | 未启用手动 GC |
| 404 | `protocol.unknownRoute`、`content.notFound`、`session.notFound` | 路由、节点或会话不存在 |
| 404 | `root.notFound` | 名称不存在、已删或已过期 |
| 405 | `protocol.wrongMethod` | 动词错误，附 `Allow` |
| 408 | `protocol.timeout` | 请求读取超时 |
| 409 | `content.headConflict`、`content.pathConflict` | 分别带 `head`、`path` |
| 409 | `content.incomplete`、`session.notRunning` | 闭包缺块带 `missing`；进程不接收消息 |
| 409 | `events.invalidCursor` | 带 `cursor`，`earliest` 是仍可接续的最小水位 |
| 409 | `trust.generationConflict`、`trust.epochConflict`、`trust.counterConflict` | 名册版本或安全纪元不符带 `authority`；计数复用 |
| 409 | `root.immutable`、`gc.busy` | 禁止删除或续租、已有回收 |
| 413 | `protocol.tooLarge` | 正文、块、深度、批次或信封超限 |
| 415 | `protocol.unsupportedMedia` | 媒体类型或编码不支持 |
| 416 | `content.unsatisfiedRange` | 文件区间无交集 |
| 422 | `content.wrongKind`、`content.invalidGraph`、`content.digestMismatch` | 节点类型、CAR 或 DAG 布局、哈希不符 |
| 422 | `session.invalidProgram`、`session.invalidOffset`、`trust.invalidCredential` | 不可执行、日志偏移超前、凭证结构不合规 |
| 429 | `root.limit`、`root.busy` | 存活根配额或单根排队预算已满 |
| 431 | `protocol.headersTooLarge` | 请求头超限 |
| 500 | `kernel.internalError`、`storage.failure` | 内部错误或存储异常 |
| 502 | `session.startFailed`、`session.channelFailed` | OS 启动失败、子进程退出或通道损坏 |
| 503 | `kernel.busy`、`trust.unavailable` | 资源池饱和或安全状态不可用 |
| 504 | `session.timeout` | 消息等待超时 |
| 507 | `storage.full` | 空间或配额耗尽 |

上述六个新增错误码的 `detail` 必须为 `null`。表中要求结构化 detail 的错误必须带指定联合分支；其他继承码可用 `null` 或诊断字段 `field`。`content.notFound` 包括初始 CID 缺起点，已知起点但缺后代为 `content.incomplete`。`429` 限制单根或根目录额度，不等同于全局资源繁忙 `503`。

传输中断不是内核错误响应。只读请求可固定 CID 重试；过载退避，凭证可重交，上传先探测，提交先核对。启动、通知和业务请求丢失响应时结果未知，禁止自动重发。内核不维护通用请求历史或承诺恰好一次。

## 9. 取舍与验收

本机多连接换来独立背压，不再构造多路复用协议。文件流服务无需理解 UnixFS 的普通读写者，CAR 服务整树与增量；二者共用同一块库、保护规则和提交点。事件环只负责短期接续，进程和日志快照承担重建。授信只在撤销顺序上保留必要状态，不引入角色、中心时钟或在线挑战。

K1 的纯线型正反例见 [`spec/golden-vectors/kernel-abi-2.0.json`](golden-vectors/kernel-abi-2.0.json)。运行期切换后的跨语言实现还须验证：

1. 三平台验证同用户连接、异用户拒绝、陈旧端点与抢占处理；任意切分 HTTP 和管道读写，截断流不得成功。限速传输 10 GiB 时并行探活、订阅及受控 GC，内存不随传输量线性增长。
2. 比对空文件、整块、跨 174 块和 HAMT 阈值两侧的 CID；CAR 乱序、重复、缺块、坏哈希与仅头导入；随机区间跨块、后缀、空文件和 `416`。
3. 两写者对同一根和不同根执行 CAS、批末失败、上传超出暂存期、去重命中后换根、提交冲突不重传；在落块后和换根后分别模拟崩溃。
4. 两网关并发请求乱序应答、启动失败与立即崩溃、强杀后无受管残留；二进制日志覆写、过滤水位推进、慢订阅断流及重启拒绝旧水位。
5. 枚举全体批准、定向撤销、离线并发批准、全体撤销与显式重批的投递顺序；确认旧签名不能复活、其他设备不受定向撤销影响，导入包含凭证的内容不改变授信。
6. 名册 `(generation,epoch)` 从 `(1,1)` 扩编到 `(2,1)` 再到 `(3,1)`；跳版和逐版安装均保留全部 30 个既有批准及所有撤销。移除持有 U64 最大计数的钥至 `(4,4)` 后再扩编至 `(5,4)`；直跳 `(5,4)` 同样拒绝旧决定，新热钥从 1 正常签发。拒绝在同一纪元偷换成员，验证重启无回退。
7. 同 UID 并发两个深路径工作台，验证端点、锁、树、App 回连及授信互不串用；同目录别名不能启动第二个写者。核对 §4.1 的 TID 向量及 Schema 缺省与显式 `true` 的差异；验证原样参数可经快照及事件回读。
