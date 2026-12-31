# `@ipab/kernel-client`：本机 ABI 2.0.0

`0.4.0-rc.2` 候选要求 Node.js 22+，与同候选版本的 `@ipab/kernel`、平台包和 Rust 内核一起使用。没有 v1 协商或回退；`kernel.inspect()` 不再返回全局头。Windows 走本机 Named Pipe，Linux/macOS 走 UDS。宿主可以传已有 `stateDir`；受管子进程只应使用注入的 `IPAB_KERNEL_ENDPOINT`，不能回退到其他工作台。IPC 由内核的 OS 同用户策略保护，根不是访问控制边界。

```ts
import { KernelClient } from "@ipab/kernel-client";

const endpoint = process.env.IPAB_KERNEL_ENDPOINT;
if (!endpoint) throw new Error("Missing IPAB_KERNEL_ENDPOINT");
const client = new KernelClient({ endpoint });
const root = await client.root.create({ initialCid: null, ttlMs: 60_000 });
const receipt = await client.uploadFile(Buffer.from("hello"));
const commit = await client.content.commit({
  rootId: root.rootId,
  expectedHead: root.headCid,
  changes: [{ kind: "bind", path: "/hello.txt", cid: receipt.cid, expect: { kind: "absent" } }],
});

const target = { rootId: root.rootId, path: "/" };
const page = await client.content.list({ target, after: null, limit: 1 });
if (page.next !== null) {
  await client.content.list({ target: { cid: page.cid, path: "/" }, after: page.next, limit: 1 });
}
const file = await client.downloadFile({
  target: { cid: commit.headCid, path: "/hello.txt" }, range: { start: 0 },
});
for await (const chunk of file.stream) process.stdout.write(chunk);
const car = await client.downloadCar({ target: { cid: commit.headCid, path: "/" } });
await client.uploadCar(car.stream);
```

- `root.create` 的两个键必填；`initialCid: null` 代表空目录，`ttlMs: null` 代表永久根。有期限的根只能续租，不能改为永久；永久 `main` 不能续租或删除。调用者不能指定根 ID。丢失创建 ACK 时用 `root.list()` 对账；提交丢失 ACK 时检查相应根，不应自动重试。
- `Target` 只接受 `{rootId,path}` 或 `{cid,path}`。读可变根时必须用返回的固定 CID 续页。`expectedHead: null` 只跳过头比较，不跳过路径条件。文件和 CAR 上传不发布内容；增量 CAR 可以省略已在本地且能补齐闭包的块，下载始终是完整单根 CARv1。
- `subscribeEvents({topics:["content.*"],sessions:["*"],roots:[root.rootId],lastEventId?,signal?})` 的三种过滤都必填；每组是 `["*"]` 或非空精确值数组。`roots` 只过滤 `content.headChanged`。处理完事件再保存 `id`，重连以 `lastEventId` 严格续传；遇 `events.invalidCursor` 或改变过滤器先重新获取相关根、会话和授信快照，再从同启动周期的水位对账。
- 管理员明确使用 `--allow-manual-gc` 启动内核后才可 `await client.gc.run()`；默认 `403 gc.disabled`，并发 `409 gc.busy`，没有强删或指定时钟参数。报告计数是十进制字符串；需要运算时用 `BigInt`。
- 合法内核拒绝是保留 `code/httpStatus/detail` 的 `KernelApiError`，不合法线型是 `KernelProtocolError`；取消和断连可能在开始读流后才报错。读取完成、主动销毁流或退出订阅；不要把拿到响应头当作下载成功。
- CAR 下载逐块验摘要、顺序及根闭包，正常读到流结束才表示验证完成；不完整的下载不会当作增量 CAR。验证只在系统临时目录暂存 CID 索引（最多 128 MiB 待遍历 CID、1048576 个已访问 CID），正常结束、取消和失败后清理；临时空间不足或超限时流报错。控制面等待由内核及调用方的 `signal` 决定，不使用流式传输的 60 秒无进展超时。
