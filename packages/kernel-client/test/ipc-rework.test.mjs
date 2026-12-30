import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { KernelApiError, KernelClient, KernelProtocolError } from "../dist/index.js";

const cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
const receipt = JSON.stringify({ cid, protectedUntil: "2026-01-01T00:00:00.000Z" });
const json = (status, body) => `HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`;

async function fixture(handler, run) {
  const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\k7-${randomUUID()}` :
    path.join(os.tmpdir(), `k7-${randomUUID()}.sock`);
  const server = net.createServer(handler);
  const sockets = new Set();
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("error", () => {});
    socket.on("close", () => sockets.delete(socket));
  });
  server.listen(endpoint);
  await once(server, "listening");
  try {
    await run(new KernelClient({ endpoint }));
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
}

for (const upload of ["uploadFile", "uploadCar"]) {
  test(`${upload} requires a complete request before accepting a receipt`, { timeout: 5000 }, async () => {
    await fixture((socket) => socket.once("data", () => socket.end(json("200 OK", receipt))),
      async (client) => {
        const source = new PassThrough();
        source.write("partial");
        await assert.rejects(client[upload](source), KernelProtocolError);
        assert.ok(source.destroyed && !source.readableEnded);
      });
  });
  test(`${upload} preserves early API rejection and promptly handles source failure or close`, { timeout: 5000 }, async () => {
    const body = '{"error":{"code":"protocol.tooLarge","message":"too large","detail":null}}';
    await fixture((socket) => socket.once("data", () => socket.end(json("413 Too Large", body))),
      async (client) => {
        const source = new PassThrough();
        source.write("partial");
        await assert.rejects(client[upload](source), (error) =>
          error instanceof KernelApiError && error.code === "protocol.tooLarge");
        assert.ok(source.destroyed);
      });
    for (const cause of [new Error("source failed"), undefined]) {
      await fixture((socket) => socket.resume(), async (client) => {
        const source = new PassThrough();
        const result = client[upload](source, { signal: AbortSignal.timeout(1000) });
        source.write("partial");
        source.destroy(cause);
        await assert.rejects(result, cause ? (error) => error === cause : KernelProtocolError);
      });
    }
  });
}

test("ordinary JSON rejects chunked success and error; unknown local options never connect", { timeout: 5000 }, async () => {
  for (const [status, data] of [["200 OK", "{}"],
    ["403 Forbidden", '{"error":{"code":"gc.disabled","message":"disabled","detail":null}}']]) {
    await fixture((socket) => socket.once("data", () => socket.end(`HTTP/1.1 ${status}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n${data.length.toString(16)}\r\n${data}\r\n0\r\n\r\n`)),
      async (client) => await assert.rejects(status.startsWith("200") ? client.kernel.ping() : client.gc.run(), KernelProtocolError));
  }
  let connections = 0;
  await fixture((socket) => { connections++; socket.destroy(); }, async (client) => {
    const target = { cid, path: "/" };
    await assert.rejects(client.downloadFile({ target, extra: true }), KernelProtocolError);
    await assert.rejects(client.downloadCar({ target, extra: true }), KernelProtocolError);
    await assert.rejects(client.subscribeEvents({ topics: ["*"], sessions: ["*"], roots: ["*"], extra: true }).next(), KernelProtocolError);
    assert.equal(connections, 0);
  });
});

test("90-second session waits and synchronous GC have no 60-second streaming timer", { timeout: 5000 }, async (t) => {
  const original = http.ClientRequest.prototype.setTimeout;
  const timers = [];
  t.mock.method(http.ClientRequest.prototype, "setTimeout", function (ms, cb) {
    timers.push(ms);
    // Accelerate the unwanted transport timeout without waiting a minute.
    return original.call(this, ms === 60_000 ? 5 : ms, cb);
  });
  let replies = 0;
  const payloads = ['{"data":"b2s"}',
    '{"generation":"1","markedBlocks":"0","sweptBlocks":"0","reclaimedBytes":"0","skippedNewBlocks":"0"}'];
  await fixture((socket) => socket.once("data", () => {
    const body = payloads[replies++];
    setTimeout(() => { if (!socket.destroyed) socket.end(json("200 OK", body)); }, 30);
  }), async (client) => {
    assert.deepEqual(await client.session.request({
      sessionId: "00000000-0000-4000-8000-000000000001", payload: { data: "" },
      timeoutMilliseconds: 90_000,
    }), { data: "b2s" });
    assert.equal((await client.gc.run()).generation, "1");
    assert.ok(!timers.includes(60_000));
  });
  await fixture((socket) => socket.resume(), async (client) => {
    const controller = new AbortController();
    const reason = new Error("cancel pending control");
    const result = client.gc.run({}, { signal: controller.signal });
    controller.abort(reason);
    await assert.rejects(result, (error) => error === reason);
  });
});

const rawCid = (codec, block) => Buffer.concat([Buffer.from([1, codec, 0x12, 32]), createHash("sha256").update(block).digest()]);
const prefix = (bytes) => Buffer.concat([Buffer.from([bytes.length]), bytes]);
const header = (binary) => prefix(Buffer.concat([
  Buffer.from("a265726f6f747381d82a582500", "hex"), binary, Buffer.from("6776657273696f6e01", "hex"),
]));
const section = (binary, block) => prefix(Buffer.concat([binary, block]));
const carResponse = (root) => `HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ipld.car; version=1\r\nIpab-Root-Cid: ${root}\r\nIpab-Node-Cid: ${root}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n`;
const asText = (binary) => {
  let acc = 0, bits = 0, output = "b";
  for (const byte of binary) {
    acc = (acc << 8) | byte;
    bits += 8;
    for (; bits >= 5;) {
      bits -= 5;
      output += "abcdefghijklmnopqrstuvwxyz234567"[(acc >> bits) & 31];
    }
  }
  return output + (bits ? "abcdefghijklmnopqrstuvwxyz234567"[(acc << (5 - bits)) & 31] : "");
};

test("HTTP-complete CAR rejects empty, wrong root, missing child and corrupt blocks", { timeout: 5000 }, async () => {
  const body = Buffer.from("data");
  const child = rawCid(0x55, body);
  const link = Buffer.concat([Buffer.from([0x12]), prefix(Buffer.concat([
    Buffer.from([0x0a]), prefix(child), Buffer.from([0x18, body.length]),
  ]))]);
  // Two links may share one emitted block.
  const pb = Buffer.concat([link, link]);
  const binary = rawCid(0x70, pb);
  const root = asText(binary);
  const initial = Buffer.concat([header(binary), section(binary, pb)]);
  for (const [bytes, valid] of [
    [Buffer.alloc(0), false],
    [header(child), false],
    [initial, false],
    [Buffer.concat([initial, section(child, Buffer.from("fake"))]), false],
    [Buffer.concat([header(binary), section(child, body), section(binary, pb)]), false],
    [Buffer.concat([initial, section(child, body), Buffer.from([0x80])]), false],
    [Buffer.concat([initial, section(child, body), section(child, body)]), false],
    [Buffer.concat([initial, section(child, body)]), true],
  ]) {
    await fixture((socket) => socket.once("data", () => {
      socket.write(carResponse(root));
      // One byte per HTTP chunk also exercises arbitrary record boundaries.
      for (const byte of bytes) socket.write(Buffer.from([49, 13, 10, byte, 13, 10]));
      socket.end("0\r\n\r\n");
    }), async (client) => {
      const { stream } = await client.downloadCar({ target: { cid: root, path: "/" } });
      if (valid) assert.deepEqual(Buffer.concat(await stream.toArray()), bytes);
      else await assert.rejects(stream.toArray(), KernelProtocolError);
    });
  }
});

test("destroying a partially read CAR interrupts an outstanding IPC read", { timeout: 5000 }, async () => {
  const binary = rawCid(0x55, Buffer.from("data"));
  const root = asText(binary);
  const bytes = header(binary);
  const { promise: disconnected, resolve } = Promise.withResolvers();
  await fixture((socket) => {
    socket.once("close", resolve);
    socket.once("data", () => {
      socket.write(carResponse(root));
      socket.write(`${bytes.length.toString(16)}\r\n`);
      socket.write(bytes);
      socket.write("\r\n");
    });
  }, async (client) => {
    const { stream } = await client.downloadCar({ target: { cid: root, path: "/" } });
    await once(stream, "data");
    const closed = once(stream, "close");
    stream.destroy();
    await Promise.all([closed, disconnected]);
  });
});
