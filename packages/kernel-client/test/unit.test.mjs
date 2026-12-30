import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { once } from "node:events";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ERROR_CODES,
  ERROR_CODE_HTTP_STATUS,
  KernelApiError,
  KernelClient,
  KernelProtocolError,
  SseFrameParser,
  buildEventsQuery,
  buildTargetQuery,
  computeSidHash,
  computeStateHash,
  deriveEndpoint,
  deriveUnixEndpoint,
  deriveWindowsEndpoint,
  formatRangeHeader,
  parseFailureEnvelope,
  parseStrictJson,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

describe("public ABI v2 client", () => {
  it("exposes roots and rejects invalid requests before opening IPC", async () => {
    const client = new KernelClient({ endpoint: process.platform === "win32" ?
      `\\\\.\\pipe\\missing-k7-${crypto.randomUUID()}` : `/missing-k7-${crypto.randomUUID()}.sock` });
    assert.equal(typeof client.root.list, "function");
    await assert.rejects(client.root.create({ initialCid: null, ttlMs: NaN }), KernelProtocolError);
    await assert.rejects(client.root.create({ initialCid: null, ttlMs: null, toJSON: () => ({}) }), KernelProtocolError);
    await assert.rejects(client.content.inspect({ target: { root: null, path: "/" } }), KernelProtocolError);
    await assert.rejects(client.gc.run({ force: true }), KernelProtocolError);
  });

  it("uses v2 on local IPC and rejects malformed successes and truncated file streams", { timeout: 10_000 }, async () => {
    const endpoint = process.platform === "win32" ? `\\\\.\\pipe\\k7-${crypto.randomUUID()}`
      : path.join(os.tmpdir(), `k7-${crypto.randomUUID()}.sock`);
    const cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    const replies = [
      ["POST /v2/kernel/ping HTTP/1.1", "application/json", 2, "{}", ""],
      ["POST /v2/kernel/ping HTTP/1.1", "application/json", 13, '{"a":1,"a":2}', ""],
      [`GET /v2/content/file?cid=${cid}&path=%2F HTTP/1.1`, "application/octet-stream", 5, "12",
        `Ipab-Root-Cid: ${cid}\r\nIpab-Node-Cid: ${cid}\r\nETag: "${cid}"\r\nAccept-Ranges: bytes\r\n`],
    ];
    const seen = [];
    const server = net.createServer((socket) => {
      let raw = "";
      socket.on("data", (chunk) => {
        raw += chunk.toString("utf8");
        const end = raw.indexOf("\r\n\r\n");
        if (end < 0 || (raw.startsWith("POST") && raw.length < end + 6)) return;
        const [request, media, length, body, extra] = replies.shift();
        seen.push([request, raw.slice(0, raw.indexOf("\r\n"))]);
        socket.end(`HTTP/1.1 200 OK\r\nContent-Type: ${media}\r\nContent-Length: ${length}\r\n${extra}Connection: close\r\n\r\n${body}`);
      });
    });
    server.listen(endpoint);
    await once(server, "listening");
    try {
      const client = new KernelClient({ endpoint });
      assert.deepEqual(await client.kernel.ping(), {});
      await assert.rejects(client.kernel.ping(), KernelProtocolError);
      const result = await client.downloadFile({ target: { cid, path: "/" } });
      await assert.rejects(result.stream.toArray(), /aborted|incomplete|premature/i);
      assert.equal(replies.length, 0);
      assert.ok(seen.every(([expected, actual]) => expected === actual));
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe("Deterministic endpoint derivation (C01–C04)", () => {
  it("computes 32-char lowercase stateHash matching Rust SHA-256(UTF8(canonical))[0:32]", () => {
    const sample = "/Users/example/workbench";
    const expected = crypto
      .createHash("sha256")
      .update(Buffer.from(sample, "utf8"))
      .digest("hex")
      .slice(0, 32);
    assert.equal(computeStateHash(sample), expected);
    assert.equal(computeStateHash(sample).length, 32);
  });

  it("derives macOS, Linux (/run/user present vs absent), and other Unix socket paths", () => {
    const canonical = "/Users/example/state";
    const hash = computeStateHash(canonical);

    assert.equal(
      deriveUnixEndpoint(canonical, { platform: "darwin", euid: 501, runUserExists: false }),
      `/private/tmp/ipab-501/${hash}.sock`
    );
    assert.equal(
      deriveUnixEndpoint(canonical, { platform: "linux", euid: 1000, runUserExists: true }),
      `/run/user/1000/ipab/${hash}.sock`
    );
    assert.equal(
      deriveUnixEndpoint(canonical, { platform: "linux", euid: 1000, runUserExists: false }),
      `/tmp/ipab-1000/${hash}.sock`
    );
  });

  it("derives Windows Named Pipe using full 64-char sidHash and 32-char stateHash", () => {
    const canonical = "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\ipab\\state";
    const sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    const expectedSidHash = crypto
      .createHash("sha256")
      .update(Buffer.from(sid, "utf8"))
      .digest("hex");
    const expectedStateHash = computeStateHash(canonical);

    assert.equal(computeSidHash(sid), expectedSidHash);
    assert.equal(expectedSidHash.length, 64);
    assert.equal(
      deriveWindowsEndpoint(canonical, sid),
      `\\\\.\\pipe\\ipab-${expectedSidHash}-${expectedStateHash}`
    );
  });

  it("canonicalizes real directories and symlink aliases identically on host OS", () => {
    const base = path.join(REPO_ROOT, ".test-tmp", `endpoint-unit-${process.pid}`);
    const realDir = path.join(base, "real-state");
    const linkDir = path.join(base, "link-state");
    fs.mkdirSync(realDir, { recursive: true });
    try {
      if (process.platform !== "win32") {
        fs.symlinkSync(realDir, linkDir);
        assert.equal(deriveEndpoint(realDir), deriveEndpoint(linkDir));
      }
      assert.equal(
        deriveEndpoint(realDir),
        deriveEndpoint(realDir + path.sep)
      );
      assert.throws(() => deriveEndpoint(path.join(base, "nonexistent")));
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("ABI §8 ErrorCode, Failure envelope & strict JSON (C07–C11)", () => {
  it("rejects lossy wire values and mismatched failure status", () => {
    for (const raw of [
      Buffer.from([34, 0xff, 34]), '"\\ud800"', '{"\\udfff":1}', '1e999',
      '9007199254740993', '{"a":{"z":0,"\\u007a":1}}', '"\\q"',
    ]) {
      assert.throws(() => parseStrictJson(raw), KernelProtocolError);
    }
    assert.throws(() => parseFailureEnvelope(
      Buffer.from('{"error":{"code":"protocol.invalidRange","message":"bad","detail":null}}'),
      416, {}
    ), KernelProtocolError);
  });

  it("covers all 41 ABI 2.0.0 ErrorCodes with exact HTTP status mapping", () => {
    assert.equal(ERROR_CODES.length, 41);
    assert.equal(Object.keys(ERROR_CODE_HTTP_STATUS).length, 41);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.invalidRequest"], 400);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.invalidRange"], 400);
    assert.equal(ERROR_CODE_HTTP_STATUS["trust.invalidSignature"], 403);
    assert.equal(ERROR_CODE_HTTP_STATUS["trust.untrusted"], 403);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.unknownRoute"], 404);
    assert.equal(ERROR_CODE_HTTP_STATUS["content.notFound"], 404);
    assert.equal(ERROR_CODE_HTTP_STATUS["session.notFound"], 404);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.wrongMethod"], 405);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.timeout"], 408);
    assert.equal(ERROR_CODE_HTTP_STATUS["events.invalidCursor"], 409);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.tooLarge"], 413);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.unsupportedMedia"], 415);
    assert.equal(ERROR_CODE_HTTP_STATUS["content.unsatisfiedRange"], 416);
    assert.equal(ERROR_CODE_HTTP_STATUS["trust.invalidCredential"], 422);
    assert.equal(ERROR_CODE_HTTP_STATUS["protocol.headersTooLarge"], 431);
    assert.equal(ERROR_CODE_HTTP_STATUS["kernel.internalError"], 500);
    assert.equal(ERROR_CODE_HTTP_STATUS["session.startFailed"], 502);
    assert.equal(ERROR_CODE_HTTP_STATUS["trust.unavailable"], 503);
    assert.equal(ERROR_CODE_HTTP_STATUS["session.timeout"], 504);
    assert.equal(ERROR_CODE_HTTP_STATUS["storage.full"], 507);

    const strict = new Set(["content.headConflict", "content.pathConflict", "content.incomplete",
      "events.invalidCursor", "trust.generationConflict", "trust.epochConflict"]);
    for (const code of ERROR_CODES) {
      const status = ERROR_CODE_HTTP_STATUS[code];
      const raw = JSON.stringify({
        error: { code, message: `msg for ${code}`, detail: null },
      });
      if (strict.has(code)) {
        assert.throws(() => parseFailureEnvelope(Buffer.from(raw), status, {}), KernelProtocolError);
        continue;
      }
      const err = parseFailureEnvelope(Buffer.from(raw, "utf8"), status, {});
      assert.ok(err instanceof KernelApiError);
      assert.equal(err.code, code);
      assert.equal(err.httpStatus, status);
      assert.equal(err.detail, null);
    }
  });

  it("parses typed Detail variants and preserves 405 Allow / 416 Content-Range", () => {
    const raw = JSON.stringify({
      error: {
        code: "events.invalidCursor",
        message: "cursor ahead",
        detail: {
          kind: "cursor",
          earliest: "00000000-0000-4000-8000-000000000001:0",
          current: "00000000-0000-4000-8000-000000000001:5",
        },
      },
    });
    const err = parseFailureEnvelope(Buffer.from(raw, "utf8"), 409, {});
    assert.equal(err.code, "events.invalidCursor");
    assert.deepEqual(err.detail, {
      kind: "cursor",
      earliest: "00000000-0000-4000-8000-000000000001:0",
      current: "00000000-0000-4000-8000-000000000001:5",
    });

    const err416 = parseFailureEnvelope(
      Buffer.from(
        JSON.stringify({
          error: { code: "content.unsatisfiedRange", message: "oob", detail: null },
        }),
        "utf8"
      ),
      416,
      { "content-range": "bytes */42" }
    );
    assert.equal(err416.contentRange, "bytes */42");
  });

  it("rejects unknown error codes, missing detail field, BOM, and duplicate JSON keys", () => {
    assert.throws(
      () =>
        parseFailureEnvelope(
          Buffer.from(
            JSON.stringify({ error: { code: "bogus.code", message: "x", detail: null } }),
            "utf8"
          ),
          400,
          {}
        ),
      KernelProtocolError
    );

    assert.throws(
      () =>
        parseFailureEnvelope(
          Buffer.from(
            JSON.stringify({ error: { code: "protocol.invalidRequest", message: "x" } }),
            "utf8"
          ),
          400,
          {}
        ),
      KernelProtocolError
    );

    // UTF-8 BOM rejected
    const withBom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from("{}", "utf8")]);
    assert.throws(() => parseStrictJson(withBom, 1024), KernelProtocolError);

    // Duplicate object keys rejected
    assert.throws(
      () => parseStrictJson(Buffer.from('{"a":1,"a":2}', "utf8"), 1024),
      KernelProtocolError
    );

    // Oversized JSON rejected
    assert.throws(
      () => parseStrictJson(Buffer.from('{"a":"1234567890"}', "utf8"), 8),
      KernelProtocolError
    );
  });
});

describe("Range header & query formatting (D02–D05, E01)", () => {
  it("formats closed, open-ended, suffix, and raw byte ranges", () => {
    assert.equal(formatRangeHeader({ start: 0, end: 9 }), "bytes=0-9");
    assert.equal(formatRangeHeader({ start: 10n }), "bytes=10-");
    assert.equal(formatRangeHeader({ suffix: 5 }), "bytes=-5");
    assert.equal(formatRangeHeader("bytes=0-1, 2-3"), "bytes=0-1, 2-3");
  });

  it("encodes target query once without turning '+' into space", () => {
    assert.equal(
      buildTargetQuery({ rootId: "main", path: "/a+b c/file.txt" }),
      "rootId=main&path=%2Fa%2Bb%20c%2Ffile.txt"
    );
  });

  it("validates and builds events query", () => {
    assert.equal(
      buildEventsQuery(["content.*", "session.stateChanged"], ["*"], ["main"]),
      "topics=content.%2A%2Csession.stateChanged&sessions=%2A&roots=main"
    );
    assert.throws(() => buildEventsQuery([], ["*"], ["main"]));
    assert.throws(() => buildEventsQuery(["*"], [], ["main"]));
    assert.throws(() => buildEventsQuery(Array(129).fill("content.*"), ["*"], ["main"]));
    assert.throws(() => buildEventsQuery(["*&sessions=*"], ["*"], ["main"]));
    assert.throws(() => buildEventsQuery(["*"], ["*"], ["*", "main"]));
  });
});

describe("SSE frame parser (E02, E03)", () => {
  it("accepts a terminal CR, rejects incomplete or ambiguous watermarks", () => {
    const id = "id: 00000000-0000-4000-8000-000000000001:0";
    const frame = `${id}\revent: events.checkpoint\rdata: {}\r\r`;
    const parser = new SseFrameParser();
    assert.deepEqual(parser.push(Buffer.from(frame)), []);
    assert.equal(parser.finish()[0].id, id.slice(4));
    for (const invalid of [frame.slice(0, -1), `${id}\r${frame}`, frame.replace(":0", ":01"),
      frame.replace("{}", '{"wrong":1}'), Buffer.from([0xff])]) {
      const broken = new SseFrameParser();
      assert.throws(() => {
        broken.push(Buffer.from(invalid));
        broken.finish();
      }, KernelProtocolError);
    }
  });

  it("reassembles split lines and frames", () => {
    const parser = new SseFrameParser();
    const raw =
      `id: 00000000-0000-4000-8000-000000000001:0\n` +
      `event: events.checkpoint\n` +
      `data: {}\n\n` +
      `id: 00000000-0000-4000-8000-000000000001:1\r\n` +
      `event: content.headChanged\r\n` +
      `data: {"rootId":"main","previousHead":"bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi","headCid":"bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}\r\n\r\n`;

    const bytes = Buffer.from(raw, "utf8");
    const events = [];
    // Feed 7 bytes at a time to exercise arbitrary chunk fragmentation
    for (let i = 0; i < bytes.length; i += 7) {
      events.push(...parser.push(bytes.subarray(i, i + 7)));
    }
    assert.equal(events.length, 2);
    assert.equal(events[0].event, "events.checkpoint");
    assert.equal(events[0].id, "00000000-0000-4000-8000-000000000001:0");
    assert.deepEqual(events[0].data, {});
    assert.equal(events[1].event, "content.headChanged");
    assert.equal(events[1].id, "00000000-0000-4000-8000-000000000001:1");
  });

  it("parses trust.changed with lossless U64 bounds across arbitrary chunks and rejects non-closed/invalid payloads", () => {
    assert.equal(
      buildEventsQuery(["trust.*"], ["*"], ["*"]),
      "topics=trust.%2A&sessions=%2A&roots=%2A"
    );
    assert.equal(
      buildEventsQuery(["trust.changed"], ["00000000-0000-4000-8000-000000000001"], ["*"]),
      "topics=trust.changed&sessions=00000000-0000-4000-8000-000000000001&roots=%2A"
    );

    const parser = new SseFrameParser();
    const raw =
      `id: 00000000-0000-4000-8000-000000000001:0\n` +
      `event: events.checkpoint\n` +
      `data: {}\n\n` +
      `id: 00000000-0000-4000-8000-000000000001:1\n` +
      `event: trust.changed\n` +
      `data: {"revision":"9007199254740993","epoch":"0","generation":"18446744073709551615"}\n\n`;

    const bytes = Buffer.from(raw, "utf8");
    const events = [];
    for (let i = 0; i < bytes.length; i += 5) {
      events.push(...parser.push(bytes.subarray(i, i + 5)));
    }
    events.push(...parser.finish());
    assert.equal(events.length, 2);
    assert.equal(events[1].event, "trust.changed");
    assert.deepEqual(events[1].data, {
      revision: "9007199254740993",
      epoch: "0",
      generation: "18446744073709551615",
    });

    const badPayloads = [
      '{"revision":1,"epoch":"1","generation":"1"}',
      '{"revision":"1","epoch":null,"generation":"1"}',
      '{"revision":"01","epoch":"1","generation":"1"}',
      '{"revision":"18446744073709551616","epoch":"1","generation":"1"}',
      '{"revision":"-1","epoch":"1","generation":"1"}',
      '{"revision":"1","epoch":"1"}',
      '{"revision":"1","epoch":"1","generation":"1","signature":"abc"}',
      '{"revision":"1","epoch":"1","generation":"1","appCid":"bafkrei"}',
      '{"revision":"1","epoch":"1","generation":"1","devices":[]}',
      '{"revision":"1","epoch":"1","generation":"1","decision":"revoke"}',
      '{"revision":"1","epoch":"1","generation":"1","extra":true}',
      '{"revision":"1","revision":"1","epoch":"1","generation":"1"}',
    ];
    for (const bad of badPayloads) {
      const p = new SseFrameParser();
      const frame =
        `id: 00000000-0000-4000-8000-000000000001:2\n` +
        `event: trust.changed\n` +
        `data: ${bad}\n\n`;
      assert.throws(() => {
        p.push(Buffer.from(frame, "utf8"));
        p.finish();
      }, KernelProtocolError, `should reject trust.changed payload: ${bad}`);
    }
  });
});
