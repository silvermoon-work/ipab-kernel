import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import { getEventListeners } from "node:events";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Readable } from "node:stream";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { KernelApiError, KernelClient, deriveEndpoint } from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const BINARY_NAME = process.platform === "win32" ? "ipab-kernel.exe" : "ipab-kernel";
const KERNEL_BIN =
  process.env.IPAB_KERNEL_BIN ||
  path.join(REPO_ROOT, "target", "debug", BINARY_NAME);

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwkRaw = publicKey.export({ format: "jwk" });
  const publicJwk = { kty: "OKP", crv: "Ed25519", x: jwkRaw.x };
  // RFC 7638 canonical thumbprint for OKP: {"crv":"Ed25519","kty":"OKP","x":"..."}
  const thumbprintInput = JSON.stringify({
    crv: publicJwk.crv,
    kty: publicJwk.kty,
    x: publicJwk.x,
  });
  const keyId = crypto
    .createHash("sha256")
    .update(Buffer.from(thumbprintInput, "utf8"))
    .digest("base64url");
  return { publicJwk, privateKey, keyId };
}

function signJws(header, payload, privateKey) {
  const h = b64url(Buffer.from(JSON.stringify(header), "utf8"));
  const p = b64url(Buffer.from(JSON.stringify(payload), "utf8"));
  const signingInput = `${h}.${p}`;
  const sig = crypto.sign(null, Buffer.from(signingInput, "ascii"), privateKey);
  return `${signingInput}.${b64url(sig)}`;
}

async function readStreamToBuffer(stream) {
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

async function waitForDaemonReady(client, child, stderrRef, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `ipab-kernel exited early (${child.exitCode ?? child.signalCode}): ${stderrRef.text}`
      );
    }
    try {
      await client.kernel.ping({ signal: AbortSignal.timeout(1000) });
      return;
    } catch (err) {
      lastError = err;
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  throw new Error(
    `Timed out waiting for ipab-kernel: ${lastError?.message ?? "unknown"}\nstderr: ${stderrRef.text}`
  );
}

async function stopDaemon(child) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise((resolve) => {
    child.once("exit", () => resolve());
  });
  if (process.platform === "win32") {
    child.kill();
  } else {
    child.kill("SIGTERM");
  }
  const timer = setTimeout(() => {
    if (child.exitCode === null) {
      child.kill("SIGKILL");
    }
  }, 5_000);
  timer.unref();
  await exited;
  clearTimeout(timer);
}

describe("@ipab/kernel-client real-binary E2E", () => {
  const runDir = path.join(
    REPO_ROOT,
    ".test-tmp",
    `e2e-${process.pid}-${Date.now()}`
  );
  const stateDir = path.join(runDir, "state 工作台");
  const trustRootPath = path.join(runDir, "root-jwk.json");

  const ownerRoot = generateEd25519Keypair();
  const deviceKey = generateEd25519Keypair();

  /** @type {import("node:child_process").ChildProcess | null} */
  let daemon = null;
  /** @type {KernelClient} */
  let client;
  let deviceId = "";
  let bootId = "";
  let appBundleCid = "";

  function prepareState(dir) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (process.platform === "win32") {
      // Elevated runners may default to the Administrators group as owner.
      // Provision only the private fixture directories checked by the daemon.
      const runtime = path.join(dir, "runtime");
      fs.mkdirSync(runtime);
      const [sid, ...owners] = execFileSync("powershell.exe", [
        "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference = 'Stop'; " +
          "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; " +
          "foreach ($dir in @($env:IPAB_TEST_STATE_DIR, (Join-Path $env:IPAB_TEST_STATE_DIR 'runtime'))) { " +
          "([System.IO.DirectoryInfo]::new($dir)).GetAccessControl().GetOwner([System.Security.Principal.SecurityIdentifier]).Value }",
      ], {
        encoding: "utf8",
        env: { ...process.env, IPAB_TEST_STATE_DIR: dir },
      }).trim().split(/\r?\n/);
      for (const [index, privateDir] of [dir, runtime].entries()) {
        if (owners[index] !== sid) {
          execFileSync("icacls.exe", [privateDir, "/setowner", `*${sid}`]);
        }
      }
    }
  }

  before(async () => {
    assert.ok(
      fs.existsSync(KERNEL_BIN),
      `Compiled kernel binary not found at ${KERNEL_BIN}. Run: cargo build -p ipab-kernel`
    );
    prepareState(stateDir);
    fs.writeFileSync(trustRootPath, JSON.stringify(ownerRoot.publicJwk), "utf8");
    // Windows trust provisioning also requires the read-only attribute.
    fs.chmodSync(trustRootPath, 0o400);

    const stderrRef = { text: "" };
    daemon = spawn(
      KERNEL_BIN,
      [
        "--state-dir",
        stateDir,
        "--trust-root",
        trustRootPath,
        "--init-trust",
        "--node-bin",
        process.execPath,
      ],
      {
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, RUST_LOG: "warn" },
      }
    );
    daemon.stderr?.on("data", (chunk) => {
      stderrRef.text += chunk.toString("utf8");
    });

    client = new KernelClient({ endpoint: deriveEndpoint(stateDir) });
    await waitForDaemonReady(client, daemon, stderrRef);
  });

  after(async () => {
    try {
      await stopDaemon(daemon);
    } finally {
      if (fs.existsSync(trustRootPath)) {
        try {
          fs.chmodSync(trustRootPath, 0o600);
        } catch {
          // ignore cleanup chmod error
        }
      }
      fs.rmSync(runDir, { recursive: true, force: true, maxRetries: 5 });
    }
  });

  it("1. kernel.ping & kernel.inspect", async () => {
    const pong = await client.kernel.ping();
    assert.deepEqual(pong, {});

    const info = await client.kernel.inspect();
    assert.equal(info.abiVersion, "2.0.0");
    assert.equal(info.implementation.name, "ipab-kernel");
    assert.equal(info.implementation.version, "0.4.0-rc.1");
    assert.equal(Object.hasOwn(info, "headCid"), false);
    assert.ok(info.cursor.includes(":"));
    deviceId = info.deviceId;
    bootId = info.cursor.split(":")[0];
  });

  it("isolates roots, fixes pagination to a CID, and enforces lease and commit semantics", async () => {
    const main = await client.root.inspect({ rootId: "main" });
    const a = await client.root.create({ initialCid: null, ttlMs: null });
    const b = await client.root.create({ initialCid: null, ttlMs: 30_000 });
    const renewed = await client.root.renew({ rootId: b.rootId, ttlMs: 1000 });
    assert.ok(renewed.expiresAt >= b.expiresAt);
    const listed = await client.root.list();
    assert.deepEqual(listed.roots.map(({ rootId }) => rootId), ["main", a.rootId, b.rootId].sort());
    const error = (code) => (err) => err instanceof KernelApiError && err.code === code;
    await assert.rejects(client.root.delete({ rootId: "main" }), error("root.immutable"));
    await assert.rejects(client.root.renew({ rootId: a.rootId, ttlMs: 1000 }), error("root.immutable"));
    const { cid } = await client.uploadFile(Buffer.from("multi-root"));
    const bind = (path, expect = { kind: "absent" }) => ({ kind: "bind", path, cid, expect });
    const committed = await client.content.commit({
      rootId: a.rootId, expectedHead: a.headCid, changes: [bind("/a"), bind("/z")],
    });
    const seeded = await client.root.create({ initialCid: committed.headCid, ttlMs: null });
    assert.equal(seeded.headCid, committed.headCid);
    const inherited = await client.downloadFile({ target: { rootId: seeded.rootId, path: "/a" } });
    assert.equal((await readStreamToBuffer(inherited.stream)).toString(), "multi-root");
    const target = { rootId: a.rootId, path: "/" };
    const first = await client.content.list({ target, after: null, limit: 1 });
    assert.deepEqual(first.entries.map(({ name }) => name), ["a"]);
    assert.equal(first.next, "a");
    const moved = await client.content.commit({
      rootId: a.rootId, expectedHead: committed.headCid, changes: [bind("/b")],
    });
    assert.equal((await client.root.inspect({ rootId: seeded.rootId })).headCid, committed.headCid);
    await assert.rejects(client.content.inspect({ target: { rootId: seeded.rootId, path: "/b" } }), error("content.notFound"));
    await client.root.delete({ rootId: seeded.rootId });
    const next = await client.content.list({ target: { cid: first.cid, path: "/" }, after: first.next, limit: 1 });
    assert.deepEqual(next.entries.map(({ name }) => name), ["z"]);
    await assert.rejects(client.content.commit({
      rootId: a.rootId, expectedHead: a.headCid, changes: [bind("/new")],
    }), { code: "content.headConflict", detail: { kind: "head", actual: moved.headCid } });
    await assert.rejects(client.content.commit({
      rootId: a.rootId, expectedHead: null, changes: [bind("/new"), bind("/a")],
    }), { code: "content.pathConflict", detail: { kind: "path", index: 1, actual: cid } });
    const noOp = await client.content.commit({
      rootId: a.rootId, expectedHead: null, changes: [bind("/a", { kind: "equal", cid })],
    });
    assert.equal(noOp.headCid, moved.headCid);
    assert.equal(noOp.cursor, moved.cursor);
    assert.equal((await client.root.inspect({ rootId: "main" })).headCid, main.headCid);
    assert.equal((await client.root.inspect({ rootId: b.rootId })).headCid, b.headCid);
    assert.deepEqual(await client.root.delete({ rootId: a.rootId }), {});
    await assert.rejects(client.root.inspect({ rootId: a.rootId }), error("root.notFound"));
    await client.root.delete({ rootId: b.rootId });
    await assert.rejects(client.gc.run(), { code: "gc.disabled", httpStatus: 403, detail: null });
  });

  it("accepts manual GC with the explicit daemon flag", { timeout: 25_000 }, async () => {
    const dir = path.join(runDir, "gc-enabled");
    prepareState(dir);
    const stderr = { text: "" };
    const child = spawn(KERNEL_BIN, ["--state-dir", dir, "--trust-root", trustRootPath,
      "--init-trust", "--allow-manual-gc"], { stdio: ["ignore", "ignore", "pipe"] });
    child.stderr.on("data", (chunk) => { stderr.text += chunk.toString("utf8"); });
    try {
      const enabled = new KernelClient({ stateDir: dir });
      await waitForDaemonReady(enabled, child, stderr);
      const deadline = AbortSignal.timeout(8000);
      // The daemon may already be listening while its startup GC is still running.
      while (true) {
        try {
          const report = await enabled.gc.run({}, { signal: deadline });
          assert.ok(BigInt(report.generation) > 0n);
          break;
        } catch (error) {
          deadline.throwIfAborted();
          if (!(error instanceof KernelApiError) || error.code !== "gc.busy") throw error;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
      }
    } finally {
      await stopDaemon(child);
    }
  });

  it("2. content data plane (uploadFile, downloadFile 200/206/416/400, commit, inspect, list, probe, CAR)", async () => {
    const payload = Buffer.from("0123456789abcdefghijklmnopqrstuvwxyz", "utf8");
    const receipt = await client.uploadFile(Readable.from([payload]));
    assert.ok(receipt.cid.startsWith("b"));
    assert.ok(typeof receipt.protectedUntil === "string");

    // Probe presence
    const avail = await client.content.probe({ cids: [receipt.cid] });
    assert.deepEqual(avail.states, ["complete"]);

    // Commit to /docs/a+b.txt (also tests '+' encoding in GET query!)
    const initial = await client.root.inspect({ rootId: "main" });
    const committed = await client.content.commit({
      rootId: "main",
      expectedHead: initial.headCid,
      changes: [
        {
          kind: "bind",
          path: "/docs/a+b.txt",
          cid: receipt.cid,
          expect: { kind: "absent" },
        },
      ],
    });
    assert.equal(committed.previousHead, initial.headCid);
    assert.notEqual(committed.headCid, initial.headCid);

    // Inspect file node
    const insp = await client.content.inspect({
      target: { rootId: "main", path: "/docs/a+b.txt" },
    });
    assert.equal(insp.cid, receipt.cid);
    assert.equal(insp.node.kind, "file");
    assert.equal(insp.node.size, String(payload.length));

    // List directory
    const page = await client.content.list({
      target: { cid: committed.headCid, path: "/docs" },
      after: null,
      limit: 16,
    });
    assert.equal(page.entries.length, 1);
    assert.equal(page.entries[0].name, "a+b.txt");
    assert.equal(page.entries[0].kind, "file");
    assert.equal(page.next, null);

    // Full download (200)
    const full = await client.downloadFile({
      target: { rootId: "main", path: "/docs/a+b.txt" },
    });
    assert.equal(full.status, 200);
    assert.equal(full.nodeCid, receipt.cid);
    assert.equal(full.contentLength, payload.length);
    const fullBytes = await readStreamToBuffer(full.stream);
    assert.deepEqual(fullBytes, payload);

    // Partial download (206 closed range)
    const partial = await client.downloadFile({
      target: { rootId: "main", path: "/docs/a+b.txt" },
      range: { start: 10, end: 15 },
    });
    assert.equal(partial.status, 206);
    assert.equal(partial.contentRange, `bytes 10-15/${payload.length}`);
    const partialBytes = await readStreamToBuffer(partial.stream);
    assert.equal(partialBytes.toString("utf8"), "abcdef");

    for (const range of [{ suffix: 10n ** 30n }, { start: 0, end: 10n ** 30n }, { start: 0 }]) {
      const clipped = await client.downloadFile({
        target: { cid: receipt.cid, path: "/" }, range,
      });
      assert.equal(clipped.status, 206);
      assert.deepEqual(await readStreamToBuffer(clipped.stream), payload);
    }

    // Unsatisfied range (416)
    await assert.rejects(
      () =>
        client.downloadFile({
          target: { rootId: "main", path: "/docs/a+b.txt" },
          range: { start: 9999 },
        }),
      (err) => {
        assert.ok(err instanceof KernelApiError);
        assert.equal(err.httpStatus, 416);
        assert.equal(err.code, "content.unsatisfiedRange");
        assert.equal(err.contentRange, `bytes */${payload.length}`);
        return true;
      }
    );

    // Malformed range (400)
    await assert.rejects(
      () =>
        client.downloadFile({
          target: { rootId: "main", path: "/docs/a+b.txt" },
          range: "bytes=10-5",
        }),
      (err) => {
        assert.ok(err instanceof KernelApiError);
        assert.equal(err.httpStatus, 400);
        assert.equal(err.code, "protocol.invalidRange");
        return true;
      }
    );

    // CAR export + re-import round-trip
    const carDownload = await client.downloadCar({
      target: { cid: committed.headCid, path: "/docs" },
    });
    const carBytes = await readStreamToBuffer(carDownload.stream);
    assert.ok(carBytes.length > 0);
    const carReceipt = await client.uploadCar(Readable.from([carBytes]));
    assert.equal(carReceipt.cid, carDownload.nodeCid);
    // The exported header is itself a valid incremental CAR when the complete closure already exists.
    let headerLength = 0;
    let prefix = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = carBytes[prefix++];
      headerLength += (byte & 127) * 2 ** shift;
      if (byte < 128) break;
    }
    assert.ok(headerLength + prefix < carBytes.length);
    assert.equal((await client.uploadCar(carBytes.subarray(0, prefix + headerLength))).cid, carReceipt.cid);

    const dir = path.join(runDir, "car-import");
    prepareState(dir);
    const stderr = { text: "" };
    const child = spawn(KERNEL_BIN, ["--state-dir", dir, "--trust-root", trustRootPath, "--init-trust"],
      { stdio: ["ignore", "ignore", "pipe"] });
    child.stderr.on("data", (chunk) => { stderr.text += chunk.toString("utf8"); });
    try {
      const empty = new KernelClient({ stateDir: dir });
      await waitForDaemonReady(empty, child, stderr);
      assert.deepEqual((await empty.content.probe({ cids: [carReceipt.cid] })).states, ["missing"]);
      await assert.rejects(empty.uploadCar(carBytes.subarray(0, prefix + headerLength)), { code: "content.incomplete" });
      const exported = await client.downloadCar({ target: { cid: carReceipt.cid, path: "/" } });
      assert.equal((await empty.uploadCar(exported.stream)).cid, carReceipt.cid);
      const restored = await empty.downloadFile({ target: { cid: carReceipt.cid, path: "/a+b.txt" } });
      assert.deepEqual(await readStreamToBuffer(restored.stream), payload);
    } finally {
      await stopDaemon(child);
    }
  });

  it("preserves literal hash and percent through JSON, HTTP file and CAR round trips", async () => {
    const fixture = JSON.parse(fs.readFileSync(
      new URL("../../../spec/golden-vectors/literal-paths.json", import.meta.url),
      "utf8",
    ));
    for (const [mount, kind, files] of [
      ["/literal-tree", "directory", fixture.files],
      ["/literal-bundle", "bundle", { ...fixture.files, ...fixture.bundleFiles }],
    ]) {
      // Builder's local CAR includes a type sidecar. This fixture contains only the UnixFS closure sent to L0.
      const builderCar = kind === "bundle" && process.env.IPAB_TEST_BUILDER_CONTENT_CAR;
      const built = builderCar && await client.uploadCar(fs.createReadStream(builderCar));
      const incoming = await Promise.all(Object.entries(files).map(async ([name, value]) => {
        const bytes = Buffer.from(value);
        const { cid } = await client.uploadFile(bytes);
        return { name, bytes, cid };
      }));
      await client.content.commit({
        rootId: "main",
        expectedHead: null,
        changes: incoming.map(({ name, cid }) => ({
          kind: "bind", path: `${mount}/${name}`, cid, expect: { kind: "absent" },
        })),
      });
      const target = { rootId: "main", path: mount };
      const original = await client.content.inspect({ target });
      assert.equal(original.node.kind, kind);
      if (kind === "bundle") {
        const { entry, type, preview } = original.node.manifest;
        assert.deepEqual([entry, type, preview], [
          "issue #37.md", "type%.yaml", "C#/%20preview.yaml",
        ]);
        if (built) {
          assert.equal(built.cid, original.cid);
          const builtBundle = await client.content.inspect({ target: { cid: built.cid, path: "/" } });
          assert.deepEqual(builtBundle.node, original.node);
        }
      }

      const exported = await client.downloadCar({ target });
      assert.equal(exported.nodeCid, original.cid);
      const imported = await client.uploadCar(exported.stream);
      assert.equal(imported.cid, original.cid);
      const rebound = `${mount}-rebound`;
      await client.content.commit({
        rootId: "main",
        expectedHead: null,
        changes: [{ kind: "bind", path: rebound, cid: imported.cid, expect: { kind: "absent" } }],
      });
      const reboundTarget = { rootId: "main", path: rebound };
      assert.equal((await client.content.inspect({ target: reboundTarget })).cid, original.cid);

      const dirNames = new Map();
      for (const { name, bytes, cid } of incoming) {
        const parts = name.split("/");
        for (let i = 0; i < parts.length; i++) {
          const dir = parts.slice(0, i).join("/");
          if (!dirNames.has(dir)) dirNames.set(dir, new Set());
          dirNames.get(dir).add(parts[i]);
        }
        const file = { rootId: "main", path: `${rebound}/${name}` };
        assert.equal((await client.content.inspect({ target: file })).cid, cid);
        const downloaded = await client.downloadFile({ target: file });
        assert.equal(downloaded.nodeCid, cid);
        assert.deepEqual(await readStreamToBuffer(downloaded.stream), bytes);
        const fileCar = await client.downloadCar({ target: { cid: imported.cid, path: `/${name}` } });
        assert.equal(fileCar.nodeCid, cid);
        assert.equal((await client.uploadCar(fileCar.stream)).cid, cid);
      }
      for (const [dir, names] of dirNames) {
        const listing = await client.content.list({
          target: { cid: imported.cid, path: dir ? `/${dir}` : "/" },
          after: null,
          limit: 32,
        });
        assert.equal(listing.next, null);
        assert.deepEqual(new Set(listing.entries.map(({ name }) => name)), names);
      }
      console.log(`${kind} round-trip root: ${original.cid}`);
    }

    const socketPath = deriveEndpoint(stateDir);
    for (const endpoint of ["file", "car"]) {
      for (const query of [
        "rootId=main&path=%2F%GG",
        "rootId=main&path=%2F%FF",
        "rootId=main&path=%2F%00",
        "rootId=main&path=%2F%2E%2E%2Fa",
        "rootId=main&path=%2Fliteral-tree%2Fissue%20%2337.md#fragment",
        "rootId=main&path=%2F&path=%2F",
        "rootId=main&rootId=main&path=%2F",
        "root=head&path=%2F",
        "path=%2F",
      ]) {
        const response = await new Promise((resolve, reject) => {
          http.get({ socketPath, path: `/v2/content/${endpoint}?${query}` }, resolve)
            .on("error", reject);
        });
        const body = await readStreamToBuffer(response);
        assert.equal(response.statusCode, 400, query);
        assert.equal(JSON.parse(body.toString()).error.code, "protocol.invalidRequest", query);
      }
    }
  });

  it("cancels a paused download after response headers without affecting ping", async () => {
    const receipt = await client.uploadFile(Buffer.alloc(512 * 1024));
    const controller = new AbortController();
    const { stream } = await client.downloadFile({
      target: { cid: receipt.cid, path: "/" }, signal: controller.signal,
    });
    const closed = new Promise((resolve) => stream.once("close", resolve));
    controller.abort();
    await closed;
    assert.equal(stream.destroyed, true);
    assert.equal(getEventListeners(controller.signal, "abort").length, 0);
    await client.kernel.ping();
  });

  it("3. real .mjs Bundle upload + Trust (inspect, install, evaluate, apply, list) + Session lifecycle", async () => {
    const bundleYaml = Buffer.from(
      [
        "version: 0",
        "title: Echo E2E App",
        "description: Real Node.js bundle for Phase 7 E2E",
        "entry: app.mjs",
        "type: type.json",
        "",
      ].join("\n"),
      "utf8"
    );
    const typeJson = Buffer.from(
      JSON.stringify({ contentType: "application/json" }),
      "utf8"
    );
    const appMjs = Buffer.from(
      [
        'import readline from "node:readline";',
        "const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });",
        'rl.on("line", (line) => {',
        "  if (!line.trim()) return;",
        "  const msg = JSON.parse(line);",
        '  if (msg.kind === "request") {',
        '    const decoded = Buffer.from(msg.payload.data, "base64url").toString("utf8");',
        '    const reply = Buffer.from("echo:" + decoded + ":" + process.argv.slice(2).join(","), "utf8").toString("base64url");',
        '    process.stdout.write(JSON.stringify({ kind: "response", id: msg.id, payload: { data: reply } }) + "\\n");',
        '  } else if (msg.kind === "notify") {',
        '    const decoded = Buffer.from(msg.payload.data, "base64url").toString("utf8");',
        '    process.stderr.write("log:" + decoded + "\\n");',
        '    process.stdout.write(JSON.stringify({ kind: "message", payload: { data: msg.payload.data } }) + "\\n");',
        '  } else if (msg.kind === "stop") {',
        "    process.exit(0);",
        "  }",
        "});",
        "",
      ].join("\n"),
      "utf8"
    );

    const [yamlRec, typeRec, appRec] = await Promise.all([
      client.uploadFile(Readable.from([bundleYaml])),
      client.uploadFile(Readable.from([typeJson])),
      client.uploadFile(Readable.from([appMjs])),
    ]);

    const headBefore = await client.root.inspect({ rootId: "main" });
    await client.content.commit({
      rootId: "main",
      expectedHead: headBefore.headCid,
      changes: [
        { kind: "bind", path: "/apps/echo/.bundle.yaml", cid: yamlRec.cid, expect: { kind: "absent" } },
        { kind: "bind", path: "/apps/echo/type.json", cid: typeRec.cid, expect: { kind: "absent" } },
        { kind: "bind", path: "/apps/echo/app.mjs", cid: appRec.cid, expect: { kind: "absent" } },
      ],
    });

    const bundleInsp = await client.content.inspect({
      target: { rootId: "main", path: "/apps/echo" },
    });
    assert.equal(bundleInsp.node.kind, "bundle");
    assert.equal(
      bundleInsp.node.tid,
      "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am"
    );
    appBundleCid = bundleInsp.cid;

    // Trust starts with no roster
    const auth0 = await client.trust.inspect();
    assert.equal(auth0.root, ownerRoot.keyId);
    assert.equal(auth0.generation, "0");
    assert.equal(auth0.epoch, "0");
    assert.equal(auth0.roster, null);

    // Launch must fail closed (403 trust.untrusted) before trust approval
    await assert.rejects(
      () => client.session.start({ appCid: appBundleCid, argv: ["--hello"] }),
      (err) => {
        assert.ok(err instanceof KernelApiError);
        assert.equal(err.httpStatus, 403);
        assert.equal(err.code, "trust.untrusted");
        return true;
      }
    );

    // Install Roster (1, 1) signed by Owner Root
    const rosterJws = signJws(
      { alg: "EdDSA", kid: ownerRoot.keyId, typ: "ipab-roster-v1+jws" },
      {
        root: ownerRoot.keyId,
        generation: "1",
        epoch: "1",
        members: [{ deviceId, key: deviceKey.publicJwk }],
      },
      ownerRoot.privateKey
    );
    const auth1 = await client.trust.install({ roster: rosterJws });
    assert.equal(auth1.generation, "1");
    assert.equal(auth1.epoch, "1");
    assert.equal(auth1.roster, rosterJws);

    // Evaluate returns untrusted + exact causal barrier
    const verdict0 = await client.trust.evaluate({ appCid: appBundleCid, deviceId });
    assert.equal(verdict0.trusted, false);
    assert.equal(verdict0.epoch, "1");

    // Sign & apply approval Decision JWS
    const decisionJws = signJws(
      { alg: "EdDSA", kid: deviceKey.keyId, typ: "ipab-decision-v1+jws" },
      {
        root: ownerRoot.keyId,
        epoch: "1",
        appCid: appBundleCid,
        deviceId,
        action: "approve",
        counter: "1",
        barrier: verdict0.barrier,
      },
      deviceKey.privateKey
    );
    const applyRes = await client.trust.apply({ decision: decisionJws });
    assert.equal(applyRes.changed, true);

    const verdict1 = await client.trust.evaluate({ appCid: appBundleCid, deviceId });
    assert.equal(verdict1.trusted, true);

    const evidence = await client.trust.list({
      appCid: appBundleCid,
      deviceId,
      after: null,
      limit: 16,
    });
    assert.equal(evidence.epoch, "1");
    assert.deepEqual(evidence.records, [decisionJws]);
    assert.equal(evidence.next, null);

    // Start real Node.js .mjs Bundle session!
    const started = await client.session.start({
      appCid: appBundleCid,
      argv: ["--flag", "v7"],
    });
    const sessionId = started.process.sessionId;
    assert.equal(started.process.state.kind, "running");
    assert.deepEqual(started.process.argv, ["--flag", "v7"]);

    // Inspect & list
    const inspected = await client.session.inspect({ sessionId });
    assert.equal(inspected.process.sessionId, sessionId);
    const listed = await client.session.list();
    assert.ok(listed.processes.some((p) => p.sessionId === sessionId));

    // Request/response round-trip
    const reply = await client.session.request({
      sessionId,
      payload: { data: b64url("ping") },
      timeoutMilliseconds: 5000,
    });
    assert.equal(
      Buffer.from(reply.data, "base64url").toString("utf8"),
      "echo:ping:--flag,v7"
    );

    // Notify -> triggers stderr log
    await client.session.notify({
      sessionId,
      payload: { data: b64url("hello-log") },
    });

    // Wait briefly for stderr log ring to capture
    let logText = "";
    for (let i = 0; i < 40; i++) {
      const win = await client.session.readLogs({
        sessionId,
        offset: null,
        limit: 4096,
      });
      logText = Buffer.from(win.data, "base64url").toString("utf8");
      if (logText.includes("log:hello-log")) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.ok(logText.includes("log:hello-log"), `expected stderr log, got: ${logText}`);

    // Graceful stop
    const stopped = await client.session.stop({ sessionId });
    assert.ok(
      stopped.process.state.kind === "stopping" ||
        stopped.process.state.kind === "exited"
    );

    // Wait for exited tombstone
    let finalState = stopped.process.state.kind;
    for (let i = 0; i < 60 && finalState !== "exited"; i++) {
      await new Promise((r) => setTimeout(r, 50));
      const snap = await client.session.inspect({ sessionId });
      finalState = snap.process.state.kind;
    }
    assert.equal(finalState, "exited");
  });

  it("4. SSE subscribeEvents live delivery, Last-Event-ID replay, 409 invalidCursor, and AbortController teardown", { timeout: 25_000 }, async () => {
    // Pre-open 409 events.invalidCursor on ahead cursor
    await assert.rejects(
      async () => {
        for await (const _ev of client.subscribeEvents({
          topics: ["*"],
          sessions: ["*"],
          roots: ["*"],
          lastEventId: `${bootId}:999999999`,
        })) {
          // should never open
        }
      },
      (err) => {
        assert.ok(err instanceof KernelApiError);
        assert.equal(err.httpStatus, 409);
        assert.equal(err.code, "events.invalidCursor");
        assert.equal(err.detail?.kind, "cursor");
        return true;
      }
    );

    // Live subscription + checkpoint watermark + content.headChanged + session.stateChanged
    const abort = new AbortController();
    const received = [];

    const live = client.subscribeEvents({
      topics: ["content.headChanged", "session.stateChanged"],
      sessions: ["*"],
      roots: ["*"],
      signal: AbortSignal.any([abort.signal, AbortSignal.timeout(10_000)]),
    })[Symbol.asyncIterator]();
    const first = (await live.next()).value;
    assert.equal(first.event, "events.checkpoint");
    const firstCheckpointId = first.id;
    received.push(first);

    const streamDone = (async () => {
      for await (const ev of { [Symbol.asyncIterator]: () => live }) {
        received.push(ev);
        if (
          received.some((e) => e.event === "content.headChanged") &&
          received.some((e) => e.event === "session.stateChanged")
        ) {
          abort.abort();
          break;
        }
      }
    })();

    assert.ok(firstCheckpointId.startsWith(`${bootId}:`));

    // Trigger content.headChanged
    const fileRec = await client.uploadFile(Readable.from([Buffer.from("sse-trigger")]));
    const headNow = await client.root.inspect({ rootId: "main" });
    await client.content.commit({
      rootId: "main",
      expectedHead: headNow.headCid,
      changes: [
        { kind: "bind", path: "/sse/trigger.txt", cid: fileRec.cid, expect: { kind: "absent" } },
      ],
    });

    // Trigger session.stateChanged + test session.kill
    const s2 = await client.session.start({ appCid: appBundleCid, argv: [] });
    await client.session.kill({ sessionId: s2.process.sessionId });

    await streamDone;
    assert.equal(getEventListeners(abort.signal, "abort").length, 0);
    assert.ok(received.some((e) => e.event === "events.checkpoint"));
    assert.ok(received.some((e) => e.event === "content.headChanged"));
    assert.ok(received.some((e) => e.event === "session.stateChanged"));

    const replayed = [];
    for await (const ev of client.subscribeEvents({
      topics: ["content.headChanged"],
      sessions: ["*"],
      roots: ["*"],
      lastEventId: firstCheckpointId,
      signal: AbortSignal.timeout(10_000),
    })) {
      replayed.push(ev);
      if (ev.event === "content.headChanged") break;
    }
    assert.ok(replayed.some((e) => e.event === "content.headChanged"));
  });

  it("filters and resumes root events without hiding mixed-root delivery", { timeout: 15_000 }, async () => {
      const a = await client.root.create({ initialCid: null, ttlMs: null });
      const b = await client.root.create({ initialCid: null, ttlMs: null });
      const { cid } = await client.uploadFile(Buffer.from("SSE roots"));
      const filter = { topics: ["content.*"], sessions: ["*"], roots: [a.rootId] };
      const signal = AbortSignal.timeout(10_000);
      const live = client.subscribeEvents({ ...filter, signal })[Symbol.asyncIterator]();
      const commit = (rootId) => client.content.commit({
        rootId, expectedHead: null, changes: [{ kind: "bind", cid, path: "/roots", expect: { kind: "absent" } }],
      });
      const nextHead = async (iter) => {
        for (;;) {
          const { value, done } = await iter.next();
          assert.equal(done, false);
          if (value.event === "content.headChanged") return value;
        }
      };
      let checkpoint;
      let skipped;
      let wanted;
      try {
        checkpoint = (await live.next()).value;
        assert.equal(checkpoint.event, "events.checkpoint");
        skipped = await commit(b.rootId);
        wanted = await commit(a.rootId);
        const event = await nextHead(live);
        assert.equal(event.id, wanted.cursor);
        assert.equal(event.data.rootId, a.rootId);
      } finally {
        await live.return();
      }
      for (const [roots, ids] of [
        [[a.rootId], [wanted.cursor]], [[a.rootId, b.rootId], [skipped.cursor, wanted.cursor]],
        [["*"], [skipped.cursor, wanted.cursor]],
      ]) {
        const replay = client.subscribeEvents({ ...filter, roots, lastEventId: checkpoint.id, signal })[Symbol.asyncIterator]();
        try {
          for (const id of ids) assert.equal((await nextHead(replay)).id, id);
        } finally {
          await replay.return();
        }
      }
  });

  it("5. trust.changed SSE delivery on trust.install & trust.apply, no-op silence, unrelated sessions filter, and Last-Event-ID replay", { timeout: 30_000 }, async () => {
    const unrelatedSid = "44444444-4444-4444-8444-444444444444";
    const live = client.subscribeEvents({
      topics: ["trust.*", "content.headChanged"],
      sessions: [unrelatedSid],
      roots: ["main"],
      signal: AbortSignal.timeout(25_000),
    });
    const { value: initial } = await live.next();
    assert.equal(initial.event, "events.checkpoint");
    const baselineCursor = initial.id;
    assert.ok(baselineCursor.startsWith(`${bootId}:`));

    // 1. Expand roster to generation 2 (epoch 1) -> trust.changed (rev=3, epoch=1, gen=2)
    const deviceKey2 = generateEd25519Keypair();
    const deviceId2 = "55555555-5555-4555-8555-555555555555";
    const members = [
      { deviceId, key: deviceKey.publicJwk },
      { deviceId: deviceId2, key: deviceKey2.publicJwk },
    ].sort((a, b) => a.deviceId.localeCompare(b.deviceId));
    const roster2Jws = signJws(
      { alg: "EdDSA", kid: ownerRoot.keyId, typ: "ipab-roster-v1+jws" },
      { root: ownerRoot.keyId, generation: "2", epoch: "1", members },
      ownerRoot.privateKey
    );
    const auth2 = await client.trust.install({ roster: roster2Jws });
    assert.equal(auth2.generation, "2");
    assert.equal(auth2.epoch, "1");

    // 2. Apply revocation (counter=1) -> trust.changed (rev=4, epoch=1, gen=2)
    const revokeJws = signJws(
      { alg: "EdDSA", kid: deviceKey.keyId, typ: "ipab-decision-v1+jws" },
      {
        root: ownerRoot.keyId,
        epoch: "1",
        appCid: appBundleCid,
        deviceId: null,
        action: "revoke",
        counter: "1",
      },
      deviceKey.privateKey
    );
    const revRes = await client.trust.apply({ decision: revokeJws });
    assert.equal(revRes.changed, true);

    // 3. Idempotent replays -> ZERO extra trust.changed events
    await client.trust.install({ roster: roster2Jws });
    const dupRev = await client.trust.apply({ decision: revokeJws });
    assert.equal(dupRev.changed, false);

    // 4. Fence with content.commit so we know all prior events have been delivered
    const fenceRec = await client.uploadFile(Readable.from([Buffer.from("trust-fence")]));
    const headNow = await client.root.inspect({ rootId: "main" });
    const fence = await client.content.commit({
      rootId: "main",
      expectedHead: headNow.headCid,
      changes: [
        { kind: "bind", path: "/sse/trust-fence.txt", cid: fenceRec.cid, expect: { kind: "absent" } },
      ],
    });

    const trustEvents = [];
    let checkpoint;
    for await (const ev of live) {
      if (ev.event === "trust.changed") trustEvents.push(ev);
      if (ev.event === "content.headChanged" && ev.id === fence.cursor) {
        checkpoint = ev.id;
        break;
      }
    }
    assert.equal(checkpoint, fence.cursor);
    assert.equal(trustEvents.length, 2, `expected exactly 2 trust.changed events, got ${trustEvents.length}`);
    assert.deepEqual(trustEvents[0].data, { revision: "3", epoch: "1", generation: "2" });
    assert.deepEqual(trustEvents[1].data, { revision: "4", epoch: "1", generation: "2" });
    assert.deepEqual(Object.keys(trustEvents[0].data).sort(), ["epoch", "generation", "revision"]);

    // 5. Last-Event-ID replay from baselineCursor recovers both trust.changed events
    const replayedTrust = [];
    let replayCheckpoint;
    for await (const ev of client.subscribeEvents({
      topics: ["trust.changed"],
      sessions: [unrelatedSid],
      roots: ["main"],
      lastEventId: baselineCursor,
      signal: AbortSignal.timeout(5_000),
    })) {
      if (ev.event === "trust.changed") {
        replayedTrust.push(ev);
      }
      if (ev.event === "events.checkpoint") {
        replayCheckpoint = ev.id;
        break;
      }
    }
    assert.equal(replayCheckpoint, fence.cursor);
    assert.deepEqual(replayedTrust, trustEvents);
  });
});
