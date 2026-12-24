import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const packagesDir = path.resolve(scriptDir, "..");
const appProtocolDir = path.join(packagesDir, "app-protocol");
const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
const npmExecOptions = process.platform === "win32" ? { shell: true } : {};

const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "ipab-app-protocol-smoke-"));

try {
  const packOut = execFileSync(
    npmCmd,
    ["pack", "--pack-destination", tmpRoot, "--json"],
    {
      cwd: appProtocolDir,
      encoding: "utf8",
      ...npmExecOptions,
    },
  );
  const packMeta = JSON.parse(packOut);
  if (!Array.isArray(packMeta) || packMeta.length !== 1) {
    throw new Error("Expected single tarball entry from npm pack --json");
  }
  const tgzPath = path.join(tmpRoot, packMeta[0].filename);

  const consumerDir = path.join(tmpRoot, "consumer");
  execFileSync(
    process.execPath,
    [
      "-e",
      `import('node:fs').then((fs) => fs.mkdirSync(${JSON.stringify(consumerDir)}, { recursive: true }))`,
    ],
    { stdio: "inherit" },
  );

  writeFileSync(
    path.join(consumerDir, "package.json"),
    JSON.stringify(
      {
        name: "app-protocol-smoke-consumer",
        private: true,
        type: "module",
      },
      null,
      2,
    ),
  );

  execFileSync(
    npmCmd,
    ["install", "--no-audit", "--no-fund", "--ignore-scripts", tgzPath],
    {
      cwd: consumerDir,
      stdio: "inherit",
      ...npmExecOptions,
    },
  );

  const smokeScript = `
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import * as proto from "@ipab/app-protocol";

const require = createRequire(import.meta.url);
const pkg = require("@ipab/app-protocol/package.json");
assert.equal(pkg.name, "@ipab/app-protocol");
assert.equal(proto.KERNEL_ENDPOINT_ENV, "IPAB_KERNEL_ENDPOINT");
assert.equal(proto.MAX_FRAME_BYTES, 131072);
assert.equal(proto.MAX_PAYLOAD_BYTES, 65536);

const encoded = proto.encodePayloadBytes(new Uint8Array([1, 2, 3]));
const decoded = proto.decodePayloadBytes(encoded);
assert.deepEqual([...decoded], [1, 2, 3]);

const upLine = proto.encodeUpFrame({
  kind: "message",
  payload: encoded,
});
const parsedUp = proto.parseUpFrame(upLine);
assert.equal(parsedUp.kind, "message");
assert.equal(parsedUp.payload.data, encoded.data);

const downLine = proto.encodeDownFrame({ kind: "stop" });
const parsedDown = proto.parseDownFrame(downLine);
assert.equal(parsedDown.kind, "stop");

const endpoint = proto.readKernelEndpoint({
  IPAB_KERNEL_ENDPOINT: "http://127.0.0.1:12345",
});
assert.equal(endpoint, "http://127.0.0.1:12345");
assert.doesNotThrow(() => proto.validateArgv(["--flag", "value"]));
console.log("Package smoke test passed for " + pkg.name + "@" + pkg.version);
`;
  writeFileSync(path.join(consumerDir, "smoke.mjs"), smokeScript);

  execFileSync(process.execPath, ["smoke.mjs"], {
    cwd: consumerDir,
    stdio: "inherit",
  });
} finally {
  rmSync(tmpRoot, { recursive: true, force: true });
}
