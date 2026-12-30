import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [destination, binary] = process.argv.slice(2);
assert.ok(destination && binary && process.env.npm_execpath,
  "usage: npm run candidate:pack -- <artifact-dir> <debug-binary>");
const dir = resolve(destination);
mkdirSync(dir, { recursive: true });
const windows = process.platform === "win32";
const args = ["pack", "--ignore-scripts", "--json", "--workspace", "@ipab/kernel",
  "--workspace", "@ipab/kernel-client", "--pack-destination", dir];
const packs = JSON.parse(execFileSync(process.execPath, [process.env.npm_execpath, ...args], { encoding: "utf8" }));
assert.equal(packs.length, 2);
assert.ok(packs.some(({ name, files }) => name === "@ipab/kernel-client" &&
  ["dist/index.js", "dist/index.d.ts"].every((required) => files.some(({ path }) => path === required))));
assert.ok(packs.some(({ name, files }) => name === "@ipab/kernel" &&
  ["bin/ipab-kernel.js", "dist/index.js", "dist/index.d.ts"].every((required) => files.some(({ path }) => path === required))));

function digest(file) {
  return { bytes: statSync(file).size, sha256: createHash("sha256").update(readFileSync(file)).digest("hex") };
}
const version = JSON.parse(readFileSync("package.json", "utf8")).version;
assert.ok(packs.every((pack) => pack.version === version));
const binName = windows ? "ipab-kernel.exe" : "ipab-kernel";
copyFileSync(binary, join(dir, binName));
const binaryVersion = execFileSync(resolve(binary), ["--version"], { encoding: "utf8" }).trim();
assert.equal(binaryVersion, `ipab-kernel ${version}`);
const report = {
  commit: execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(),
  candidateCommit: process.env.K7_CANDIDATE_SHA ?? null,
  workflowRun: process.env.GITHUB_RUN_ID ?? null,
  version,
  abiVersion: "2.0.0",
  platform: process.platform,
  arch: process.arch,
  profile: "debug",
  node: process.version,
  rustc: execFileSync("rustc", ["--version"], { encoding: "utf8" }).trim(),
  binary: { name: binName, ...digest(join(dir, binName)) },
  vectors: { count: 464, ...digest("spec/golden-vectors/kernel-abi-2.0.json") },
  packages: packs.map(({ name, filename }) => ({ name, filename, ...digest(join(dir, filename)) })),
};
writeFileSync(join(dir, "sha256.json"), JSON.stringify(report, null, 2) + "\n");
console.log(JSON.stringify(report, null, 2));
