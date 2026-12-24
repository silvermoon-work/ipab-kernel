import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const packagesDir = path.resolve(scriptDir, "..");
const appProtocolDir = path.join(packagesDir, "app-protocol");
const bundleDir = path.join(packagesDir, "bundle");
const bundleBuilderDir = path.join(packagesDir, "bundle-builder");
const tscBinPath = path.join(
  packagesDir,
  "node_modules",
  "typescript",
  "bin",
  "tsc",
);
const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
const npmExecOptions = process.platform === "win32" ? { shell: true } : {};

const RUNTIME_DEP_SECTIONS = [
  "dependencies",
  "peerDependencies",
  "optionalDependencies",
];

export function computeExpectedPackedFiles(sourceTsFiles) {
  const expected = new Set(["LICENSE", "README.md", "package.json"]);
  for (const relTs of sourceTsFiles) {
    const normalized = relTs.replaceAll("\\", "/");
    if (!normalized.endsWith(".ts")) {
      throw new Error(`Expected .ts source file, got "${relTs}"`);
    }
    const base = normalized.slice(0, -3);
    expected.add(`src/${normalized}`);
    expected.add(`dist/${base}.js`);
    expected.add(`dist/${base}.js.map`);
    expected.add(`dist/${base}.d.ts`);
    expected.add(`dist/${base}.d.ts.map`);
  }
  return expected;
}

export function validatePackedFiles(packedFilePaths, sourceTsFiles) {
  if (!Array.isArray(packedFilePaths) || packedFilePaths.length === 0) {
    throw new Error("Packed tarball file list is empty or missing");
  }
  const actual = new Set(packedFilePaths.map((p) => p.replaceAll("\\", "/")));
  const expected = computeExpectedPackedFiles(sourceTsFiles);

  const missing = [...expected].filter((f) => !actual.has(f)).sort();
  const unexpected = [...actual].filter((f) => !expected.has(f)).sort();

  const errors = [];
  if (missing.length > 0) {
    errors.push(`Missing packed files/maps: ${missing.join(", ")}`);
  }
  if (unexpected.length > 0) {
    errors.push(`Unexpected packed files: ${unexpected.join(", ")}`);
  }
  if (errors.length > 0) {
    throw new Error(errors.join("; "));
  }
}

export function validateInstalledManifest(
  pkg,
  expectedName,
  expectedVersion,
  { expectZeroDeps = true } = {},
) {
  if (!pkg || typeof pkg !== "object") {
    throw new Error("Installed package.json is missing or invalid");
  }
  if (pkg.name !== expectedName) {
    throw new Error(
      `Installed package name mismatch: expected "${expectedName}", got "${pkg.name}"`,
    );
  }
  if (pkg.version !== expectedVersion) {
    throw new Error(
      `Installed package version mismatch: expected "${expectedVersion}", got "${pkg.version}"`,
    );
  }
  if (pkg.private === true) {
    throw new Error("Installed package must not be private");
  }
  if (pkg.type !== "module") {
    throw new Error(
      `Installed package type must be "module", got "${pkg.type}"`,
    );
  }

  if (expectZeroDeps) {
    for (const section of RUNTIME_DEP_SECTIONS) {
      const deps = pkg[section];
      if (deps && typeof deps === "object" && Object.keys(deps).length > 0) {
        throw new Error(
          `Dependency leakage: ${section} must be empty, found ${Object.keys(deps).join(", ")}`,
        );
      }
    }
  }

  for (const section of [...RUNTIME_DEP_SECTIONS, "devDependencies"]) {
    const deps = pkg[section];
    if (!deps || typeof deps !== "object") continue;
    for (const [depName, spec] of Object.entries(deps)) {
      if (
        typeof spec === "string" &&
        (spec.startsWith("workspace:") ||
          spec.startsWith("file:") ||
          spec.startsWith("link:"))
      ) {
        throw new Error(
          `Workspace protocol leakage in ${section}.${depName}: "${spec}"`,
        );
      }
    }
  }
}

export function validateConsumerNodeModules(
  nodeModulesDir,
  expectedPackageName,
) {
  if (!existsSync(nodeModulesDir)) {
    throw new Error(
      `Consumer node_modules directory missing: ${nodeModulesDir}`,
    );
  }
  const installed = [];
  for (const entry of readdirSync(nodeModulesDir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    if (entry.name.startsWith("@") && entry.isDirectory()) {
      const scopeDir = path.join(nodeModulesDir, entry.name);
      for (const scoped of readdirSync(scopeDir, { withFileTypes: true })) {
        if (scoped.name.startsWith(".")) continue;
        installed.push(`${entry.name}/${scoped.name}`);
      }
    } else {
      installed.push(entry.name);
    }
  }

  const extras = installed.filter((name) => name !== expectedPackageName);
  if (!installed.includes(expectedPackageName)) {
    throw new Error(
      `Expected "${expectedPackageName}" in consumer node_modules, found: ${installed.join(", ")}`,
    );
  }
  if (extras.length > 0) {
    throw new Error(
      `Unexpected transitive dependencies installed in consumer node_modules: ${extras.join(", ")}`,
    );
  }
}

function collectRelativeTsFiles(dir, prefix = "", out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectRelativeTsFiles(full, rel, out);
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(rel);
    }
  }
  return out;
}

function runPackageSmoke() {
  const sourcePkg = JSON.parse(
    readFileSync(path.join(appProtocolDir, "package.json"), "utf8"),
  );
  const testDir = path.join(appProtocolDir, "test");
  const testFiles = existsSync(testDir) ? collectRelativeTsFiles(testDir) : [];
  if (testFiles.length === 0) {
    throw new Error(
      "Missing test suite in packages/app-protocol/test (expected at least one .ts test file)",
    );
  }

  const srcDir = path.join(appProtocolDir, "src");
  const sourceTsFiles = collectRelativeTsFiles(srcDir);
  if (sourceTsFiles.length === 0) {
    throw new Error("No .ts source files found in packages/app-protocol/src");
  }

  const tmpRoot = mkdtempSync(
    path.join(os.tmpdir(), "ipab-app-protocol-smoke-"),
  );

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
    const entry = packMeta[0];
    if (entry.name !== sourcePkg.name || entry.version !== sourcePkg.version) {
      throw new Error(
        `Packed identity mismatch: expected ${sourcePkg.name}@${sourcePkg.version}, got ${entry.name}@${entry.version}`,
      );
    }

    const packedFilePaths = Array.isArray(entry.files)
      ? entry.files.map((f) => f.path)
      : [];
    validatePackedFiles(packedFilePaths, sourceTsFiles);

    const tgzPath = path.join(tmpRoot, entry.filename);
    const consumerDir = path.join(tmpRoot, "consumer");
    mkdirSync(consumerDir, { recursive: true });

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

    const consumerNodeModules = path.join(consumerDir, "node_modules");
    validateConsumerNodeModules(consumerNodeModules, sourcePkg.name);

    const installedPkgPath = path.join(
      consumerNodeModules,
      "@ipab",
      "app-protocol",
      "package.json",
    );
    const installedPkg = JSON.parse(readFileSync(installedPkgPath, "utf8"));
    validateInstalledManifest(installedPkg, sourcePkg.name, sourcePkg.version);

    writeFileSync(
      path.join(consumerDir, "tsconfig.json"),
      JSON.stringify(
        {
          compilerOptions: {
            target: "ES2023",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            strict: true,
            exactOptionalPropertyTypes: true,
            noUncheckedIndexedAccess: true,
            skipLibCheck: false,
            typeRoots: [path.join(packagesDir, "node_modules", "@types")],
            types: ["node"],
            outDir: "./out",
            rootDir: "./src",
          },
          include: ["src/**/*.ts"],
        },
        null,
        2,
      ),
    );

    mkdirSync(path.join(consumerDir, "src"), { recursive: true });

    const consumerTs = `import assert from "node:assert/strict";
import { createRequire } from "node:module";
import {
  AppProtocolError,
  type AppPort,
  type AppPortHandlers,
  type AppProtocolErrorCode,
  type DownFrame,
  type Payload,
  type UpFrame,
  KERNEL_ENDPOINT_ENV,
  MAX_FRAME_BYTES,
  MAX_PAYLOAD_BYTES,
  decodePayloadBytes,
  encodeDownFrame,
  encodePayloadBytes,
  encodeUpFrame,
  parseDownFrame,
  parseUpFrame,
  readKernelEndpoint,
  validateArgv,
} from "@ipab/app-protocol";

function assertProtocolError(fn: () => unknown, expectedCode: AppProtocolErrorCode): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof AppProtocolError, "Expected AppProtocolError instance");
    assert.equal(err.code, expectedCode);
    return true;
  });
}

// Type-level verification of exported AppPort and handler contracts
const _handlers: AppPortHandlers = {
  onRequest: (_id, payload) => payload,
  onNotify: () => undefined,
  onStop: () => undefined,
};
const _port: AppPort = {
  sendResponse: () => undefined,
  sendMessage: () => undefined,
};
assert.ok(_handlers && _port);

// Package metadata export
const require = createRequire(import.meta.url);
const pkg = require("@ipab/app-protocol/package.json") as {
  name: string;
  version: string;
  type: string;
};
assert.equal(pkg.name, "@ipab/app-protocol");
assert.equal(pkg.type, "module");
assert.equal(KERNEL_ENDPOINT_ENV, "IPAB_KERNEL_ENDPOINT");
assert.equal(MAX_FRAME_BYTES, 131072);
assert.equal(MAX_PAYLOAD_BYTES, 65536);

// Positive payload & frame round-trips
const payload: Payload = encodePayloadBytes(new Uint8Array([1, 2, 3, 255]));
const decoded = decodePayloadBytes(payload);
assert.deepEqual([...decoded], [1, 2, 3, 255]);

const upMessage: UpFrame = { kind: "message", payload };
const upLine = encodeUpFrame(upMessage);
const parsedUp = parseUpFrame(upLine);
assert.equal(parsedUp.kind, "message");
if (parsedUp.kind === "message") {
  assert.equal(parsedUp.payload.data, payload.data);
}

const requestId = "550e8400-e29b-41d4-a716-446655440000";
const upResponse: UpFrame = { kind: "response", id: requestId, payload };
const parsedUpResp = parseUpFrame(encodeUpFrame(upResponse));
assert.equal(parsedUpResp.kind, "response");

const downReq: DownFrame = { kind: "request", id: requestId, payload };
const parsedDownReq = parseDownFrame(encodeDownFrame(downReq));
assert.equal(parsedDownReq.kind, "request");

const downStopLine = encodeDownFrame({ kind: "stop" });
const parsedDownStop = parseDownFrame(downStopLine);
assert.equal(parsedDownStop.kind, "stop");

const endpoint = readKernelEndpoint({
  IPAB_KERNEL_ENDPOINT: "http://127.0.0.1:12345",
});
assert.equal(endpoint, "http://127.0.0.1:12345");
assert.doesNotThrow(() => validateArgv(["--flag", "value"]));

// Negative / invalid frame and validation checks
const encoder = new TextEncoder();
const toBytes = (text: string): Uint8Array => encoder.encode(text);

assertProtocolError(() => parseUpFrame(toBytes("{bad json\\n")), "INVALID_JSON");
assertProtocolError(
  () => parseUpFrame(new Uint8Array([0xff, 0xfe, 0x0a])),
  "INVALID_UTF8",
);
assertProtocolError(
  () => parseUpFrame(toBytes('{"kind":"stop"}')),
  "INVALID_LINE",
);
assertProtocolError(() => parseUpFrame(downStopLine), "INVALID_KIND");
assertProtocolError(
  () => parseUpFrame(toBytes('{"kind":"unknown"}\\n')),
  "INVALID_KIND",
);
assertProtocolError(
  () => parseUpFrame(toBytes('{"kind":"message","kind":"message"}\\n')),
  "DUPLICATE_KEY",
);
assertProtocolError(
  () => parseUpFrame(toBytes("x".repeat(MAX_FRAME_BYTES + 1) + "\\n")),
  "FRAME_TOO_LARGE",
);

assertProtocolError(
  () => parseDownFrame(toBytes("{bad json\\n")),
  "INVALID_JSON",
);
assertProtocolError(() => parseDownFrame(upLine), "INVALID_KIND");
assertProtocolError(
  () =>
    parseDownFrame(
      toBytes(
        JSON.stringify({ kind: "request", id: "not-a-uuid", payload }) + "\\n",
      ),
    ),
  "INVALID_ID",
);

assertProtocolError(
  () => decodePayloadBytes({ data: "not+valid/base64=" }),
  "INVALID_BASE64URL",
);
assertProtocolError(() => readKernelEndpoint({}), "MISSING_ENDPOINT");
assertProtocolError(
  () => readKernelEndpoint({ IPAB_KERNEL_ENDPOINT: "   " }),
  "INVALID_ENDPOINT",
);
assertProtocolError(
  () => validateArgv(["ok", 123 as unknown as string]),
  "INVALID_ARGV",
);

console.log(
  "Package TS+ESM smoke test passed for " + pkg.name + "@" + pkg.version,
);
`;

    writeFileSync(path.join(consumerDir, "src", "consumer.ts"), consumerTs);

    // Compile the installed TS consumer against the packed .d.ts files
    execFileSync(
      process.execPath,
      [tscBinPath, "--project", path.join(consumerDir, "tsconfig.json")],
      {
        cwd: consumerDir,
        stdio: "inherit",
      },
    );

    const compiledJs = path.join(consumerDir, "out", "consumer.js");
    if (!existsSync(compiledJs)) {
      throw new Error("Expected compiled TS consumer output out/consumer.js");
    }

    execFileSync(process.execPath, [compiledJs], {
      cwd: consumerDir,
      stdio: "inherit",
    });
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

function packAndValidateTarball(pkgDir, tmpRoot) {
  const sourcePkg = JSON.parse(
    readFileSync(path.join(pkgDir, "package.json"), "utf8"),
  );
  const testDir = path.join(pkgDir, "test");
  const testFiles = existsSync(testDir) ? collectRelativeTsFiles(testDir) : [];
  if (testFiles.length === 0) {
    throw new Error(
      `Missing test suite in ${pkgDir}/test (expected at least one .ts test file)`,
    );
  }

  const srcDir = path.join(pkgDir, "src");
  const sourceTsFiles = collectRelativeTsFiles(srcDir);
  if (sourceTsFiles.length === 0) {
    throw new Error(`No .ts source files found in ${pkgDir}/src`);
  }

  const packOut = execFileSync(
    npmCmd,
    ["pack", "--pack-destination", tmpRoot, "--json"],
    {
      cwd: pkgDir,
      encoding: "utf8",
      ...npmExecOptions,
    },
  );
  const packMeta = JSON.parse(packOut);
  if (!Array.isArray(packMeta) || packMeta.length !== 1) {
    throw new Error(
      `Expected single tarball entry from npm pack --json for ${sourcePkg.name}`,
    );
  }
  const entry = packMeta[0];
  if (entry.name !== sourcePkg.name || entry.version !== sourcePkg.version) {
    throw new Error(
      `Packed identity mismatch: expected ${sourcePkg.name}@${sourcePkg.version}, got ${entry.name}@${entry.version}`,
    );
  }

  const packedFilePaths = Array.isArray(entry.files)
    ? entry.files.map((f) => f.path)
    : [];
  validatePackedFiles(packedFilePaths, sourceTsFiles);

  return {
    sourcePkg,
    tgzPath: path.join(tmpRoot, entry.filename),
  };
}

function runBundlePackagesSmoke() {
  const tmpRoot = mkdtempSync(path.join(os.tmpdir(), "ipab-bundle-smoke-"));

  try {
    const bundlePack = packAndValidateTarball(bundleDir, tmpRoot);
    const builderPack = packAndValidateTarball(bundleBuilderDir, tmpRoot);

    const consumerDir = path.join(tmpRoot, "consumer");
    mkdirSync(consumerDir, { recursive: true });

    const bundleFileUrl = `file:${bundlePack.tgzPath.replaceAll("\\", "/")}`;
    const builderFileUrl = `file:${builderPack.tgzPath.replaceAll("\\", "/")}`;
    writeFileSync(
      path.join(consumerDir, "package.json"),
      JSON.stringify(
        {
          name: "bundle-smoke-consumer",
          private: true,
          type: "module",
          dependencies: {
            "@ipab/bundle": bundleFileUrl,
            "@ipab/bundle-builder": builderFileUrl,
          },
          overrides: {
            "@ipab/bundle": "$@ipab/bundle",
          },
        },
        null,
        2,
      ),
    );

    execFileSync(
      npmCmd,
      [
        "install",
        "--prefer-offline",
        "--no-audit",
        "--no-fund",
        "--ignore-scripts",
      ],
      {
        cwd: consumerDir,
        stdio: "inherit",
        ...npmExecOptions,
      },
    );

    const consumerNodeModules = path.join(consumerDir, "node_modules");
    const installedBundlePkg = JSON.parse(
      readFileSync(
        path.join(consumerNodeModules, "@ipab", "bundle", "package.json"),
        "utf8",
      ),
    );
    validateInstalledManifest(
      installedBundlePkg,
      bundlePack.sourcePkg.name,
      bundlePack.sourcePkg.version,
      { expectZeroDeps: false },
    );

    const installedBuilderPkg = JSON.parse(
      readFileSync(
        path.join(
          consumerNodeModules,
          "@ipab",
          "bundle-builder",
          "package.json",
        ),
        "utf8",
      ),
    );
    validateInstalledManifest(
      installedBuilderPkg,
      builderPack.sourcePkg.name,
      builderPack.sourcePkg.version,
      { expectZeroDeps: false },
    );

    writeFileSync(
      path.join(consumerDir, "tsconfig.json"),
      JSON.stringify(
        {
          compilerOptions: {
            target: "ES2023",
            module: "NodeNext",
            moduleResolution: "NodeNext",
            strict: true,
            exactOptionalPropertyTypes: true,
            noUncheckedIndexedAccess: true,
            skipLibCheck: true,
            typeRoots: [path.join(packagesDir, "node_modules", "@types")],
            types: ["node"],
            outDir: "./out",
            rootDir: "./src",
          },
          include: ["src/**/*.ts"],
        },
        null,
        2,
      ),
    );

    mkdirSync(path.join(consumerDir, "src"), { recursive: true });
    mkdirSync(path.join(consumerDir, "fixture"), { recursive: true });
    writeFileSync(
      path.join(consumerDir, "fixture", ".bundle.yaml"),
      "title: Smoke FS Bundle\nentry: data.json\ntype: .bundle-type.yaml\n",
      "utf8",
    );
    writeFileSync(
      path.join(consumerDir, "fixture", ".bundle-type.yaml"),
      "contentType: application/json\nschema:\n  type: object\n  required: [ok]\n  properties:\n    ok:\n      type: boolean\n",
      "utf8",
    );
    writeFileSync(
      path.join(consumerDir, "fixture", "data.json"),
      '{"ok":true}\n',
      "utf8",
    );

    const consumerTs = `import assert from "node:assert/strict";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CarReader } from "@ipld/car";
import {
  encodeSchema,
  openBundle,
  parseBundleType,
  type BundleManifest,
} from "@ipab/bundle";
import { encodeBundleCar, memoryTree } from "@ipab/bundle-builder";
import { filesystemTree } from "@ipab/bundle-builder/node";

async function collectStream(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  const reader = stream.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

const require = createRequire(import.meta.url);
const bundlePkg = require("@ipab/bundle/package.json") as {
  name: string;
  version: string;
  type: string;
};
const builderPkg = require("@ipab/bundle-builder/package.json") as {
  name: string;
  version: string;
  type: string;
};
assert.equal(bundlePkg.name, "@ipab/bundle");
assert.equal(bundlePkg.type, "module");
assert.equal(builderPkg.name, "@ipab/bundle-builder");
assert.equal(builderPkg.type, "module");

const typeYaml = new TextEncoder().encode(
  "contentType: application/json\\nschema:\\n  type: object\\n  required: [title]\\n  properties:\\n    title:\\n      type: string\\n",
);
const parsedType = parseBundleType(typeYaml);
const encodedSchema = await encodeSchema(parsedType);
assert.ok(encodedSchema.cid.toString().length > 0);

// Build from memoryTree and open via @ipab/bundle
const memBuilt = await encodeBundleCar(
  memoryTree(
    new Map<string, Uint8Array>([
      [
        ".bundle.yaml",
        new TextEncoder().encode(
          "title: Smoke Bundle\\nentry: data.json\\ntype: .bundle-type.yaml\\n",
        ),
      ],
      [".bundle-type.yaml", typeYaml],
      ["data.json", new TextEncoder().encode('{"title":"hello"}')],
    ]),
  ),
);
const carBytes = await collectStream(memBuilt.stream);
const reader = await CarReader.fromBytes(carBytes);
const opened = await openBundle(memBuilt.cid, {
  resolveCid: async (cid) => {
    const block = await reader.get(cid);
    if (!block) throw new Error(\`Missing block \${cid.toString()}\`);
    return block.bytes;
  },
});
const manifest: BundleManifest = opened.manifest;
assert.equal(manifest.title, "Smoke Bundle");
assert.equal(opened.schemaKey, encodedSchema.cid.toString());
assert.equal(opened.validation.status, "validated");
const entryBytes = await collectStream(await opened.readFile("data.json"));
assert.equal(new TextDecoder().decode(entryBytes), '{"title":"hello"}');

// Build from filesystemTree (@ipab/bundle-builder/node subpath export)
const fixtureDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "fixture",
);
const fsBuilt = await encodeBundleCar(await filesystemTree(fixtureDir));
const fsCarBytes = await collectStream(fsBuilt.stream);
assert.ok(fsCarBytes.byteLength > 0);
assert.ok(fsBuilt.cid.toString().length > 0);

console.log(
  "Package TS+ESM smoke test passed for " +
    bundlePkg.name +
    "@" +
    bundlePkg.version +
    " + " +
    builderPkg.name +
    "@" +
    builderPkg.version,
);
`;

    writeFileSync(path.join(consumerDir, "src", "consumer.ts"), consumerTs);

    execFileSync(
      process.execPath,
      [tscBinPath, "--project", path.join(consumerDir, "tsconfig.json")],
      {
        cwd: consumerDir,
        stdio: "inherit",
      },
    );

    const compiledJs = path.join(consumerDir, "out", "consumer.js");
    if (!existsSync(compiledJs)) {
      throw new Error("Expected compiled TS consumer output out/consumer.js");
    }

    execFileSync(process.execPath, [compiledJs], {
      cwd: consumerDir,
      stdio: "inherit",
    });
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  runPackageSmoke();
  runBundlePackagesSmoke();
}
