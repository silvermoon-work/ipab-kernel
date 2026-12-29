import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  PLATFORM_PACKAGES,
  resolveKernelBinaryPath,
  resolvePlatformPackageName,
  spawnKernel,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

const EXPECTED_PLATFORMS = [
  {
    dir: "kernel-darwin-arm64",
    name: "@ipab/kernel-darwin-arm64",
    os: ["darwin"],
    cpu: ["arm64"],
    libc: undefined,
    bin: "ipab-kernel",
  },
  {
    dir: "kernel-darwin-x64",
    name: "@ipab/kernel-darwin-x64",
    os: ["darwin"],
    cpu: ["x64"],
    libc: undefined,
    bin: "ipab-kernel",
  },
  {
    dir: "kernel-linux-x64-gnu",
    name: "@ipab/kernel-linux-x64-gnu",
    os: ["linux"],
    cpu: ["x64"],
    libc: ["glibc"],
    bin: "ipab-kernel",
  },
  {
    dir: "kernel-linux-arm64-gnu",
    name: "@ipab/kernel-linux-arm64-gnu",
    os: ["linux"],
    cpu: ["arm64"],
    libc: ["glibc"],
    bin: "ipab-kernel",
  },
  {
    dir: "kernel-win32-x64-msvc",
    name: "@ipab/kernel-win32-x64-msvc",
    os: ["win32"],
    cpu: ["x64"],
    libc: undefined,
    bin: "ipab-kernel.exe",
  },
  {
    dir: "kernel-win32-arm64-msvc",
    name: "@ipab/kernel-win32-arm64-msvc",
    os: ["win32"],
    cpu: ["arm64"],
    libc: undefined,
    bin: "ipab-kernel.exe",
  },
];

function readJson(relPath) {
  return JSON.parse(fs.readFileSync(path.join(REPO_ROOT, relPath), "utf8"));
}

function readCargoWorkspaceVersion() {
  const toml = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const match = toml.match(/\[workspace\.package\][\s\S]*?version\s*=\s*"([^"]+)"/);
  assert.ok(match, "Cargo.toml must declare [workspace.package] version");
  return match[1];
}

describe("@ipab/kernel distribution manifests (P01, P02)", () => {
  const expectedVersion = readCargoWorkspaceVersion();

  it("workspace version is pinned to 0.3.1-rc.1", () => {
    assert.equal(expectedVersion, "0.3.1-rc.1");
    const rootPkg = readJson("package.json");
    assert.equal(rootPkg.version, expectedVersion);
  });

  it("locks every workspace package and platform pin to the release version", () => {
    const lock = readJson("package-lock.json");
    assert.equal(lock.version, expectedVersion);
    for (const dir of ["", "packages/kernel", "packages/kernel-client"]) {
      assert.equal(lock.packages[dir].version, expectedVersion, dir || "root");
    }
    assert.deepEqual(
      lock.packages["packages/kernel"].optionalDependencies,
      readJson("packages/kernel/package.json").optionalDependencies
    );
    const cargoLock = fs.readFileSync(path.join(REPO_ROOT, "Cargo.lock"), "utf8");
    const versions = [...cargoLock.matchAll(/^name = "(ipab-[^"]+)"\r?\nversion = "([^"]+)"/gm)];
    assert.ok(versions.length > 0);
    for (const [, name, version] of versions) assert.equal(version, expectedVersion, name);
  });

  it("locks all 6 optional platform packages with their install constraints", () => {
    const lock = readJson("package-lock.json");
    const { optionalDependencies } = readJson("packages/kernel/package.json");
    for (const { name, os, cpu, libc } of EXPECTED_PLATFORMS) {
      const entry = lock.packages[`node_modules/${name}`];
      assert.ok(entry, `missing lock entry for ${name}`);
      assert.equal(entry.version, optionalDependencies[name], name);
      assert.equal(entry.optional, true, name);
      assert.deepEqual(entry.os, os, name);
      assert.deepEqual(entry.cpu, cpu, name);
      assert.deepEqual(entry.libc, libc, name);
    }
  });

  it("all 6 platform packages match exact metadata contract and have zero lifecycle scripts", () => {
    for (const spec of EXPECTED_PLATFORMS) {
      const manifest = readJson(`packages/${spec.dir}/package.json`);
      assert.equal(manifest.name, spec.name);
      assert.equal(manifest.version, expectedVersion);
      assert.equal(manifest.license, "MIT");
      assert.deepEqual(manifest.os, spec.os);
      assert.deepEqual(manifest.cpu, spec.cpu);
      if (spec.libc === undefined) {
        assert.equal("libc" in manifest, false, `${spec.name} must not set libc`);
      } else {
        assert.deepEqual(manifest.libc, spec.libc);
      }
      assert.deepEqual(manifest.files, ["bin/"]);
      assert.equal(
        manifest.scripts,
        undefined,
        `${spec.name} must have zero scripts (including no postinstall)`
      );
      assert.ok(
        fs.existsSync(path.join(REPO_ROOT, `packages/${spec.dir}/README.md`)),
        `${spec.name} must include README.md`
      );
    }
  });

  it("@ipab/kernel pins all 6 platform packages as exact optionalDependencies with zero postinstall", () => {
    const manifest = readJson("packages/kernel/package.json");
    assert.equal(manifest.name, "@ipab/kernel");
    assert.equal(manifest.version, expectedVersion);
    assert.equal(manifest.license, "MIT");
    assert.equal(manifest.scripts?.postinstall, undefined);
    assert.equal(manifest.scripts?.preinstall, undefined);
    assert.equal(manifest.scripts?.install, undefined);
    assert.equal(manifest.dependencies, undefined);

    const optDeps = manifest.optionalDependencies;
    assert.ok(optDeps && typeof optDeps === "object");
    assert.deepEqual(
      Object.keys(optDeps).sort(),
      EXPECTED_PLATFORMS.map((p) => p.name).sort()
    );
    for (const p of EXPECTED_PLATFORMS) {
      assert.equal(
        optDeps[p.name],
        expectedVersion,
        `${p.name} must be pinned to exact version ${expectedVersion} (no range)`
      );
    }
  });

  it("@ipab/kernel-client has lockstep version, zero runtime dependencies, and zero postinstall", () => {
    const manifest = readJson("packages/kernel-client/package.json");
    assert.equal(manifest.name, "@ipab/kernel-client");
    assert.equal(manifest.version, expectedVersion);
    assert.equal(manifest.license, "MIT");
    assert.equal(manifest.dependencies, undefined);
    assert.equal(manifest.scripts?.postinstall, undefined);
    assert.equal(manifest.scripts?.preinstall, undefined);
    assert.equal(manifest.scripts?.install, undefined);
  });
});

describe("@ipab/kernel platform resolution (P03, P04, P05)", () => {
  it("resolves all 6 supported platform/arch/libc tuples", () => {
    assert.equal(Object.keys(PLATFORM_PACKAGES).length, 6);
    assert.equal(
      resolvePlatformPackageName("darwin", "arm64"),
      "@ipab/kernel-darwin-arm64"
    );
    assert.equal(
      resolvePlatformPackageName("darwin", "x64"),
      "@ipab/kernel-darwin-x64"
    );
    assert.equal(
      resolvePlatformPackageName("linux", "x64", "glibc"),
      "@ipab/kernel-linux-x64-gnu"
    );
    assert.equal(
      resolvePlatformPackageName("linux", "arm64", "glibc"),
      "@ipab/kernel-linux-arm64-gnu"
    );
    assert.equal(
      resolvePlatformPackageName("win32", "x64"),
      "@ipab/kernel-win32-x64-msvc"
    );
    assert.equal(
      resolvePlatformPackageName("win32", "arm64"),
      "@ipab/kernel-win32-arm64-msvc"
    );
  });

  it("rejects unsupported OS, CPU, and musl Linux with actionable error", () => {
    assert.throws(
      () => resolvePlatformPackageName("linux", "x64", "musl"),
      /musl|glibc|unsupported/i
    );
    assert.throws(
      () => resolvePlatformPackageName("linux", "arm64", "musl"),
      /musl|glibc|unsupported/i
    );
    assert.throws(
      () => resolvePlatformPackageName("freebsd", "x64"),
      /unsupported/i
    );
    assert.throws(
      () => resolvePlatformPackageName("darwin", "ia32"),
      /unsupported/i
    );
  });

  it("honors IPAB_KERNEL_BIN override when valid and fails explicitly when invalid", () => {
    const resolved = resolveKernelBinaryPath({
      env: { IPAB_KERNEL_BIN: process.execPath },
    });
    assert.equal(resolved, process.execPath);
    assert.equal(
      resolveKernelBinaryPath({ env: { IPAB_KERNEL_BIN: path.relative(process.cwd(), process.execPath) } }),
      process.execPath
    );

    assert.throws(
      () =>
        resolveKernelBinaryPath({
          env: { IPAB_KERNEL_BIN: path.join(REPO_ROOT, "does-not-exist-kernel-bin") },
        }),
      /IPAB_KERNEL_BIN/
    );

    assert.throws(
      () =>
        resolveKernelBinaryPath({
          env: { IPAB_KERNEL_BIN: REPO_ROOT },
        }),
      /IPAB_KERNEL_BIN/
    );
  });

  it("throws actionable error naming expected optional platform package when uninstalled", () => {
    const { name, os: [platform], cpu: [arch], libc } = EXPECTED_PLATFORMS.find(
      ({ os }) => !os.includes(process.platform)
    );
    assert.throws(
      () =>
        resolveKernelBinaryPath({
          env: {},
          platform,
          arch,
          libc: libc?.[0],
        }),
      (error) => error.message.includes(`Could not locate platform binary package "${name}"`)
    );
  });

  it("spawns binary with piped stdio and default windowsHide without error", async () => {
    const child = spawnKernel(["-e", "process.stdout.write('ok')"], {
      binaryPath: process.execPath,
      stdio: "pipe",
    });
    let stdout = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    const code = await new Promise((resolve, reject) => {
      child.on("error", reject);
      child.on("exit", (exitCode) => resolve(exitCode));
    });
    assert.equal(code, 0);
    assert.equal(stdout, "ok");
  });
});

describe("release workflow npm OIDC Trusted Publishing alignment", () => {
  it("uses publish-npm.yaml with environment: npm, id-token: write, npm@11, and no NODE_AUTH_TOKEN", () => {
    const workflowPath = path.join(REPO_ROOT, ".github/workflows/publish-npm.yaml");
    assert.ok(fs.existsSync(workflowPath), ".github/workflows/publish-npm.yaml must exist");
    assert.equal(
      fs.existsSync(path.join(REPO_ROOT, ".github/workflows/release.yml")),
      false,
      "legacy .github/workflows/release.yml must not exist"
    );
    assert.equal(
      fs.existsSync(path.join(REPO_ROOT, ".github/workflows/publish-ts.yaml")),
      false,
      "legacy .github/workflows/publish-ts.yaml must not exist"
    );

    const yaml = fs.readFileSync(workflowPath, "utf8").replace(/\r\n/g, "\n");
    assert.doesNotMatch(
      yaml,
      /^\s*NODE_AUTH_TOKEN\s*:/m,
      "publish-npm.yaml must not set NODE_AUTH_TOKEN when using OIDC Trusted Publishing"
    );
    assert.doesNotMatch(
      yaml,
      /^\s*registry-url\s*:/m,
      "publish-npm.yaml must not set setup-node registry-url when using OIDC Trusted Publishing"
    );

    const jobBlocks = yaml.split(/\n(?=  [a-z0-9-]+:\n)/);
    const preflight = jobBlocks.find((block) => block.startsWith("  preflight:\n"));
    assert.match(
      preflight,
      /startsWith\(github\.ref, 'refs\/tags\/v'\)[\s\S]*github\.event_name == 'workflow_dispatch' && inputs\.tag == ''/,
      "kernel preflight must run on v* tags and kernel workflow_dispatch (including resume)"
    );
    assert.match(preflight, /test "\$GITHUB_REF_TYPE" = tag/);
    assert.match(preflight, /test "\$GITHUB_REF_NAME" = "v.*packages\/kernel\/package\.json/);
    const resume = jobBlocks.find((block) => block.startsWith("  publish-npm-meta-and-client:\n"));
    assert.match(resume, /needs\.preflight\.result == 'success' &&/);
    assert.match(resume, /npm view .*@ipab\/kernel-\$\{suffix\}.*version[\s\S]*npm publish/);
    for (const jobName of ["publish-npm-platforms", "publish-npm-meta-and-client"]) {
      const jobBlock = jobBlocks.find((block) => block.startsWith(`  ${jobName}:\n`));
      assert.ok(jobBlock, `workflow must define job ${jobName}`);
      assert.match(jobBlock, /^    environment: npm$/m, `${jobName} must declare environment: npm`);
      assert.match(jobBlock, /^      id-token: write$/m, `${jobName} must grant id-token: write`);
      assert.match(jobBlock, /npm install -g npm@11/, `${jobName} must upgrade to npm@11 for OIDC`);
      assert.match(
        jobBlock,
        /npm publish .*--provenance --access public/,
        `${jobName} must publish with --provenance --access public`
      );
    }
  });
});
