import { spawn, type ChildProcess, type SpawnOptions } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

export type SupportedPlatform = "darwin" | "linux" | "win32";
export type SupportedArch = "arm64" | "x64";
export type LinuxLibc = "glibc" | "musl" | "unknown";

export interface PlatformPackageSpec {
  readonly packageName: string;
  readonly os: SupportedPlatform;
  readonly cpu: SupportedArch;
  readonly libc?: "glibc";
  readonly binaryName: "ipab-kernel" | "ipab-kernel.exe";
}

export const PLATFORM_PACKAGES: Readonly<Record<string, PlatformPackageSpec>> = Object.freeze({
  "darwin-arm64": {
    packageName: "@ipab/kernel-darwin-arm64",
    os: "darwin",
    cpu: "arm64",
    binaryName: "ipab-kernel",
  },
  "darwin-x64": {
    packageName: "@ipab/kernel-darwin-x64",
    os: "darwin",
    cpu: "x64",
    binaryName: "ipab-kernel",
  },
  "linux-x64-glibc": {
    packageName: "@ipab/kernel-linux-x64-gnu",
    os: "linux",
    cpu: "x64",
    libc: "glibc",
    binaryName: "ipab-kernel",
  },
  "linux-arm64-glibc": {
    packageName: "@ipab/kernel-linux-arm64-gnu",
    os: "linux",
    cpu: "arm64",
    libc: "glibc",
    binaryName: "ipab-kernel",
  },
  "win32-x64": {
    packageName: "@ipab/kernel-win32-x64-msvc",
    os: "win32",
    cpu: "x64",
    binaryName: "ipab-kernel.exe",
  },
  "win32-arm64": {
    packageName: "@ipab/kernel-win32-arm64-msvc",
    os: "win32",
    cpu: "arm64",
    binaryName: "ipab-kernel.exe",
  },
});

/**
 * Detect Linux C library (`glibc` vs `musl`) using Node's built-in process report.
 * Returns `undefined` on non-Linux platforms.
 */
export function detectLinuxLibc(platform: string = process.platform): LinuxLibc | undefined {
  if (platform !== "linux") {
    return undefined;
  }
  try {
    const report = process.report?.getReport?.() as
      | { header?: { glibcVersionRuntime?: string }; sharedObjects?: string[] }
      | undefined;
    if (report?.header?.glibcVersionRuntime) {
      return "glibc";
    }
    if (
      Array.isArray(report?.sharedObjects) &&
      report.sharedObjects.some((so) => /libc\.musl-|ld-musl-/.test(so))
    ) {
      return "musl";
    }
  } catch {
    // Fall through to unknown
  }
  return "unknown";
}

/**
 * Resolve the optional platform binary package name for the given host tuple.
 * Throws an actionable error on unsupported OS, CPU, or musl Linux.
 */
export function resolvePlatformPackageName(
  platform: string = process.platform,
  arch: string = process.arch,
  libc?: LinuxLibc
): string {
  if (platform === "linux") {
    const effectiveLibc = libc ?? detectLinuxLibc(platform);
    if (effectiveLibc !== "glibc") {
      throw new Error(
        `Unsupported Linux C library "${effectiveLibc ?? "unknown"}" on linux/${arch}. ` +
          `@ipab/kernel 0.3.0 provides prebuilt Linux binaries for glibc only (musl is unsupported). ` +
          `Set IPAB_KERNEL_BIN to a locally compiled ipab-kernel binary if building from source.`
      );
    }
    const key = `linux-${arch}-glibc`;
    const spec = PLATFORM_PACKAGES[key];
    if (!spec) {
      throw new Error(
        `Unsupported platform: ${platform}/${arch} (${effectiveLibc}). ` +
          `Supported targets: darwin/arm64, darwin/x64, linux/x64 (glibc), linux/arm64 (glibc), win32/x64, win32/arm64.`
      );
    }
    return spec.packageName;
  }

  const key = `${platform}-${arch}`;
  const spec = PLATFORM_PACKAGES[key];
  if (!spec) {
    throw new Error(
      `Unsupported platform: ${platform}/${arch}. ` +
        `Supported targets: darwin/arm64, darwin/x64, linux/x64 (glibc), linux/arm64 (glibc), win32/x64, win32/arm64.`
    );
  }
  return spec.packageName;
}

export interface ResolveKernelBinaryOptions {
  env?: NodeJS.ProcessEnv;
  platform?: string;
  arch?: string;
  libc?: LinuxLibc;
}

function assertExecutableFile(filePath: string, sourceLabel: string, platform: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    throw new Error(
      `Invalid ${sourceLabel}: "${filePath}" does not exist or is not accessible (${(err as Error).message}).`
    );
  }
  if (!stat.isFile()) {
    throw new Error(`Invalid ${sourceLabel}: "${filePath}" is not a regular file.`);
  }
  if (platform !== "win32") {
    try {
      fs.accessSync(filePath, fs.constants.X_OK);
    } catch {
      throw new Error(
        `Invalid ${sourceLabel}: "${filePath}" is not executable. Check file permissions (chmod +x).`
      );
    }
  }
}

/**
 * Resolve the absolute path to the native `ipab-kernel` binary.
 * Precedence:
 * 1. Explicit `IPAB_KERNEL_BIN` environment override (binding — fails explicitly if invalid).
 * 2. Matching installed optional dependency `@ipab/kernel-<platform>` resolved via `createRequire`.
 */
export function resolveKernelBinaryPath(options: ResolveKernelBinaryOptions = {}): string {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const arch = options.arch ?? process.arch;

  const override = env.IPAB_KERNEL_BIN;
  if (override !== undefined && override !== "") {
    const absolute = path.resolve(override);
    assertExecutableFile(absolute, "IPAB_KERNEL_BIN", platform);
    return absolute;
  }

  const pkgName = resolvePlatformPackageName(platform, arch, options.libc);
  const binaryName = platform === "win32" ? "ipab-kernel.exe" : "ipab-kernel";
  const req = createRequire(import.meta.url);

  let pkgJsonPath: string;
  try {
    pkgJsonPath = req.resolve(`${pkgName}/package.json`);
  } catch {
    throw new Error(
      `Could not locate platform binary package "${pkgName}" for ${platform}/${arch}. ` +
        `Ensure optional dependencies were installed (do not pass --omit=optional or --no-optional), ` +
        `reinstall "@ipab/kernel", or set IPAB_KERNEL_BIN to a compiled ipab-kernel executable.`
    );
  }

  const binaryPath = path.join(path.dirname(pkgJsonPath), "bin", binaryName);
  assertExecutableFile(binaryPath, `packaged binary in ${pkgName}`, platform);
  return binaryPath;
}

export interface SpawnKernelOptions extends SpawnOptions {
  binaryPath?: string;
}

/**
 * Spawn the resolved `ipab-kernel` binary with forwarded arguments and stdio.
 */
export function spawnKernel(
  args: readonly string[] = [],
  options: SpawnKernelOptions = {}
): ChildProcess {
  const { binaryPath, ...spawnOptions } = options;
  const resolved = binaryPath ?? resolveKernelBinaryPath({ env: spawnOptions.env ?? process.env });
  return spawn(resolved, [...args], {
    stdio: "inherit",
    windowsHide: true,
    ...spawnOptions,
  });
}
