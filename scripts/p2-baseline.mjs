#!/usr/bin/env node
/**
 * IPAB Kernel P2 Performance & Stability Baseline Collector (standalone, NOT for daily CI).
 *
 * Implements the measurement contract approved in:
 *   docs/test-plans/p2-performance-stability-baseline.md (APPROVED FOR TDD, 2026-12-20)
 *
 * Key principles:
 * - Zero new external dependencies: uses Node.js built-ins + built @ipab/kernel & @ipab/kernel-client.
 * - No hardcoded performance SLO pass/fail thresholds (measures fixed-environment baseline only).
 * - Excludes L4 10 GiB stress transfer and L3 24h long-duration soak (honestly reported as NOT RUN).
 * - Always tears down spawned daemon processes and cleans up isolated state directories.
 *
 * Usage:
 *   node scripts/p2-baseline.mjs --profile smoke
 *   node scripts/p2-baseline.mjs --profile standard [--out p2-report.json] [--kernel-bin <path>]
 */

import { execFile, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { resolveKernelBinaryPath, spawnKernel } from "../packages/kernel/dist/index.js";
import {
  KernelApiError,
  KernelClient,
  KernelProtocolError,
} from "../packages/kernel-client/dist/index.js";

const execFileAsync = promisify(execFile);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const PROFILES = Object.freeze({
  smoke: {
    name: "smoke",
    tierLabel: "SMOKE (script self-check, not a formal L1 baseline)",
    seed: 20261220,
    control: {
      requestsPerRound: 120,
      concurrencies: [1, 4],
      warmupRounds: 1,
      measuredRounds: 2,
      inspectRatio: 0.25,
    },
    data: {
      sizesBytes: [512 * 1024], // 512 KiB
      concurrencies: [1, 2],
      warmupRounds: 1,
      measuredRounds: 2,
    },
    sse: {
      commits: 5,
    },
    samplingIntervalMs: 1000,
    safetyBudget: {
      maxWallClockSec: 120,
      maxDiskBytes: 256 * 1024 * 1024,
      minFreeDiskBytes: 1 * 1024 * 1024 * 1024, // 1 GiB
      maxCombinedMemoryBytes: 2 * 1024 * 1024 * 1024,
      maxDaemonHandles: 4096,
      maxDaemonThreads: 256,
      noProgressTimeoutSec: 30,
    },
  },
  standard: {
    name: "standard",
    tierLabel: "L1 Fixed-Environment Baseline (excludes L3 24h & L4 10 GiB)",
    seed: 20261220,
    control: {
      requestsPerRound: 10_000,
      concurrencies: [1, 4],
      warmupRounds: 1,
      measuredRounds: 5,
      inspectRatio: 0.2,
    },
    data: {
      sizesBytes: [8 * 1024 * 1024, 64 * 1024 * 1024], // 8 MiB, 64 MiB
      concurrencies: [1, 4],
      warmupRounds: 1,
      measuredRounds: 5,
    },
    sse: {
      commits: 20,
    },
    samplingIntervalMs: 1000,
    safetyBudget: {
      maxWallClockSec: 3600,
      maxDiskBytes: 4 * 1024 * 1024 * 1024,
      minFreeDiskBytes: 4 * 1024 * 1024 * 1024, // 4 GiB
      maxCombinedMemoryBytes: 4 * 1024 * 1024 * 1024,
      maxDaemonHandles: 8192,
      maxDaemonThreads: 512,
      noProgressTimeoutSec: 60,
    },
  },
});

function parseArgs(argv) {
  const args = {
    profile: "smoke",
    out: null,
    kernelBin: null,
    workDir: null,
    budgetApproved: null,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      args.help = true;
    } else if (token === "--profile") {
      args.profile = argv[++i] ?? "";
    } else if (token.startsWith("--profile=")) {
      args.profile = token.slice("--profile=".length);
    } else if (token === "--out") {
      args.out = argv[++i] ?? null;
    } else if (token.startsWith("--out=")) {
      args.out = token.slice("--out=".length);
    } else if (token === "--kernel-bin") {
      args.kernelBin = argv[++i] ?? null;
    } else if (token.startsWith("--kernel-bin=")) {
      args.kernelBin = token.slice("--kernel-bin=".length);
    } else if (token === "--work-dir") {
      args.workDir = argv[++i] ?? null;
    } else if (token.startsWith("--work-dir=")) {
      args.workDir = token.slice("--work-dir=".length);
    } else if (token === "--budget-approved") {
      const next = argv[i + 1];
      if (!next || next.trim().length === 0 || next.startsWith("-")) {
        throw new Error(
          `--budget-approved requires a non-empty approver or approval ID (e.g. --budget-approved owner-2026-12-20).`
        );
      }
      args.budgetApproved = argv[++i].trim();
    } else if (token.startsWith("--budget-approved=")) {
      const val = token.slice("--budget-approved=".length).trim();
      if (!val || val.startsWith("-")) {
        throw new Error(
          `--budget-approved= requires a non-empty approver or approval ID (e.g. --budget-approved=owner-2026-12-20).`
        );
      }
      args.budgetApproved = val;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  if (!args.help && !PROFILES[args.profile]) {
    throw new Error(
      `Unsupported --profile "${args.profile}". Supported profiles: ${Object.keys(PROFILES).join(", ")}`
    );
  }
  if (!args.help && args.profile === "standard" && !args.budgetApproved) {
    throw new Error(
      `Refusing to start --profile standard without explicit budget approval (P2 §5). ` +
        `Pass --budget-approved <approval-id-or-approver> after confirming dedicated disk/memory/handle/wall-clock safety limits.`
    );
  }
  return args;
}

function printHelp() {
  console.log(`IPAB Kernel P2 Baseline Collector (standalone, excluded from daily CI)

Usage:
  node scripts/p2-baseline.mjs --profile <smoke|standard> [options]

Options:
  --profile <smoke|standard>      Workload profile (default: smoke)
  --budget-approved <approver>    Required for --profile standard (P2 §5 safety budget sign-off)
  --out <path>                    Write full JSON report to file
  --kernel-bin <path>             Explicit ipab-kernel executable path
  --work-dir <path>               Base directory for isolated state (default: ./.p2-baseline-work)
  -h, --help                      Show this help message
`);
}

function runCmdQuiet(cmd, args) {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
    }).trim();
  } catch {
    return "NOT MEASURED";
  }
}

function getNpmVersion() {
  if (process.platform === "win32") {
    return runCmdQuiet("cmd.exe", ["/d", "/s", "/c", "npm --version"]);
  }
  return runCmdQuiet("npm", ["--version"]);
}

function resolveBinary(explicitPath) {
  const binaryName = process.platform === "win32" ? "ipab-kernel.exe" : "ipab-kernel";
  const candidates = [
    explicitPath,
    process.env.IPAB_KERNEL_BIN,
    path.join(REPO_ROOT, "target", "release", binaryName),
    path.join(REPO_ROOT, "target", "debug", binaryName),
  ].filter(Boolean);

  for (const candidate of candidates) {
    const abs = path.resolve(candidate);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      return abs;
    }
  }
  return resolveKernelBinaryPath();
}

function inferBuildType(binaryPath) {
  const normalized = binaryPath.replace(/\\/g, "/").toLowerCase();
  if (normalized.includes("/target/release/")) return "release";
  if (normalized.includes("/target/debug/")) return "debug";
  return "unknown";
}

/** Nearest-rank percentile per P2 spec §3.2: ceil(p * N) (1-based). */
function nearestRank(sortedAsc, p) {
  const n = sortedAsc.length;
  if (n === 0) return null;
  const idx = Math.min(n - 1, Math.max(0, Math.ceil(p * n) - 1));
  return sortedAsc[idx];
}

function summarizeLatenciesMs(samplesMs) {
  const n = samplesMs.length;
  if (n === 0) {
    return {
      n: 0,
      p50Ms: null,
      p95Ms: null,
      p99Ms: null,
      maxMs: null,
      lowConfidenceP99: true,
    };
  }
  const sorted = [...samplesMs].sort((a, b) => a - b);
  return {
    n,
    p50Ms: Number(nearestRank(sorted, 0.5).toFixed(3)),
    p95Ms: Number(nearestRank(sorted, 0.95).toFixed(3)),
    p99Ms: Number(nearestRank(sorted, 0.99).toFixed(3)),
    maxMs: Number(sorted[n - 1].toFixed(3)),
    lowConfidenceP99: n < 100,
  };
}

function summarizeSeries(values) {
  const valid = values.filter((v) => typeof v === "number" && Number.isFinite(v));
  if (valid.length === 0) {
    return { n: 0, min: null, median: null, p95: null, max: null };
  }
  const sorted = [...valid].sort((a, b) => a - b);
  return {
    n: sorted.length,
    min: Number(sorted[0].toFixed(3)),
    median: Number(nearestRank(sorted, 0.5).toFixed(3)),
    p95: Number(nearestRank(sorted, 0.95).toFixed(3)),
    max: Number(sorted[sorted.length - 1].toFixed(3)),
  };
}

/** Deterministic PRNG (xorshift32) stream generator for reproducible unique/duplicate payloads. */
function createSeededStream(totalBytes, seedNum) {
  const chunkSize = 64 * 1024;
  let remaining = totalBytes;
  let state = (Number(seedNum) >>> 0) || 0x9e3779b9;
  const hash = crypto.createHash("sha256");

  const stream = new Readable({
    read() {
      if (remaining <= 0) {
        this.push(null);
        return;
      }
      const len = Math.min(chunkSize, remaining);
      const buf = Buffer.allocUnsafe(len);
      let offset = 0;
      while (offset + 4 <= len) {
        state ^= state << 13;
        state ^= state >>> 17;
        state ^= state << 5;
        buf.writeUInt32LE(state >>> 0, offset);
        offset += 4;
      }
      if (offset < len) {
        state ^= state << 13;
        state ^= state >>> 17;
        state ^= state << 5;
        const tail = Buffer.allocUnsafe(4);
        tail.writeUInt32LE(state >>> 0, 0);
        tail.copy(buf, offset, 0, len - offset);
      }
      hash.update(buf);
      remaining -= len;
      this.push(buf);
    },
  });

  return {
    stream,
    getSha256: () => hash.digest("hex"),
  };
}

async function consumeAndHashStream(stream) {
  const hash = crypto.createHash("sha256");
  let bytes = 0;
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buf.length;
    hash.update(buf);
  }
  return { bytes, sha256: hash.digest("hex") };
}

function measureDirBytes(dirPath) {
  if (!fs.existsSync(dirPath)) return 0;
  let total = 0;
  const stack = [dirPath];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      try {
        if (entry.isDirectory()) {
          stack.push(full);
        } else if (entry.isFile()) {
          total += fs.statSync(full).size;
        }
      } catch {
        // Ignore transient files disappearing mid-walk.
      }
    }
  }
  return total;
}

async function sampleDaemonMemory(pid) {
  if (!pid) return null;
  if (process.platform === "win32") {
    try {
      const { stdout } = await execFileAsync(
        "powershell.exe",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `$p = Get-Process -Id ${pid} -ErrorAction SilentlyContinue; if ($p) { "$($p.WorkingSet64),$($p.PrivateMemorySize64),$($p.HandleCount),$($p.Threads.Count)" }`,
        ],
        { encoding: "utf8", timeout: 2500 }
      );
      const out = stdout.trim();
      if (!out) return null;
      const [ws, priv, handles, threads] = out.split(",").map((v) => Number(v));
      if (!Number.isFinite(ws)) return null;
      return {
        metricKind: "windows_working_set_and_private_bytes",
        workingSetBytes: ws,
        privateBytes: Number.isFinite(priv) ? priv : null,
        handles: Number.isFinite(handles) ? handles : null,
        threads: Number.isFinite(threads) ? threads : null,
      };
    } catch {
      return null;
    }
  }

  // Unix: read RSS + FD count from /proc/<pid> on Linux, fallback to `ps` + `lsof` on other Unix.
  if (process.platform === "linux") {
    try {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      const rssMatch = /^VmRSS:\s+(\d+)\s+kB$/m.exec(status);
      const threadsMatch = /^Threads:\s+(\d+)$/m.exec(status);
      let handles = null;
      try {
        handles = fs.readdirSync(`/proc/${pid}/fd`).length;
      } catch {
        handles = null;
      }
      if (rssMatch) {
        return {
          metricKind: "unix_rss_bytes",
          rssBytes: Number(rssMatch[1]) * 1024,
          handles,
          threads: threadsMatch ? Number(threadsMatch[1]) : null,
        };
      }
    } catch {
      // Fallback to ps below.
    }
  }
  try {
    const { stdout } = await execFileAsync("ps", ["-o", "rss=", "-p", String(pid)], {
      encoding: "utf8",
      timeout: 2000,
    });
    const kb = Number(stdout.trim());
    if (Number.isFinite(kb)) {
      let handles = null;
      try {
        const lsofOut = await execFileAsync("lsof", ["-p", String(pid), "-Ff"], {
          encoding: "utf8",
          timeout: 2500,
        });
        const fdCount = lsofOut.stdout
          .split(/\r?\n/)
          .filter((line) => /^f\d+$/.test(line)).length;
        handles = fdCount > 0 ? fdCount : null;
      } catch {
        handles = null;
      }
      return {
        metricKind: "unix_rss_bytes",
        rssBytes: kb * 1024,
        handles,
        threads: null,
      };
    }
  } catch {
    return null;
  }
  return null;
}

function isPidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

/** Classify errors accurately using KernelApiError.code / httpStatus (never nonexistent err.status). */
function classifyClientError(err, runSignal) {
  if (runSignal?.aborted || err?.name === "AbortError") {
    return { category: "cancelled", code: "aborted", httpStatus: null };
  }
  if (err instanceof KernelApiError) {
    if (err.code === "kernel.busy" || err.code === "trust.unavailable") {
      return { category: "rejected", code: err.code, httpStatus: err.httpStatus };
    }
    if (err.code === "protocol.timeout" || err.code === "session.timeout") {
      return { category: "timedOut", code: err.code, httpStatus: err.httpStatus };
    }
    return { category: "otherFailed", code: err.code, httpStatus: err.httpStatus };
  }
  if (err instanceof KernelProtocolError) {
    return {
      category: "otherFailed",
      code: "protocolError",
      httpStatus: err.httpStatus ?? null,
    };
  }
  if (err?.name === "TimeoutError" || err?.code === "ETIMEDOUT") {
    return { category: "timedOut", code: err?.code ?? "TimeoutError", httpStatus: null };
  }
  return {
    category: "otherFailed",
    code: err?.code ?? err?.name ?? "UnknownError",
    httpStatus: null,
  };
}

function recordErrorBucket(buckets, classified) {
  if (classified.category === "rejected") buckets.rejected += 1;
  else if (classified.category === "timedOut") buckets.timedOut += 1;
  else if (classified.category === "cancelled") buckets.cancelled += 1;
  else buckets.otherFailed += 1;

  const key = classified.httpStatus
    ? `${classified.code}(${classified.httpStatus})`
    : String(classified.code);
  buckets.byCode[key] = (buckets.byCode[key] ?? 0) + 1;
}

async function waitForDaemonReady(client, child, stderrRef, runCtx, timeoutMs = 20_000) {
  const start = process.hrtime.bigint();
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  let probes = 0;

  while (Date.now() < deadline) {
    runCtx.checkAborted();
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `ipab-kernel exited early (${child.exitCode ?? child.signalCode}): ${stderrRef.text}`
      );
    }
    const remainingMs = Math.max(1, deadline - Date.now());
    const perProbeMs = Math.min(2000, remainingMs);
    const probeSignal = AbortSignal.any([runCtx.signal, AbortSignal.timeout(perProbeMs)]);
    probes += 1;
    try {
      await client.kernel.ping({ signal: probeSignal });
      runCtx.markProgress();
      const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
      return { elapsedMs: Number(elapsedMs.toFixed(3)), probes };
    } catch (err) {
      if (runCtx.signal.aborted) {
        throw new Error(`Aborted while waiting for daemon readiness: ${runCtx.abortState.reason}`);
      }
      lastError = err;
      const sleepMs = Math.min(25, Math.max(0, deadline - Date.now()));
      if (sleepMs > 0) {
        await new Promise((r) => setTimeout(r, sleepMs));
      }
    }
  }
  throw new Error(
    `Timed out waiting for ipab-kernel readiness after ${timeoutMs}ms (probes=${probes}, lastError=${lastError?.message ?? "unknown"})\nstderr:\n${stderrRef.text}`
  );
}

function waitWithDeadline(promise, timeoutMs) {
  let timer;
  const timeoutPromise = new Promise((resolve) => {
    timer = setTimeout(() => resolve("TIMEOUT"), timeoutMs);
    timer.unref();
  });
  return Promise.race([promise.then(() => "EXITED"), timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function stopDaemon(child) {
  if (!child?.pid) {
    return {
      exitedCleanly: true,
      forceExitTimedOut: false,
      pid: null,
      pidAliveAfterStop: false,
      residualPid: null,
    };
  }

  let forceExitTimedOut = false;
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((resolve) => child.once("exit", () => resolve()));
    try {
      if (process.platform === "win32") {
        child.kill();
      } else {
        child.kill("SIGTERM");
      }
    } catch {
      // ignore if already exited
    }

    const gracefulResult = await waitWithDeadline(exited, 5000);
    if (gracefulResult === "TIMEOUT" && child.exitCode === null && child.signalCode === null) {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      // Bounded final deadline after forced termination — never hang indefinitely.
      const forcedResult = await waitWithDeadline(exited, 5000);
      if (forcedResult === "TIMEOUT") {
        forceExitTimedOut = true;
      }
    }
  }

  // Short settle window to confirm OS reaping.
  await new Promise((r) => setTimeout(r, 100));
  const pidAliveAfterStop = isPidAlive(child.pid);
  return {
    exitedCleanly: !pidAliveAfterStop && !forceExitTimedOut,
    forceExitTimedOut,
    exitCode: child.exitCode,
    signalCode: child.signalCode,
    pid: child.pid,
    pidAliveAfterStop,
    residualPid: pidAliveAfterStop ? child.pid : null,
  };
}

function generateOwnerRootJwk() {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "jwk" });
  return { kty: "OKP", crv: "Ed25519", x: raw.x };
}

async function runControlRound(client, totalRequests, concurrency, inspectRatio, runCtx) {
  let nextIdx = 0;
  let attempted = 0;
  const latenciesMs = [];
  let succeeded = 0;
  let failed = 0;
  const errorBuckets = { rejected: 0, timedOut: 0, cancelled: 0, otherFailed: 0, byCode: {} };
  const roundStart = process.hrtime.bigint();

  async function worker() {
    while (true) {
      if (runCtx.signal.aborted) return;
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= totalRequests) return;
      attempted += 1;
      const isInspect = (idx % 100) < Math.round(inspectRatio * 100);
      const t0 = process.hrtime.bigint();
      try {
        if (isInspect) {
          await client.kernel.inspect({ signal: runCtx.signal });
        } else {
          await client.kernel.ping({ signal: runCtx.signal });
        }
        const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
        latenciesMs.push(elapsedMs);
        succeeded += 1;
        runCtx.markProgress();
      } catch (err) {
        failed += 1;
        recordErrorBucket(errorBuckets, classifyClientError(err, runCtx.signal));
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const roundSec = Number(process.hrtime.bigint() - roundStart) / 1e9;

  return {
    planned: totalRequests,
    attempted,
    succeeded,
    failed,
    rejected: errorBuckets.rejected,
    timedOut: errorBuckets.timedOut,
    cancelled: errorBuckets.cancelled,
    otherFailed: errorBuckets.otherFailed,
    errorByCode: errorBuckets.byCode,
    durationSec: Number(roundSec.toFixed(4)),
    opsPerSec: roundSec > 0 ? Number((succeeded / roundSec).toFixed(2)) : 0,
    latenciesMs,
    latencySummary: summarizeLatenciesMs(latenciesMs),
  };
}

async function runDataRound(client, opts, runCtx) {
  const { sizeBytes, concurrency, mode, seeds, expectedDuplicateCid = null } = opts;
  const uploadLatenciesMs = [];
  const downloadLatenciesMs = [];
  let logicalUploadedBytes = 0;
  let wireUploadedBytes = 0;
  let logicalDownloadedBytes = 0;
  let integrityFailures = 0;
  const integrityEvidence = [];
  let cidMatches = 0;
  const observedCids = [];
  let attempted = 0;
  let succeeded = 0;
  let failed = 0;
  const errorBuckets = { rejected: 0, timedOut: 0, cancelled: 0, otherFailed: 0, byCode: {} };

  const roundStart = process.hrtime.bigint();

  async function worker(workerIdx) {
    if (runCtx.signal.aborted) return;
    attempted += 1;
    const seed = seeds[workerIdx];
    const gen = createSeededStream(sizeBytes, seed);
    const tUp = process.hrtime.bigint();
    let receipt;
    let uploadMs;
    try {
      receipt = await client.uploadFile(gen.stream, { signal: runCtx.signal });
      uploadMs = Number(process.hrtime.bigint() - tUp) / 1e6;
    } catch (err) {
      failed += 1;
      recordErrorBucket(errorBuckets, classifyClientError(err, runCtx.signal));
      return;
    }

    const expectedSha = gen.getSha256();
    // Issue 3: Validate upload receipt & duplicate CID consistency BEFORE recording upload latency/bytes.
    if (!receipt || typeof receipt.cid !== "string" || receipt.cid.length === 0) {
      integrityFailures += 1;
      failed += 1;
      integrityEvidence.push({
        kind: "invalid_upload_receipt",
        mode,
        sizeBytes,
        workerIdx,
        receipt,
      });
      runCtx.triggerAbort("DATA_INTEGRITY_MISMATCH", "Upload returned invalid or empty CID receipt");
      return;
    }
    if (mode === "duplicate" && expectedDuplicateCid !== null) {
      if (receipt.cid === expectedDuplicateCid) {
        cidMatches += 1;
      } else {
        integrityFailures += 1;
        failed += 1;
        integrityEvidence.push({
          kind: "duplicate_cid_mismatch",
          mode,
          sizeBytes,
          workerIdx,
          expectedCid: expectedDuplicateCid,
          actualCid: receipt.cid,
        });
        runCtx.triggerAbort(
          "DATA_INTEGRITY_MISMATCH",
          `Duplicate CID mismatch: expected ${expectedDuplicateCid}, got ${receipt.cid}`
        );
        return;
      }
    }

    uploadLatenciesMs.push(uploadMs);
    logicalUploadedBytes += sizeBytes;
    wireUploadedBytes += sizeBytes;
    observedCids.push(receipt.cid);
    runCtx.markProgress();

    if (runCtx.signal.aborted) return;

    const tDown = process.hrtime.bigint();
    try {
      const dl = await client.downloadFile({
        target: { root: receipt.cid, path: "/" },
        signal: runCtx.signal,
      });
      const { bytes, sha256 } = await consumeAndHashStream(dl.stream);
      const downloadMs = Number(process.hrtime.bigint() - tDown) / 1e6;

      // Issue 3: verify length & SHA-256 BEFORE counting as successful latency/bytes.
      if (bytes !== sizeBytes || sha256 !== expectedSha) {
        integrityFailures += 1;
        failed += 1;
        const ev = {
          kind: "download_hash_or_length_mismatch",
          mode,
          sizeBytes,
          workerIdx,
          cid: receipt.cid,
          expectedBytes: sizeBytes,
          actualBytes: bytes,
          expectedSha256: expectedSha,
          actualSha256: sha256,
        };
        integrityEvidence.push(ev);
        runCtx.triggerAbort(
          "DATA_INTEGRITY_MISMATCH",
          `Download integrity failure for ${receipt.cid}: bytes=${bytes}/${sizeBytes}, shaMatch=${sha256 === expectedSha}`
        );
        return;
      }

      downloadLatenciesMs.push(downloadMs);
      logicalDownloadedBytes += bytes;
      succeeded += 1;
      runCtx.markProgress();
    } catch (err) {
      failed += 1;
      recordErrorBucket(errorBuckets, classifyClientError(err, runCtx.signal));
    }
  }

  await Promise.all(Array.from({ length: concurrency }, (_, i) => worker(i)));
  const roundSec = Number(process.hrtime.bigint() - roundStart) / 1e9;
  const totalLogicalBytes = logicalUploadedBytes + logicalDownloadedBytes;

  return {
    mode,
    sizeBytes,
    concurrency,
    planned: concurrency,
    attempted,
    succeeded,
    failed,
    rejected: errorBuckets.rejected,
    timedOut: errorBuckets.timedOut,
    cancelled: errorBuckets.cancelled,
    otherFailed: errorBuckets.otherFailed,
    errorByCode: errorBuckets.byCode,
    integrityFailures,
    integrityEvidence,
    observedCids,
    cidMatches,
    durationSec: Number(roundSec.toFixed(4)),
    logicalBytesPerSec: roundSec > 0 ? Number((totalLogicalBytes / roundSec).toFixed(2)) : 0,
    wireUploadBytesPerSec: roundSec > 0 ? Number((wireUploadedBytes / roundSec).toFixed(2)) : 0,
    uploadLatenciesMs,
    downloadLatenciesMs,
    uploadLatencySummary: summarizeLatenciesMs(uploadLatenciesMs),
    downloadLatencySummary: summarizeLatenciesMs(downloadLatenciesMs),
  };
}

async function runSsePropagationCheck(client, commitsCount, runCtx) {
  const localAbort = new AbortController();
  const combinedSignal = AbortSignal.any([runCtx.signal, localAbort.signal]);
  const commitTimestamps = new Map();
  const receivedTimestamps = new Map();
  let receivedHeadChanged = 0;

  const stream = client.subscribeEvents({
    topics: ["content.headChanged"],
    sessions: ["*"],
    signal: combinedSignal,
  });

  let readerError = null;
  const readerPromise = (async () => {
    try {
      for await (const ev of stream) {
        if (ev.event === "content.headChanged") {
          const headCid = ev.data?.headCid;
          const tRecv = process.hrtime.bigint();
          if (headCid && !receivedTimestamps.has(headCid)) {
            receivedTimestamps.set(headCid, tRecv);
          }
          receivedHeadChanged += 1;
          runCtx.markProgress();
          if (receivedHeadChanged >= commitsCount) {
            localAbort.abort();
            break;
          }
        }
      }
    } catch (err) {
      if (!combinedSignal.aborted) {
        readerError = err;
      }
    }
  })();

  // Small settle delay to ensure SSE subscription is registered before first commit.
  await new Promise((r) => setTimeout(r, 150));

  let info = await client.kernel.inspect({ signal: runCtx.signal });
  let currentHead = info.headCid;
  let committed = 0;
  for (let i = 0; i < commitsCount; i += 1) {
    if (runCtx.signal.aborted) break;
    const payload = Buffer.from(`p2-sse-event-${i}-${Date.now()}`, "utf8");
    const rec = await client.uploadFile(payload, { signal: runCtx.signal });
    const tCommit = process.hrtime.bigint();
    const res = await client.content.commit(
      {
        expectedHead: currentHead,
        changes: [
          {
            kind: "bind",
            path: `/p2-sse/item-${i}.txt`,
            cid: rec.cid,
            expect: { kind: "absent" },
          },
        ],
      },
      { signal: runCtx.signal }
    );
    commitTimestamps.set(res.headCid, tCommit);
    currentHead = res.headCid;
    committed += 1;
    runCtx.markProgress();
  }

  const deadlineTimer = setTimeout(() => localAbort.abort(), 10_000);
  deadlineTimer.unref();
  await readerPromise;
  clearTimeout(deadlineTimer);
  if (readerError && !runCtx.signal.aborted) {
    throw readerError;
  }

  const propagationLatenciesMs = [];
  for (const [headCid, tCommit] of commitTimestamps.entries()) {
    const tRecv = receivedTimestamps.get(headCid);
    if (tRecv !== undefined) {
      propagationLatenciesMs.push(Math.max(0, Number(tRecv - tCommit) / 1e6));
    }
  }

  return {
    planned: commitsCount,
    committed,
    receivedHeadChanged,
    allDelivered: committed === commitsCount && receivedHeadChanged >= committed,
    propagationLatency: summarizeLatenciesMs(propagationLatenciesMs),
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    return;
  }

  const profile = PROFILES[args.profile];
  const reportId = `p2-${profile.name}-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  const kernelBin = resolveBinary(args.kernelBin);

  const workBase = args.workDir
    ? path.resolve(args.workDir)
    : path.join(REPO_ROOT, ".p2-baseline-work");
  const runDir = path.join(workBase, `run-${process.pid}-${Date.now()}`);
  const stateDir = path.join(runDir, "state");
  const trustRootPath = path.join(runDir, "root-jwk.json");

  let daemon = null;
  let stoppingDaemon = false;
  let samplerTimer = null;
  let watchdogTimer = null;
  const stderrRef = { text: "" };
  const resourceSamples = [];
  const integrityEvidenceAll = [];
  const cleanupErrors = [];
  let peakDiskBytes = 0;
  let startDiskBytes = 0;
  let endDiskBytes = 0;
  let minObservedFreeDiskBytes = null;

  const wallStart = process.hrtime.bigint();
  let lastProgressNs = wallStart;
  let currentPhase = "init";
  const runController = new AbortController();
  const abortState = {
    aborted: false,
    code: null,
    reason: null,
    phase: null,
    atSec: null,
    signalName: null,
  };

  const triggerAbort = (code, reason, signalName = null) => {
    if (abortState.aborted) return;
    abortState.aborted = true;
    abortState.code = code;
    abortState.reason = reason;
    abortState.phase = currentPhase;
    abortState.atSec = Number((Number(process.hrtime.bigint() - wallStart) / 1e9).toFixed(3));
    abortState.signalName = signalName;
    console.error(`[p2-baseline] ABORT (${code}) during ${currentPhase}: ${reason}`);
    runController.abort(new Error(reason));
  };

  const runCtx = {
    signal: runController.signal,
    abortState,
    markProgress: () => {
      lastProgressNs = process.hrtime.bigint();
    },
    triggerAbort,
    checkAborted: () => {
      if (abortState.aborted) {
        throw new Error(`Run aborted (${abortState.code}): ${abortState.reason}`);
      }
    },
  };

  const measureFreeDiskBytes = (targetPath) => {
    try {
      const st = fs.statfsSync(targetPath);
      const avail = Number(st.bavail) * Number(st.bsize);
      return Number.isFinite(avail) ? avail : null;
    } catch {
      return null;
    }
  };

  const enforceRuntimeBudgets = (metrics = {}) => {
    const {
      diskBytes = null,
      freeDiskBytes = null,
      combinedMemBytes = null,
      daemonHandles = null,
      daemonThreads = null,
    } = metrics;
    const now = process.hrtime.bigint();
    const wallSec = Number(now - wallStart) / 1e9;
    const idleSec = Number(now - lastProgressNs) / 1e9;
    const b = profile.safetyBudget;

    if (wallSec >= b.maxWallClockSec) {
      triggerAbort(
        "BUDGET_WALL_CLOCK",
        `Wall-clock elapsed ${wallSec.toFixed(1)}s reached safety stop-line ${b.maxWallClockSec}s`
      );
      return;
    }
    if (idleSec >= b.noProgressTimeoutSec) {
      triggerAbort(
        "WATCHDOG_NO_PROGRESS",
        `No progress observed for ${idleSec.toFixed(1)}s (stop-line ${b.noProgressTimeoutSec}s)`
      );
      return;
    }
    if (typeof diskBytes === "number" && diskBytes > b.maxDiskBytes) {
      triggerAbort(
        "BUDGET_DISK",
        `stateDir size ${diskBytes} bytes exceeded safety stop-line ${b.maxDiskBytes} bytes`
      );
      return;
    }
    if (typeof freeDiskBytes === "number" && freeDiskBytes < b.minFreeDiskBytes) {
      triggerAbort(
        "BUDGET_MIN_FREE_DISK",
        `Available disk space ${freeDiskBytes} bytes dropped below safety stop-line ${b.minFreeDiskBytes} bytes`
      );
      return;
    }
    if (typeof combinedMemBytes === "number" && combinedMemBytes > b.maxCombinedMemoryBytes) {
      triggerAbort(
        "BUDGET_MEMORY",
        `Combined client+daemon memory ${combinedMemBytes} bytes exceeded safety stop-line ${b.maxCombinedMemoryBytes} bytes`
      );
      return;
    }
    if (typeof daemonHandles === "number" && daemonHandles > b.maxDaemonHandles) {
      triggerAbort(
        "BUDGET_HANDLES",
        `Daemon handle count ${daemonHandles} exceeded safety stop-line ${b.maxDaemonHandles}`
      );
      return;
    }
    if (typeof daemonThreads === "number" && daemonThreads > b.maxDaemonThreads) {
      triggerAbort(
        "BUDGET_THREADS",
        `Daemon thread count ${daemonThreads} exceeded safety stop-line ${b.maxDaemonThreads}`
      );
    }
  };

  // Issue 2: Signals converge into unified async abort + cleanup (never direct process.exit).
  const onSigInt = () => triggerAbort("SIGNAL", "Received SIGINT", "SIGINT");
  const onSigTerm = () => triggerAbort("SIGNAL", "Received SIGTERM", "SIGTERM");
  process.on("SIGINT", onSigInt);
  process.on("SIGTERM", onSigTerm);

  let exitStopResult = null;
  let preservedStateDir = null;
  let manualCleanupHint = null;
  let cleanupPromise = null;
  const ensureCleanup = () => {
    if (!cleanupPromise) {
      cleanupPromise = (async () => {
        process.off("SIGINT", onSigInt);
        process.off("SIGTERM", onSigTerm);
        if (samplerTimer) {
          clearInterval(samplerTimer);
          samplerTimer = null;
        }
        if (watchdogTimer) {
          clearInterval(watchdogTimer);
          watchdogTimer = null;
        }
        stoppingDaemon = true;
        let stopSucceeded = false;
        try {
          exitStopResult = await stopDaemon(daemon);
          stopSucceeded = true;
        } catch (err) {
          cleanupErrors.push(`stopDaemon failed: ${err instanceof Error ? err.message : String(err)}`);
        }
        try {
          if (fs.existsSync(stateDir)) {
            endDiskBytes = measureDirBytes(stateDir);
            if (endDiskBytes > peakDiskBytes) peakDiskBytes = endDiskBytes;
          }
        } catch (err) {
          cleanupErrors.push(
            `final disk measurement failed: ${err instanceof Error ? err.message : String(err)}`
          );
        }

        const daemonConfirmedExited =
          stopSucceeded &&
          exitStopResult !== null &&
          !exitStopResult.forceExitTimedOut &&
          !exitStopResult.pidAliveAfterStop;

        if (!daemonConfirmedExited) {
          preservedStateDir = runDir;
          const residualPid = exitStopResult?.residualPid ?? daemon?.pid ?? null;
          manualCleanupHint = `Daemon process (pid=${residualPid ?? "unknown"}) was not confirmed exited; preserved ${runDir} for inspection. Terminate PID manually before removing this directory.`;
          cleanupErrors.push(manualCleanupHint);
          return;
        }

        if (fs.existsSync(trustRootPath)) {
          try {
            fs.chmodSync(trustRootPath, 0o600);
          } catch (err) {
            cleanupErrors.push(
              `chmod trustRootPath failed: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        }
        if (fs.existsSync(runDir)) {
          try {
            fs.rmSync(runDir, { recursive: true, force: true });
          } catch (err) {
            cleanupErrors.push(
              `rmSync(${runDir}) failed: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        }
        if (!args.workDir && fs.existsSync(workBase)) {
          try {
            if (fs.readdirSync(workBase).length === 0) {
              fs.rmdirSync(workBase);
            }
          } catch (err) {
            cleanupErrors.push(
              `rmdirSync(${workBase}) failed: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        }
      })();
    }
    return cleanupPromise;
  };

  let kernelInfo = null;
  let readyMetrics = null;
  const controlResults = [];
  const dataResults = [];
  let sseResult = null;
  let unexpectedError = null;

  try {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(trustRootPath, JSON.stringify(generateOwnerRootJwk()), "utf8");
    fs.chmodSync(trustRootPath, 0o400);

    daemon = spawnKernel(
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
        binaryPath: kernelBin,
        stdio: ["ignore", "ignore", "pipe"],
        env: { ...process.env, RUST_LOG: "warn" },
      }
    );
    daemon.on("error", (err) => {
      triggerAbort("DAEMON_PROCESS_ERROR", `Daemon process error: ${err.message}`);
    });
    daemon.on("exit", (code, sig) => {
      if (!stoppingDaemon) {
        triggerAbort(
          "DAEMON_UNEXPECTED_EXIT",
          `Daemon exited unexpectedly (code=${code}, signal=${sig})`
        );
      }
    });
    daemon.stderr?.on("data", (chunk) => {
      stderrRef.text += chunk.toString("utf8");
    });

    watchdogTimer = setInterval(() => enforceRuntimeBudgets(), 1000);
    watchdogTimer.unref();

    // Pre-flight free disk space check before starting workload.
    const initialFreeDisk = measureFreeDiskBytes(stateDir);
    if (initialFreeDisk === null) {
      triggerAbort(
        "RESOURCE_MONITOR_UNAVAILABLE",
        `Failed to query free disk space via fs.statfsSync(${stateDir})`
      );
      runCtx.checkAborted();
    }
    minObservedFreeDiskBytes = initialFreeDisk;
    enforceRuntimeBudgets({ freeDiskBytes: initialFreeDisk });
    runCtx.checkAborted();

    const client = new KernelClient({ stateDir });
    console.error(`[p2-baseline] waiting for daemon readiness (pid=${daemon.pid})...`);
    readyMetrics = await waitForDaemonReady(client, daemon, stderrRef, runCtx, 20_000);
    console.error(
      `[p2-baseline] daemon ready in ${readyMetrics.elapsedMs}ms (${readyMetrics.probes} probes)`
    );
    kernelInfo = await client.kernel.inspect({ signal: runCtx.signal });
    runCtx.markProgress();

    startDiskBytes = measureDirBytes(stateDir);
    peakDiskBytes = startDiskBytes;

    let samplingInFlight = false;
    const takeSample = async (phase) => {
      if (samplingInFlight || stoppingDaemon || abortState.aborted) return;
      samplingInFlight = true;
      try {
        const clientMem = process.memoryUsage();
        const daemonMem = await sampleDaemonMemory(daemon?.pid);
        const diskBytes = measureDirBytes(stateDir);
        const freeDiskBytes = measureFreeDiskBytes(stateDir);
        if (diskBytes > peakDiskBytes) peakDiskBytes = diskBytes;
        if (
          typeof freeDiskBytes === "number" &&
          (minObservedFreeDiskBytes === null || freeDiskBytes < minObservedFreeDiskBytes)
        ) {
          minObservedFreeDiskBytes = freeDiskBytes;
        }

        const daemonPrimary =
          process.platform === "win32" ? daemonMem?.workingSetBytes : daemonMem?.rssBytes;
        const handlesUnavailableInStandard =
          profile.name === "standard" &&
          (typeof daemonMem?.handles !== "number" || !Number.isFinite(daemonMem.handles));

        // Fail-closed: if daemon memory, free-disk, or (in standard) handle/FD monitoring fails while active, abort immediately.
        if (
          !stoppingDaemon &&
          !abortState.aborted &&
          (typeof daemonPrimary !== "number" ||
            !Number.isFinite(daemonPrimary) ||
            daemonPrimary <= 0 ||
            freeDiskBytes === null ||
            handlesUnavailableInStandard)
        ) {
          triggerAbort(
            "RESOURCE_MONITOR_UNAVAILABLE",
            `Critical resource sampling failed (daemonPrimary=${daemonPrimary}, freeDiskBytes=${freeDiskBytes}, handles=${daemonMem?.handles}); fail-closed`
          );
          return;
        }

        const combinedMem = clientMem.rss + daemonPrimary;
        resourceSamples.push({
          tSec: Number((Number(process.hrtime.bigint() - wallStart) / 1e9).toFixed(3)),
          phase,
          clientRssBytes: clientMem.rss,
          clientHeapUsedBytes: clientMem.heapUsed,
          daemon: daemonMem,
          combinedMemoryBytes: combinedMem,
          stateDirBytes: diskBytes,
          freeDiskBytes,
        });
        enforceRuntimeBudgets({
          diskBytes,
          freeDiskBytes,
          combinedMemBytes: combinedMem,
          daemonHandles: daemonMem?.handles ?? null,
          daemonThreads: daemonMem?.threads ?? null,
        });
      } finally {
        samplingInFlight = false;
      }
    };

    await takeSample(currentPhase);
    samplerTimer = setInterval(() => {
      void takeSample(currentPhase);
    }, profile.samplingIntervalMs);
    samplerTimer.unref();

    // P2-BAS-01: Control plane throughput & tail latency
    currentPhase = "P2-BAS-01-control";
    for (const concurrency of profile.control.concurrencies) {
      if (abortState.aborted) break;
      console.error(`[p2-baseline] ${currentPhase} c=${concurrency} starting...`);
      for (let w = 0; w < profile.control.warmupRounds; w += 1) {
        if (abortState.aborted) break;
        await runControlRound(
          client,
          Math.min(profile.control.requestsPerRound, 500),
          concurrency,
          profile.control.inspectRatio,
          runCtx
        );
      }
      const rounds = [];
      const mergedLatenciesMs = [];
      for (let r = 0; r < profile.control.measuredRounds; r += 1) {
        if (abortState.aborted) break;
        const res = await runControlRound(
          client,
          profile.control.requestsPerRound,
          concurrency,
          profile.control.inspectRatio,
          runCtx
        );
        mergedLatenciesMs.push(...res.latenciesMs);
        rounds.push({
          round: r + 1,
          planned: res.planned,
          attempted: res.attempted,
          succeeded: res.succeeded,
          failed: res.failed,
          rejected: res.rejected,
          timedOut: res.timedOut,
          cancelled: res.cancelled,
          otherFailed: res.otherFailed,
          errorByCode: res.errorByCode,
          durationSec: res.durationSec,
          opsPerSec: res.opsPerSec,
          latency: res.latencySummary,
        });
      }
      controlResults.push({
        concurrency,
        requestsPerRound: profile.control.requestsPerRound,
        inspectRatio: profile.control.inspectRatio,
        rounds,
        crossRoundOpsPerSec: summarizeSeries(rounds.map((r) => r.opsPerSec)),
        mergedRequestWeightedLatency: summarizeLatenciesMs(mergedLatenciesMs),
      });
      await takeSample(currentPhase);
    }

    // P2-BAS-02: Data plane streaming upload/download (unique & true-duplicate separated)
    currentPhase = "P2-BAS-02-data";
    let uniqueSeedCounter = profile.seed >>> 0;
    const nextUniqueSeeds = (count) =>
      Array.from({ length: count }, () => {
        uniqueSeedCounter = (uniqueSeedCounter + 0x9e3779b1) >>> 0;
        return uniqueSeedCounter || 1;
      });

    for (const sizeBytes of profile.data.sizesBytes) {
      if (abortState.aborted) break;

      // Issue 4: Fixed deterministic content & pre-seeded CID for duplicate mode.
      const fixedDuplicateSeed = ((profile.seed ^ sizeBytes) >>> 0) || 1;
      let expectedDuplicateCid = null;

      for (const concurrency of profile.data.concurrencies) {
        if (abortState.aborted) break;
        for (const mode of ["unique", "duplicate"]) {
          if (abortState.aborted) break;
          console.error(
            `[p2-baseline] ${currentPhase} size=${sizeBytes} c=${concurrency} mode=${mode} starting...`
          );

          // Pre-seed fixed duplicate content once per size so measured duplicate rounds truly hit existing blocks.
          if (mode === "duplicate" && expectedDuplicateCid === null) {
            const seedRes = await runDataRound(
              client,
              {
                sizeBytes,
                concurrency: 1,
                mode: "duplicate",
                seeds: [fixedDuplicateSeed],
                expectedDuplicateCid: null,
              },
              runCtx
            );
            integrityEvidenceAll.push(...seedRes.integrityEvidence);
            if (seedRes.integrityFailures > 0 || seedRes.observedCids.length === 0) {
              triggerAbort(
                "DATA_INTEGRITY_MISMATCH",
                `Duplicate pre-seed failed for size=${sizeBytes}`
              );
              break;
            }
            expectedDuplicateCid = seedRes.observedCids[0];
          }

          for (let w = 0; w < profile.data.warmupRounds; w += 1) {
            if (abortState.aborted) break;
            const warmupSeeds =
              mode === "duplicate"
                ? Array.from({ length: concurrency }, () => fixedDuplicateSeed)
                : nextUniqueSeeds(concurrency);
            const wRes = await runDataRound(
              client,
              {
                sizeBytes,
                concurrency,
                mode,
                seeds: warmupSeeds,
                expectedDuplicateCid: mode === "duplicate" ? expectedDuplicateCid : null,
              },
              runCtx
            );
            integrityEvidenceAll.push(...wRes.integrityEvidence);
          }

          const diskBeforeMeasured = measureDirBytes(stateDir);
          const rounds = [];
          const mergedUploadMs = [];
          const mergedDownloadMs = [];
          let totalUploadsInMeasured = 0;
          let totalCidMatchesInMeasured = 0;

          for (let r = 0; r < profile.data.measuredRounds; r += 1) {
            if (abortState.aborted) break;
            const roundSeeds =
              mode === "duplicate"
                ? Array.from({ length: concurrency }, () => fixedDuplicateSeed)
                : nextUniqueSeeds(concurrency);
            const res = await runDataRound(
              client,
              {
                sizeBytes,
                concurrency,
                mode,
                seeds: roundSeeds,
                expectedDuplicateCid: mode === "duplicate" ? expectedDuplicateCid : null,
              },
              runCtx
            );
            integrityEvidenceAll.push(...res.integrityEvidence);
            mergedUploadMs.push(...res.uploadLatenciesMs);
            mergedDownloadMs.push(...res.downloadLatenciesMs);
            totalUploadsInMeasured += res.observedCids.length;
            totalCidMatchesInMeasured += res.cidMatches;
            rounds.push({
              round: r + 1,
              planned: res.planned,
              attempted: res.attempted,
              succeeded: res.succeeded,
              failed: res.failed,
              rejected: res.rejected,
              timedOut: res.timedOut,
              cancelled: res.cancelled,
              otherFailed: res.otherFailed,
              errorByCode: res.errorByCode,
              integrityFailures: res.integrityFailures,
              durationSec: res.durationSec,
              logicalBytesPerSec: res.logicalBytesPerSec,
              wireUploadBytesPerSec: res.wireUploadBytesPerSec,
              uploadLatency: res.uploadLatencySummary,
              downloadLatency: res.downloadLatencySummary,
            });
          }

          const diskAfterMeasured = measureDirBytes(stateDir);
          dataResults.push({
            sizeBytes,
            concurrency,
            mode,
            dedupVerification:
              mode === "duplicate"
                ? {
                    fixedSeed: fixedDuplicateSeed,
                    expectedCid: expectedDuplicateCid,
                    uploadsChecked: totalUploadsInMeasured,
                    cidMatches: totalCidMatchesInMeasured,
                    cidConsistencyVerified:
                      totalUploadsInMeasured > 0 &&
                      totalCidMatchesInMeasured === totalUploadsInMeasured,
                    observedDuplicateRatio:
                      totalUploadsInMeasured > 0
                        ? Number((totalCidMatchesInMeasured / totalUploadsInMeasured).toFixed(4))
                        : null,
                    stateDirDeltaBytesDuringMeasured: diskAfterMeasured - diskBeforeMeasured,
                  }
                : {
                    observedDuplicateRatio: 0,
                    stateDirDeltaBytesDuringMeasured: diskAfterMeasured - diskBeforeMeasured,
                  },
            rounds,
            crossRoundLogicalBytesPerSec: summarizeSeries(rounds.map((r) => r.logicalBytesPerSec)),
            mergedUploadLatency: summarizeLatenciesMs(mergedUploadMs),
            mergedDownloadLatency: summarizeLatenciesMs(mergedDownloadMs),
          });
          await takeSample(currentPhase);
        }
      }
    }

    // P2-BAS-03: SSE event propagation under healthy subscriber
    if (!abortState.aborted) {
      currentPhase = "P2-BAS-03-sse";
      console.error(`[p2-baseline] ${currentPhase} commits=${profile.sse.commits} starting...`);
      sseResult = await runSsePropagationCheck(client, profile.sse.commits, runCtx);
      console.error(`[p2-baseline] ${currentPhase} done`);
      await takeSample("final");
    }

    endDiskBytes = measureDirBytes(stateDir);
    if (endDiskBytes > peakDiskBytes) peakDiskBytes = endDiskBytes;
  } catch (err) {
    if (!abortState.aborted) {
      unexpectedError = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    }
  } finally {
    await ensureCleanup();
  }

  const cleanupVerified = !fs.existsSync(runDir) && cleanupErrors.length === 0;
  const noOrphanDaemon = exitStopResult
    ? exitStopResult.exitedCleanly && !exitStopResult.pidAliveAfterStop
    : true;
  const totalWallSec = Number((Number(process.hrtime.bigint() - wallStart) / 1e9).toFixed(3));

  const clientRssSeries = resourceSamples.map((s) => s.clientRssBytes);
  const daemonMemPrimarySeries = resourceSamples.map((s) =>
    process.platform === "win32" ? s.daemon?.workingSetBytes : s.daemon?.rssBytes
  );
  const daemonPrivateSeries = resourceSamples.map((s) => s.daemon?.privateBytes);

  const totalControlFailures = controlResults.reduce(
    (acc, c) => acc + c.rounds.reduce((s, r) => s + r.failed, 0),
    0
  );
  const totalDataFailures = dataResults.reduce(
    (acc, d) => acc + d.rounds.reduce((s, r) => s + r.failed + r.integrityFailures, 0),
    0
  );
  const duplicateEntries = dataResults.filter((d) => d.mode === "duplicate");
  const allDuplicateCidsConsistent =
    duplicateEntries.length > 0 &&
    duplicateEntries.every((d) => d.dedupVerification?.cidConsistencyVerified === true);

  const behavioralChecks = {
    zeroUnexpectedScriptErrors: unexpectedError === null,
    notAborted: !abortState.aborted,
    controlZeroFailures: totalControlFailures === 0,
    dataByteAndHashIntegrity: totalDataFailures === 0 && integrityEvidenceAll.length === 0,
    duplicateCidConsistencyVerified: allDuplicateCidsConsistent,
    sseAllCommittedEventsDelivered: sseResult ? sseResult.allDelivered : false,
    daemonCleanShutdownNoOrphan: noOrphanDaemon,
    tempStateDirCleanedUp: cleanupVerified,
  };
  const allBehavioralPassed = Object.values(behavioralChecks).every(Boolean);

  // Issue 5: Strict separation between script self-check and formal P2 baseline case status.
  const isSmoke = profile.name === "smoke";
  const scriptSelfCheckStatus = abortState.aborted
    ? "ABORTED"
    : allBehavioralPassed
      ? "PASS"
      : "FAIL";
  const formalBaselineVerdict = isSmoke
    ? "NOT APPLICABLE (smoke profile is a script self-check only; never certifies any P2 baseline item)"
    : abortState.aborted
      ? "ABORTED (partial observations preserved; cannot count as completed baseline run)"
      : allBehavioralPassed
        ? "PARTIAL_BASELINE_MEASURED (no product SLO defined; see uncovered sub-branches per case)"
        : "FAIL (behavioral exit check failed)";

  const buildCaseStatus = (id, coveredDesc, uncoveredDesc, executedOk, hasSamples) => {
    if (isSmoke) {
      return {
        status: abortState.aborted ? "ABORTED" : "NOT RUN (smoke self-check only)",
        coveredSubScenarios: hasSamples ? `smoke probe only: ${coveredDesc}` : "none",
        uncoveredSubScenarios: `all formal L1–L4 baseline requirements; ${uncoveredDesc}`,
      };
    }
    if (abortState.aborted) {
      return {
        status: hasSamples ? "ABORTED" : "NOT RUN",
        coveredSubScenarios: hasSamples ? coveredDesc : "none",
        uncoveredSubScenarios: uncoveredDesc,
      };
    }
    if (!executedOk) {
      return {
        status: "FAIL",
        coveredSubScenarios: coveredDesc,
        uncoveredSubScenarios: uncoveredDesc,
      };
    }
    return {
      status: "PARTIAL",
      coveredSubScenarios: coveredDesc,
      uncoveredSubScenarios: uncoveredDesc,
    };
  };

  const report = {
    "P2-RPT-01_identity_and_environment": {
      reportId,
      timestamp: new Date().toISOString(),
      profile: profile.name,
      tierLabel: profile.tierLabel,
      gitCommit: runCmdQuiet("git", ["rev-parse", "HEAD"]),
      kernelBinaryBuildType: inferBuildType(kernelBin),
      kernelAbiVersion: kernelInfo?.abiVersion ?? "NOT MEASURED",
      kernelImplementation: kernelInfo?.implementation ?? "NOT MEASURED",
      cpuModel: os.cpus()[0]?.model ?? "NOT MEASURED",
      cpuCores: os.cpus().length,
      totalMemoryBytes: os.totalmem(),
      freeMemoryBytesAtEnd: os.freemem(),
      osPlatform: os.platform(),
      osRelease: os.release(),
      osArch: os.arch(),
      rustVersion: runCmdQuiet("rustc", ["--version"]),
      nodeVersion: process.version,
      npmVersion: getNpmVersion(),
      ipcTransport: process.platform === "win32" ? "Windows Named Pipe" : "POSIX UDS",
      stateIsolation: "isolated per-run stateDir; OS page cache state: unknown (new state)",
      startupReadiness: readyMetrics ?? "NOT MEASURED",
    },
    "P2-RPT-02_workload_and_budget": {
      profile: profile.name,
      budgetApproval:
        args.budgetApproved ??
        "SMOKE_DEFAULT_LIGHTWEIGHT (self-check only; not a formal L1-L4 budget sign-off)",
      seed: profile.seed,
      control: profile.control,
      data: profile.data,
      sse: profile.sse,
      samplingIntervalMs: profile.samplingIntervalMs,
      safetyStopLinesEnforcedAtRuntimeNotSlo: profile.safetyBudget,
    },
    "P2-RPT-03_throughput_and_tail_latency": {
      percentileDefinition:
        "nearest-rank ceil(p * N) over monotonic hrtime samples; merged percentiles are request-weighted over full raw samples; failed/unverified samples excluded from success percentiles",
      controlPlane: controlResults,
      dataPlane: dataResults,
      sseEventPropagation: sseResult ?? "NOT MEASURED",
    },
    "P2-RPT-04_memory_and_resource_curves": {
      platformMetricNote:
        process.platform === "win32"
          ? "Windows Working Set & Private Bytes (NOT directly comparable to Unix RSS without qualification)"
          : "Unix RSS bytes",
      samplingIntervalMs: profile.samplingIntervalMs,
      samplingGapCaveat: "Transient spikes shorter than samplingIntervalMs may not be captured",
      sampleCount: resourceSamples.length,
      clientRssBytes: summarizeSeries(clientRssSeries),
      daemonPrimaryMemoryBytes: summarizeSeries(daemonMemPrimarySeries),
      daemonPrivateBytes:
        process.platform === "win32" ? summarizeSeries(daemonPrivateSeries) : "NOT MEASURED (Unix)",
      samples: resourceSamples,
    },
    "P2-RPT-05_disk_and_gc": {
      stateDirStartBytes: startDiskBytes,
      stateDirPeakBytes: peakDiskBytes,
      stateDirEndBytes: endDiskBytes,
      netGrowthBytes: endDiskBytes - startDiskBytes,
      minObservedFreeDiskBytes,
      forcedGcReclaimOverlap:
        "NOT MEASURED (BLOCKED: ABI 1.0 has no forced-GC route; real >=1h retention expiry requires dedicated L3/GC window)",
    },
    "P2-RPT-06_long_duration_stability": {
      status: "NOT RUN",
      reason:
        "L3 24h stability requires dedicated approved 24h window & budget (3x24h + 10min quiet windows)",
    },
    "P2-RPT-07_results_and_honest_scope": {
      sloVerdict: "NO SLO DEFINED — baseline measurement only (zero hardcoded performance thresholds)",
      totalWallClockSec: totalWallSec,
      scriptSelfCheckStatus,
      formalBaselineVerdict,
      stopReason: abortState.aborted ? abortState : null,
      unexpectedError,
      cleanupErrors,
      preservedStateDir,
      manualCleanupHint,
      residualPid: exitStopResult?.residualPid ?? null,
      integrityEvidence: integrityEvidenceAll,
      behavioralExitChecks: behavioralChecks,
      caseStatuses: {
        "P2-BAS-01": buildCaseStatus(
          "P2-BAS-01",
          "idle-load ping/inspect at configured concurrencies",
          "mixed control+data load, L2 concurrency, saturation/explicit admission rejection under budget exhaustion",
          totalControlFailures === 0 && !unexpectedError,
          controlResults.length > 0
        ),
        "P2-BAS-02": buildCaseStatus(
          "P2-BAS-02",
          "file upload/download with SHA-256 integrity and unique vs pre-seeded duplicate CID verification",
          "CARv1 streaming, rate-limited streams, HTTP Range 206, mid-stream cancellation, L2 (256 MiB/1 GiB), L4 (10 GiB)",
          totalDataFailures === 0 && allDuplicateCidsConsistent && !unexpectedError,
          dataResults.length > 0
        ),
        "P2-BAS-03": buildCaseStatus(
          "P2-BAS-03",
          "single healthy SSE content.headChanged subscriber delivery & propagation latency",
          "slow-subscriber eviction (256 KiB pending-write bound), multi-subscriber isolation, session/trust mixed admission saturation",
          Boolean(sseResult?.allDelivered) && !unexpectedError,
          sseResult !== null
        ),
        "P2-BAS-04": {
          status: abortState.aborted
            ? "ABORTED"
            : isSmoke
              ? "NOT RUN (smoke self-check only)"
              : "PARTIAL",
          coveredSubScenarios: "stateDir byte growth across unique/duplicate writes",
          uncoveredSubScenarios:
            "root-swap, upload-cancel, >=1h retention expiry GC curve, forced-GC overlap (BLOCKED: no forced-GC route in ABI 1.0)",
        },
        "P2-BAS-05": { status: "NOT RUN", reason: "L3 24h excluded from smoke/standard" },
        "P2-BAS-06": { status: "NOT RUN", reason: "fault injection excluded from baseline script" },
        "P2-GAP-01_10GiB": {
          status: "NOT RUN",
          reason: "opt-in L4 10 GiB requires dedicated >=12 GiB+ approved budget",
        },
        "P2-GAP-02_WinFault": {
          status: "NOT RUN",
          reason: "Windows native fault injection scheduled separately",
        },
        "P2-GAP-03_PowerLoss": {
          status: "NOT RUN",
          reason: "underlying storage/host power-loss out of scope",
        },
      },
      daemonShutdown: exitStopResult,
    },
  };

  if (args.out) {
    const outPath = path.resolve(args.out);
    fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  }

  const summary = {
    ...report,
    "P2-RPT-04_memory_and_resource_curves": {
      ...report["P2-RPT-04_memory_and_resource_curves"],
      samples: `[${resourceSamples.length} samples${args.out ? ` written to ${args.out}` : ""}]`,
    },
  };
  console.log(JSON.stringify(summary, null, 2));

  if (abortState.signalName === "SIGINT") {
    process.exitCode = 130;
  } else if (abortState.signalName === "SIGTERM") {
    process.exitCode = 143;
  } else if (abortState.aborted || !allBehavioralPassed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
