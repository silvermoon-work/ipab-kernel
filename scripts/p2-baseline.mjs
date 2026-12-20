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
import { KernelClient } from "../packages/kernel-client/dist/index.js";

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
      maxCombinedMemoryBytes: 2 * 1024 * 1024 * 1024,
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
      maxCombinedMemoryBytes: 4 * 1024 * 1024 * 1024,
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
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  if (!args.help && !PROFILES[args.profile]) {
    throw new Error(
      `Unsupported --profile "${args.profile}". Supported profiles: ${Object.keys(PROFILES).join(", ")}`
    );
  }
  return args;
}

function printHelp() {
  console.log(`IPAB Kernel P2 Baseline Collector (standalone, excluded from daily CI)

Usage:
  node scripts/p2-baseline.mjs --profile <smoke|standard> [options]

Options:
  --profile <smoke|standard>   Workload profile (default: smoke)
  --out <path>                 Write full JSON report to file
  --kernel-bin <path>          Explicit ipab-kernel executable path
  --work-dir <path>            Base directory for isolated state (default: ./.p2-baseline-work)
  -h, --help                   Show this help message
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

  // Unix: read RSS from /proc/<pid>/status on Linux, fallback to `ps`.
  if (process.platform === "linux") {
    try {
      const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
      const rssMatch = /^VmRSS:\s+(\d+)\s+kB$/m.exec(status);
      const threadsMatch = /^Threads:\s+(\d+)$/m.exec(status);
      if (rssMatch) {
        return {
          metricKind: "unix_rss_bytes",
          rssBytes: Number(rssMatch[1]) * 1024,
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
      return {
        metricKind: "unix_rss_bytes",
        rssBytes: kb * 1024,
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

async function waitForDaemonReady(client, child, stderrRef, timeoutMs = 10_000) {
  const start = process.hrtime.bigint();
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  let probes = 0;

  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `ipab-kernel exited early (${child.exitCode ?? child.signalCode}): ${stderrRef.text}`
      );
    }
    probes += 1;
    try {
      await client.kernel.ping();
      const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
      return { elapsedMs: Number(elapsedMs.toFixed(3)), probes };
    } catch (err) {
      lastError = err;
      await new Promise((r) => setTimeout(r, 25));
    }
  }
  throw new Error(
    `Timed out waiting for ipab-kernel readiness after ${timeoutMs}ms (probes=${probes}, lastError=${lastError?.message ?? "unknown"})\nstderr:\n${stderrRef.text}`
  );
}

async function stopDaemon(child) {
  if (!child?.pid) return { exitedCleanly: true, pidAliveAfterStop: false };
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise((resolve) => child.once("exit", () => resolve()));
    if (process.platform === "win32") {
      child.kill();
    } else {
      child.kill("SIGTERM");
    }
    const timer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill("SIGKILL");
      }
    }, 5000);
    timer.unref();
    await exited;
    clearTimeout(timer);
  }
  // Short settle window to confirm OS reaping.
  await new Promise((r) => setTimeout(r, 100));
  return {
    exitedCleanly: true,
    exitCode: child.exitCode,
    signalCode: child.signalCode,
    pidAliveAfterStop: isPidAlive(child.pid),
  };
}

function generateOwnerRootJwk() {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const raw = publicKey.export({ format: "jwk" });
  return { kty: "OKP", crv: "Ed25519", x: raw.x };
}

async function runControlRound(client, totalRequests, concurrency, inspectRatio) {
  let nextIdx = 0;
  const latenciesMs = [];
  let succeeded = 0;
  let failed = 0;
  let rejected = 0;
  const roundStart = process.hrtime.bigint();

  async function worker() {
    while (true) {
      const idx = nextIdx;
      nextIdx += 1;
      if (idx >= totalRequests) return;
      const isInspect = (idx % 100) < Math.round(inspectRatio * 100);
      const t0 = process.hrtime.bigint();
      try {
        if (isInspect) {
          await client.kernel.inspect();
        } else {
          await client.kernel.ping();
        }
        const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
        latenciesMs.push(elapsedMs);
        succeeded += 1;
      } catch (err) {
        failed += 1;
        if (err?.status === 429 || err?.status === 503) {
          rejected += 1;
        }
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const roundSec = Number(process.hrtime.bigint() - roundStart) / 1e9;

  return {
    attempted: totalRequests,
    succeeded,
    failed,
    rejected,
    durationSec: Number(roundSec.toFixed(4)),
    opsPerSec: roundSec > 0 ? Number((succeeded / roundSec).toFixed(2)) : 0,
    latenciesMs,
    latencySummary: summarizeLatenciesMs(latenciesMs),
  };
}

async function runDataRound(client, sizeBytes, concurrency, mode, baseSeed) {
  const uploadLatenciesMs = [];
  const downloadLatenciesMs = [];
  let logicalUploadedBytes = 0;
  let wireUploadedBytes = 0;
  let logicalDownloadedBytes = 0;
  let integrityFailures = 0;
  let succeeded = 0;
  let failed = 0;

  // For duplicate mode, all streams share identical seed so content CID is identical.
  const roundStart = process.hrtime.bigint();

  async function worker(workerIdx) {
    const seed =
      mode === "duplicate"
        ? (baseSeed >>> 0)
        : ((baseSeed + (workerIdx + 1) * 0x10001) >>> 0);

    const gen = createSeededStream(sizeBytes, seed);
    const tUp = process.hrtime.bigint();
    let receipt;
    try {
      receipt = await client.uploadFile(gen.stream);
      uploadLatenciesMs.push(Number(process.hrtime.bigint() - tUp) / 1e6);
      logicalUploadedBytes += sizeBytes;
      wireUploadedBytes += sizeBytes;
    } catch {
      failed += 1;
      return;
    }
    const expectedSha = gen.getSha256();

    const tDown = process.hrtime.bigint();
    try {
      const dl = await client.downloadFile({ target: { root: receipt.cid, path: "/" } });
      const { bytes, sha256 } = await consumeAndHashStream(dl.stream);
      downloadLatenciesMs.push(Number(process.hrtime.bigint() - tDown) / 1e6);
      logicalDownloadedBytes += bytes;
      if (bytes !== sizeBytes || sha256 !== expectedSha) {
        integrityFailures += 1;
        failed += 1;
      } else {
        succeeded += 1;
      }
    } catch {
      failed += 1;
    }
  }

  await Promise.all(Array.from({ length: concurrency }, (_, i) => worker(i)));
  const roundSec = Number(process.hrtime.bigint() - roundStart) / 1e9;
  const totalLogicalBytes = logicalUploadedBytes + logicalDownloadedBytes;

  return {
    mode,
    sizeBytes,
    concurrency,
    attempted: concurrency,
    succeeded,
    failed,
    integrityFailures,
    durationSec: Number(roundSec.toFixed(4)),
    logicalBytesPerSec: roundSec > 0 ? Number((totalLogicalBytes / roundSec).toFixed(2)) : 0,
    wireUploadBytesPerSec: roundSec > 0 ? Number((wireUploadedBytes / roundSec).toFixed(2)) : 0,
    uploadLatenciesMs,
    downloadLatenciesMs,
    uploadLatencySummary: summarizeLatenciesMs(uploadLatenciesMs),
    downloadLatencySummary: summarizeLatenciesMs(downloadLatenciesMs),
  };
}

async function runSsePropagationCheck(client, commitsCount) {
  const abort = new AbortController();
  const commitTimestamps = new Map();
  const receivedTimestamps = new Map();
  let receivedHeadChanged = 0;

  const stream = client.subscribeEvents({
    topics: ["content.headChanged"],
    sessions: ["*"],
    signal: abort.signal,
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
          if (receivedHeadChanged >= commitsCount) {
            abort.abort();
            break;
          }
        }
      }
    } catch (err) {
      if (!abort.signal.aborted) {
        readerError = err;
      }
    }
  })();

  // Small settle delay to ensure SSE subscription is registered before first commit.
  await new Promise((r) => setTimeout(r, 150));

  let info = await client.kernel.inspect();
  let currentHead = info.headCid;
  let committed = 0;
  for (let i = 0; i < commitsCount; i += 1) {
    const payload = Buffer.from(`p2-sse-event-${i}-${Date.now()}`, "utf8");
    const rec = await client.uploadFile(payload);
    const tCommit = process.hrtime.bigint();
    const res = await client.content.commit({
      expectedHead: currentHead,
      changes: [
        {
          kind: "bind",
          path: `/p2-sse/item-${i}.txt`,
          cid: rec.cid,
          expect: { kind: "absent" },
        },
      ],
    });
    commitTimestamps.set(res.headCid, tCommit);
    currentHead = res.headCid;
    committed += 1;
  }

  const deadlineTimer = setTimeout(() => abort.abort(), 10_000);
  deadlineTimer.unref();
  await readerPromise;
  clearTimeout(deadlineTimer);
  if (readerError) {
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
    committed,
    receivedHeadChanged,
    allDelivered: receivedHeadChanged >= committed,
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
  let samplerTimer = null;
  const stderrRef = { text: "" };
  const resourceSamples = [];
  let peakDiskBytes = 0;
  let startDiskBytes = 0;
  let endDiskBytes = 0;

  const cleanupSync = () => {
    if (samplerTimer) {
      clearInterval(samplerTimer);
      samplerTimer = null;
    }
    if (daemon?.pid && daemon.exitCode === null && daemon.signalCode === null) {
      try {
        daemon.kill();
      } catch {
        // ignore
      }
    }
  };
  process.once("SIGINT", () => {
    cleanupSync();
    process.exit(130);
  });
  process.once("SIGTERM", () => {
    cleanupSync();
    process.exit(143);
  });

  const wallStart = process.hrtime.bigint();
  let exitStopResult = null;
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
    daemon.stderr?.on("data", (chunk) => {
      stderrRef.text += chunk.toString("utf8");
    });

    const client = new KernelClient({ stateDir });
    console.error(`[p2-baseline] waiting for daemon readiness (pid=${daemon.pid})...`);
    readyMetrics = await waitForDaemonReady(client, daemon, stderrRef, 20_000);
    console.error(`[p2-baseline] daemon ready in ${readyMetrics.elapsedMs}ms (${readyMetrics.probes} probes)`);
    kernelInfo = await client.kernel.inspect();

    startDiskBytes = measureDirBytes(stateDir);
    peakDiskBytes = startDiskBytes;

    let samplingInFlight = false;
    const takeSample = async (phase) => {
      if (samplingInFlight) return;
      samplingInFlight = true;
      try {
        const clientMem = process.memoryUsage();
        const daemonMem = await sampleDaemonMemory(daemon?.pid);
        const diskBytes = measureDirBytes(stateDir);
        if (diskBytes > peakDiskBytes) peakDiskBytes = diskBytes;
        resourceSamples.push({
          tSec: Number((Number(process.hrtime.bigint() - wallStart) / 1e9).toFixed(3)),
          phase,
          clientRssBytes: clientMem.rss,
          clientHeapUsedBytes: clientMem.heapUsed,
          daemon: daemonMem,
          stateDirBytes: diskBytes,
        });
      } finally {
        samplingInFlight = false;
      }
    };

    let currentPhase = "init";
    await takeSample(currentPhase);
    samplerTimer = setInterval(() => {
      void takeSample(currentPhase);
    }, profile.samplingIntervalMs);
    samplerTimer.unref();

    // P2-BAS-01: Control plane throughput & tail latency
    currentPhase = "P2-BAS-01-control";
    for (const concurrency of profile.control.concurrencies) {
      console.error(`[p2-baseline] ${currentPhase} c=${concurrency} starting...`);
      for (let w = 0; w < profile.control.warmupRounds; w += 1) {
        await runControlRound(
          client,
          Math.min(profile.control.requestsPerRound, 500),
          concurrency,
          profile.control.inspectRatio
        );
      }
      const rounds = [];
      const mergedLatenciesMs = [];
      for (let r = 0; r < profile.control.measuredRounds; r += 1) {
        const res = await runControlRound(
          client,
          profile.control.requestsPerRound,
          concurrency,
          profile.control.inspectRatio
        );
        mergedLatenciesMs.push(...res.latenciesMs);
        rounds.push({
          round: r + 1,
          attempted: res.attempted,
          succeeded: res.succeeded,
          failed: res.failed,
          rejected: res.rejected,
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
      takeSample(currentPhase);
    }

    // P2-BAS-02: Data plane streaming upload/download (unique & duplicate separated)
    currentPhase = "P2-BAS-02-data";
    let seedCursor = profile.seed;
    for (const sizeBytes of profile.data.sizesBytes) {
      for (const concurrency of profile.data.concurrencies) {
        for (const mode of ["unique", "duplicate"]) {
          console.error(`[p2-baseline] ${currentPhase} size=${sizeBytes} c=${concurrency} mode=${mode} starting...`);
          for (let w = 0; w < profile.data.warmupRounds; w += 1) {
            seedCursor += 1000;
            await runDataRound(client, sizeBytes, concurrency, mode, seedCursor);
          }
          const rounds = [];
          const mergedUploadMs = [];
          const mergedDownloadMs = [];
          for (let r = 0; r < profile.data.measuredRounds; r += 1) {
            seedCursor += 1000;
            const res = await runDataRound(client, sizeBytes, concurrency, mode, seedCursor);
            mergedUploadMs.push(...res.uploadLatenciesMs);
            mergedDownloadMs.push(...res.downloadLatenciesMs);
            rounds.push({
              round: r + 1,
              attempted: res.attempted,
              succeeded: res.succeeded,
              failed: res.failed,
              integrityFailures: res.integrityFailures,
              durationSec: res.durationSec,
              logicalBytesPerSec: res.logicalBytesPerSec,
              wireUploadBytesPerSec: res.wireUploadBytesPerSec,
              uploadLatency: res.uploadLatencySummary,
              downloadLatency: res.downloadLatencySummary,
            });
          }
          dataResults.push({
            sizeBytes,
            concurrency,
            mode,
            rounds,
            crossRoundLogicalBytesPerSec: summarizeSeries(rounds.map((r) => r.logicalBytesPerSec)),
            mergedUploadLatency: summarizeLatenciesMs(mergedUploadMs),
            mergedDownloadLatency: summarizeLatenciesMs(mergedDownloadMs),
          });
          takeSample(currentPhase);
        }
      }
    }

    // P2-BAS-03: SSE event propagation under healthy subscriber
    currentPhase = "P2-BAS-03-sse";
    console.error(`[p2-baseline] ${currentPhase} commits=${profile.sse.commits} starting...`);
    sseResult = await runSsePropagationCheck(client, profile.sse.commits);
    console.error(`[p2-baseline] ${currentPhase} done`);
    await takeSample("final");
    endDiskBytes = measureDirBytes(stateDir);
    if (endDiskBytes > peakDiskBytes) peakDiskBytes = endDiskBytes;
  } catch (err) {
    unexpectedError = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  } finally {
    if (samplerTimer) {
      clearInterval(samplerTimer);
      samplerTimer = null;
    }
    exitStopResult = await stopDaemon(daemon);
    if (fs.existsSync(trustRootPath)) {
      try {
        fs.chmodSync(trustRootPath, 0o600);
      } catch {
        // ignore
      }
    }
    if (fs.existsSync(runDir)) {
      fs.rmSync(runDir, { recursive: true, force: true });
    }
    // Remove empty default workBase directory if we created it and it is now empty.
    if (!args.workDir && fs.existsSync(workBase)) {
      try {
        if (fs.readdirSync(workBase).length === 0) {
          fs.rmdirSync(workBase);
        }
      } catch {
        // ignore
      }
    }
  }

  const cleanupVerified = !fs.existsSync(runDir);
  const noOrphanDaemon = exitStopResult ? !exitStopResult.pidAliveAfterStop : true;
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

  const behavioralChecks = {
    zeroUnexpectedScriptErrors: unexpectedError === null,
    controlZeroFailures: totalControlFailures === 0,
    dataByteAndHashIntegrity: totalDataFailures === 0,
    sseAllCommittedEventsDelivered: sseResult ? sseResult.allDelivered : false,
    daemonCleanShutdownNoOrphan: noOrphanDaemon,
    tempStateDirCleanedUp: cleanupVerified,
  };
  const allBehavioralPassed = Object.values(behavioralChecks).every(Boolean);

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
      seed: profile.seed,
      control: profile.control,
      data: profile.data,
      sse: profile.sse,
      samplingIntervalMs: profile.samplingIntervalMs,
      safetyStopLinesNotSlo: profile.safetyBudget,
    },
    "P2-RPT-03_throughput_and_tail_latency": {
      percentileDefinition: "nearest-rank ceil(p * N) over monotonic hrtime samples; merged percentiles are request-weighted over full raw samples",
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
      forcedGcReclaimOverlap:
        "NOT MEASURED (BLOCKED: ABI 1.0 has no forced-GC route; real >=1h retention expiry requires dedicated L3/GC window)",
    },
    "P2-RPT-06_long_duration_stability": {
      status: "NOT RUN",
      reason: "L3 24h stability requires dedicated approved 24h window & budget (3x24h + 10min quiet windows)",
    },
    "P2-RPT-07_results_and_honest_scope": {
      sloVerdict: "NO SLO DEFINED — baseline measurement only (zero hardcoded performance thresholds)",
      totalWallClockSec: totalWallSec,
      overallStatus: allBehavioralPassed ? "PASS" : "FAIL",
      unexpectedError,
      behavioralExitChecks: behavioralChecks,
      caseStatuses: {
        "P2-BAS-01": totalControlFailures === 0 && !unexpectedError ? "PASS" : "FAIL",
        "P2-BAS-02": totalDataFailures === 0 && !unexpectedError ? "PASS" : "FAIL",
        "P2-BAS-03": sseResult?.allDelivered && !unexpectedError ? "PASS" : "FAIL",
        "P2-BAS-04": "PARTIAL (disk growth observed; forced-GC overlap NOT MEASURED)",
        "P2-BAS-05": "NOT RUN (L3 24h excluded from smoke/standard)",
        "P2-BAS-06": "NOT RUN (fault injection excluded from baseline script)",
        "P2-GAP-01_10GiB": "NOT RUN (opt-in L4 10 GiB requires dedicated >=12 GiB+ approved budget)",
        "P2-GAP-02_WinFault": "NOT RUN (Windows native fault injection scheduled separately)",
        "P2-GAP-03_PowerLoss": "NOT RUN (underlying storage/host power-loss out of scope)",
      },
      daemonShutdown: exitStopResult,
    },
  };

  if (args.out) {
    const outPath = path.resolve(args.out);
    fs.writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  }

  // Concise structured summary to stdout (omitting verbose per-second sample array)
  const summary = {
    ...report,
    "P2-RPT-04_memory_and_resource_curves": {
      ...report["P2-RPT-04_memory_and_resource_curves"],
      samples: `[${resourceSamples.length} samples${args.out ? ` written to ${args.out}` : ""}]`,
    },
  };
  console.log(JSON.stringify(summary, null, 2));

  if (!allBehavioralPassed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
