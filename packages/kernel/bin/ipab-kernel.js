#!/usr/bin/env node
import { spawnKernel } from "../dist/index.js";

let child;
try {
  child = spawnKernel(process.argv.slice(2), { stdio: "inherit" });
} catch (err) {
  process.stderr.write(`ipab-kernel launcher error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
}

const forwardSignal = (signal) => {
  if (child && child.exitCode === null) {
    try {
      child.kill(signal);
    } catch {
      // Child already exited
    }
  }
};

process.on("SIGINT", () => forwardSignal("SIGINT"));
process.on("SIGTERM", () => forwardSignal("SIGTERM"));

child.on("error", (err) => {
  process.stderr.write(`ipab-kernel failed to execute: ${err.message}\n`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (code !== null) {
    process.exit(code);
  }
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(1);
});
