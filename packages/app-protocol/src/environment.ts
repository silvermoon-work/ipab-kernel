import type { AppEnv, KernelEndpoint } from "./contracts.js";
import { AppProtocolError } from "./errors.js";
import {
  KERNEL_ENDPOINT_ENV,
  MAX_ARGV_BYTES,
  MAX_ARGV_ITEMS,
  MAX_ARGV_JSON_BYTES,
} from "./limits.js";
import { hasLoneSurrogate } from "./strict-json.js";

const textEncoder = new TextEncoder();

/**
 * Reads `IPAB_KERNEL_ENDPOINT` verbatim from an explicit environment record for
 * `new KernelClient({ endpoint })`.
 *
 * Per Kernel ABI 1.0.0 §5.1, the Kernel clears the child environment and
 * injects `IPAB_KERNEL_ENDPOINT`; callers cannot override injected environment
 * variables. This helper never reads `process.env` or guesses platform paths.
 */
export function readKernelEndpoint(env: AppEnv): KernelEndpoint {
  const input: unknown = env;
  if (typeof input !== "object" || input === null) {
    throw new AppProtocolError("MISSING_ENDPOINT");
  }
  let raw: unknown;
  try {
    raw = (input as Record<string, unknown>)[KERNEL_ENDPOINT_ENV];
  } catch {
    throw new AppProtocolError("INVALID_ENDPOINT");
  }
  if (raw === undefined) {
    throw new AppProtocolError("MISSING_ENDPOINT");
  }
  if (
    typeof raw !== "string" ||
    raw.trim().length === 0 ||
    raw.includes("\0") ||
    hasLoneSurrogate(raw)
  ) {
    throw new AppProtocolError("INVALID_ENDPOINT");
  }
  return raw;
}

/**
 * Validates child-process `argv` against Kernel ABI 1.0.0 §5.1 bounds
 * (`<= 256` items, `<= 8192` UTF-8 bytes total, no NUL, valid Unicode,
 * `<= 9216` bytes compact JSON).
 *
 * Security contract (§5.1): `argv` is visible to same-instance clients and MUST
 * NOT carry secrets. Callers cannot override Kernel-injected environment
 * variables.
 */
export function validateArgv(argv: readonly string[]): void {
  const input: unknown = argv;
  let list: unknown[];
  let length: number;
  try {
    if (!Array.isArray(input)) {
      throw new Error("not-array");
    }
    list = input;
    length = list.length;
  } catch {
    throw new AppProtocolError("INVALID_ARGV");
  }
  if (length > MAX_ARGV_ITEMS) {
    throw new AppProtocolError("ARGV_TOO_MANY");
  }

  const items: string[] = [];
  for (let i = 0; i < length; i += 1) {
    let item: unknown;
    try {
      if (!Object.prototype.hasOwnProperty.call(list, i)) {
        throw new Error("sparse");
      }
      item = list[i];
    } catch {
      throw new AppProtocolError("INVALID_ARGV");
    }
    if (
      typeof item !== "string" ||
      item.includes("\0") ||
      hasLoneSurrogate(item)
    ) {
      throw new AppProtocolError("INVALID_ARGV");
    }
    items.push(item);
  }

  let totalBytes = 0;
  for (const item of items) {
    totalBytes += textEncoder.encode(item).byteLength;
    if (totalBytes > MAX_ARGV_BYTES) {
      throw new AppProtocolError("ARGV_TOO_LARGE");
    }
  }

  const jsonBytes = textEncoder.encode(JSON.stringify(items)).byteLength;
  if (jsonBytes > MAX_ARGV_JSON_BYTES) {
    throw new AppProtocolError("ARGV_JSON_TOO_LARGE");
  }
}
