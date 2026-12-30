import type { ByteRange, Target } from "./types.js";
import { KernelProtocolError } from "./errors.js";
import { jsonData, target as validTarget } from "./v2.js";

/**
 * Format an HTTP single-range `Range` header value (RFC 9110 / ABI §4.3).
 * Accepts structured `ByteRange` objects or a raw string (for testing malformed/multi ranges).
 */
export function formatRangeHeader(range: ByteRange | string): string {
  if (typeof range === "string") {
    return range;
  }
  if (!range || Object.getPrototypeOf(range) !== Object.prototype ||
      Reflect.ownKeys(range).some((key) => typeof key !== "string" ||
        !["start", "end", "suffix"].includes(key) ||
        !Object.getOwnPropertyDescriptor(range, key)?.enumerable ||
        !Object.hasOwn(Object.getOwnPropertyDescriptor(range, key)!, "value"))) {
    throw new KernelProtocolError("Invalid byte range");
  }
  const valid = (value: number | bigint) =>
    (typeof value === "bigint" ? value >= 0n :
      Number.isSafeInteger(value) && value >= 0);
  if ("suffix" in range) {
    if (Object.keys(range).length !== 1 || !valid(range.suffix)) throw new KernelProtocolError("Invalid byte range");
    return `bytes=-${range.suffix.toString()}`;
  }
  if (!valid(range.start) ||
      (range.end !== undefined && (!valid(range.end) || BigInt(range.end) < BigInt(range.start)))) {
    throw new KernelProtocolError("Invalid byte range");
  }
  if (range.end !== undefined) {
    return `bytes=${range.start.toString()}-${range.end.toString()}`;
  }
  return `bytes=${range.start.toString()}-`;
}

/**
 * Encode the closed v2 target query once, without form encoding.
 */
export function buildTargetQuery(target: Target): string {
  if (!jsonData(target) || !validTarget(target)) throw new KernelProtocolError("Invalid ABI v2 target");
  return target.rootId === undefined
    ? `cid=${encodeQueryValue(target.cid)}&path=${encodeQueryValue(target.path)}`
    : `rootId=${encodeQueryValue(target.rootId)}&path=${encodeQueryValue(target.path)}`;
}

export function encodeQueryValue(value: string): string {
  try {
    return encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
  } catch (error) {
    if (error instanceof URIError) throw new KernelProtocolError("Invalid Unicode in query value", undefined, { cause: error });
    throw error;
  }
}
