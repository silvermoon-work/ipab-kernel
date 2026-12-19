import type { ByteRange, Target } from "./types.js";

/**
 * Format an HTTP single-range `Range` header value (RFC 9110 / ABI §4.3).
 * Accepts structured `ByteRange` objects or a raw string (for testing malformed/multi ranges).
 */
export function formatRangeHeader(range: ByteRange | string): string {
  if (typeof range === "string") {
    return range;
  }
  if ("suffix" in range) {
    return `bytes=-${range.suffix.toString()}`;
  }
  if (range.end !== undefined) {
    return `bytes=${range.start.toString()}-${range.end.toString()}`;
  }
  return `bytes=${range.start.toString()}-`;
}

/**
 * Encode `root=...&path=...` for `GET /v1/content/file` and `GET /v1/content/car` (§4.3).
 * Uses `encodeURIComponent` so `+` is encoded as `%2B` (never treated as space) and encoded once.
 */
export function buildTargetQuery(target: Target): string {
  const root = target.root === null ? "head" : encodeURIComponent(target.root);
  const encodedPath = encodeURIComponent(target.path);
  return `root=${root}&path=${encodedPath}`;
}
