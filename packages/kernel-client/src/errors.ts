import type { IncomingHttpHeaders } from "node:http";
import { StrictJsonError, parseStrictJson as rawParseStrictJson } from "./json.js";
import { failure } from "./v2.js";
import type { ErrorCode } from "./error-codes.js";

export { ERROR_CODES, ERROR_CODE_HTTP_STATUS, type ErrorCode } from "./error-codes.js";

export type Detail =
  | { kind: "field"; pointer: string }
  | { kind: "head"; actual: string }
  | { kind: "path"; index: number; actual: string | null }
  | { kind: "missing"; cids: string[] }
  | { kind: "cursor"; earliest: string; current: string }
  | { kind: "authority"; generation: string; epoch: string };

export interface ErrorBody {
  code: ErrorCode;
  message: string;
  detail: Detail | null;
}

export interface Failure { error: ErrorBody }

export class KernelProtocolError extends Error {
  constructor(message: string, readonly httpStatus?: number, options?: ErrorOptions) {
    super(message, options);
    this.name = "KernelProtocolError";
  }
}

export function parseStrictJson(raw: Buffer | Uint8Array | string, maxBytes?: number): unknown {
  try {
    return rawParseStrictJson(raw, maxBytes);
  } catch (error) {
    if (error instanceof StrictJsonError) throw new KernelProtocolError(error.message);
    throw error;
  }
}

export class KernelApiError extends Error {
  readonly code: ErrorCode;
  readonly httpStatus: number;
  readonly detail: Detail | null;
  readonly allow: string | undefined;
  readonly contentRange: string | undefined;

  constructor(options: ErrorBody & { httpStatus: number; allow?: string; contentRange?: string }) {
    super(`${options.code} (HTTP ${options.httpStatus}): ${options.message}`);
    this.name = "KernelApiError";
    this.code = options.code;
    this.httpStatus = options.httpStatus;
    this.detail = options.detail;
    this.allow = options.allow;
    this.contentRange = options.contentRange;
  }
}

export function parseFailureEnvelope(
  raw: Buffer | Uint8Array, httpStatus: number, headers: IncomingHttpHeaders
): KernelApiError {
  const parsed = failure(httpStatus, raw);
  if (!parsed.ok) throw new KernelProtocolError("Invalid ABI 2.0.0 Failure envelope", httpStatus);
  const allow = headers.allow;
  const contentRange = headers["content-range"];
  return new KernelApiError({
    ...parsed.value.error, httpStatus,
    allow: typeof allow === "string" ? allow : undefined,
    contentRange: typeof contentRange === "string" ? contentRange : undefined,
  });
}
