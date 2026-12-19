import type { IncomingHttpHeaders } from "node:http";
import { MAX_ERROR_RESPONSE_BYTES, StrictJsonError, parseStrictJson as rawParseStrictJson } from "./json.js";

/** Exhaustive list of all 35 ABI 1.0.0 ErrorCodes (§8). */
export const ERROR_CODES = [
  "protocol.invalidRequest",
  "protocol.invalidRange",
  "trust.invalidSignature",
  "trust.untrusted",
  "protocol.unknownRoute",
  "content.notFound",
  "session.notFound",
  "protocol.wrongMethod",
  "protocol.timeout",
  "content.headConflict",
  "content.pathConflict",
  "content.incomplete",
  "session.notRunning",
  "events.invalidCursor",
  "trust.generationConflict",
  "trust.epochConflict",
  "trust.counterConflict",
  "protocol.tooLarge",
  "protocol.unsupportedMedia",
  "content.unsatisfiedRange",
  "content.wrongKind",
  "content.invalidGraph",
  "content.digestMismatch",
  "session.invalidProgram",
  "session.invalidOffset",
  "trust.invalidCredential",
  "protocol.headersTooLarge",
  "kernel.internalError",
  "storage.failure",
  "session.startFailed",
  "session.channelFailed",
  "kernel.busy",
  "trust.unavailable",
  "session.timeout",
  "storage.full",
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

const ERROR_CODE_SET: ReadonlySet<string> = new Set(ERROR_CODES);

/** Normative HTTP status code for each ABI 1.0.0 ErrorCode (§8). */
export const ERROR_CODE_HTTP_STATUS: Readonly<Record<ErrorCode, number>> = Object.freeze({
  "protocol.invalidRequest": 400,
  "protocol.invalidRange": 400,
  "trust.invalidSignature": 403,
  "trust.untrusted": 403,
  "protocol.unknownRoute": 404,
  "content.notFound": 404,
  "session.notFound": 404,
  "protocol.wrongMethod": 405,
  "protocol.timeout": 408,
  "content.headConflict": 409,
  "content.pathConflict": 409,
  "content.incomplete": 409,
  "session.notRunning": 409,
  "events.invalidCursor": 409,
  "trust.generationConflict": 409,
  "trust.epochConflict": 409,
  "trust.counterConflict": 409,
  "protocol.tooLarge": 413,
  "protocol.unsupportedMedia": 415,
  "content.unsatisfiedRange": 416,
  "content.wrongKind": 422,
  "content.invalidGraph": 422,
  "content.digestMismatch": 422,
  "session.invalidProgram": 422,
  "session.invalidOffset": 422,
  "trust.invalidCredential": 422,
  "protocol.headersTooLarge": 431,
  "kernel.internalError": 500,
  "storage.failure": 500,
  "session.startFailed": 502,
  "session.channelFailed": 502,
  "kernel.busy": 503,
  "trust.unavailable": 503,
  "session.timeout": 504,
  "storage.full": 507,
});

/** Structured diagnostic detail union (§8). */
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

export interface Failure {
  error: ErrorBody;
}

/**
 * Protocol/transport framing error distinct from a valid typed kernel `Failure` (C11).
 */
export class KernelProtocolError extends Error {
  readonly httpStatus: number | undefined;

  constructor(message: string, httpStatus?: number) {
    super(message);
    this.name = "KernelProtocolError";
    this.httpStatus = httpStatus;
  }
}

/**
 * Strict JSON parser throwing `KernelProtocolError` on violation.
 */
export function parseStrictJson(
  raw: Buffer | Uint8Array | string,
  maxBytes?: number
): unknown {
  try {
    return rawParseStrictJson(raw, maxBytes);
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new KernelProtocolError(err.message);
    }
    throw err;
  }
}

/**
 * Typed error representing a valid ABI §8 `Failure` envelope returned by `ipab-kernel`.
 */
export class KernelApiError extends Error {
  readonly code: ErrorCode;
  readonly httpStatus: number;
  readonly detail: Detail | null;
  readonly allow: string | undefined;
  readonly contentRange: string | undefined;

  constructor(options: {
    code: ErrorCode;
    message: string;
    httpStatus: number;
    detail: Detail | null;
    allow?: string;
    contentRange?: string;
  }) {
    super(`${options.code} (HTTP ${options.httpStatus}): ${options.message}`);
    this.name = "KernelApiError";
    this.code = options.code;
    this.httpStatus = options.httpStatus;
    this.detail = options.detail;
    this.allow = options.allow;
    this.contentRange = options.contentRange;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function validateDetail(value: unknown): Detail {
  if (!isPlainObject(value) || typeof value.kind !== "string") {
    throw new KernelProtocolError("Malformed Failure detail object");
  }
  switch (value.kind) {
    case "field":
      if (typeof value.pointer !== "string" || Object.keys(value).length !== 2) {
        throw new KernelProtocolError("Malformed Detail::Field");
      }
      return { kind: "field", pointer: value.pointer };
    case "head":
      if (typeof value.actual !== "string" || Object.keys(value).length !== 2) {
        throw new KernelProtocolError("Malformed Detail::Head");
      }
      return { kind: "head", actual: value.actual };
    case "path":
      if (
        typeof value.index !== "number" ||
        !Number.isInteger(value.index) ||
        value.index < 0 ||
        value.index > 0xffffffff ||
        !("actual" in value) ||
        (value.actual !== null && typeof value.actual !== "string") ||
        Object.keys(value).length !== 3
      ) {
        throw new KernelProtocolError("Malformed Detail::Path");
      }
      return { kind: "path", index: value.index, actual: value.actual };
    case "missing":
      if (
        !Array.isArray(value.cids) ||
        value.cids.length > 64 ||
        !value.cids.every((c) => typeof c === "string") ||
        Object.keys(value).length !== 2
      ) {
        throw new KernelProtocolError("Malformed Detail::Missing");
      }
      return { kind: "missing", cids: value.cids };
    case "cursor":
      if (
        typeof value.earliest !== "string" ||
        typeof value.current !== "string" ||
        Object.keys(value).length !== 3
      ) {
        throw new KernelProtocolError("Malformed Detail::Cursor");
      }
      return { kind: "cursor", earliest: value.earliest, current: value.current };
    case "authority":
      if (
        typeof value.generation !== "string" ||
        typeof value.epoch !== "string" ||
        Object.keys(value).length !== 3
      ) {
        throw new KernelProtocolError("Malformed Detail::Authority");
      }
      return { kind: "authority", generation: value.generation, epoch: value.epoch };
    default:
      throw new KernelProtocolError(`Unknown Failure detail kind: "${value.kind}"`);
  }
}

function headerToString(v: string | string[] | undefined): string | undefined {
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.join(", ");
  return undefined;
}

/**
 * Parse and strictly validate an ABI §8 `Failure` HTTP response body.
 * Throws `KernelProtocolError` if the envelope is malformed or uses an unknown ErrorCode.
 */
export function parseFailureEnvelope(
  raw: Buffer | Uint8Array,
  httpStatus: number,
  headers: IncomingHttpHeaders
): KernelApiError {
  const parsed = parseStrictJson(raw, MAX_ERROR_RESPONSE_BYTES);
  if (!isPlainObject(parsed) || Object.keys(parsed).length !== 1 || !isPlainObject(parsed.error)) {
    throw new KernelProtocolError("Malformed Failure envelope: expected closed { error }", httpStatus);
  }
  const errObj = parsed.error;
  const keys = Object.keys(errObj);
  if (
    keys.length !== 3 ||
    typeof errObj.code !== "string" ||
    typeof errObj.message !== "string" ||
    !("detail" in errObj)
  ) {
    throw new KernelProtocolError(
      "Malformed Failure.error: expected closed { code, message, detail }",
      httpStatus
    );
  }
  if (!ERROR_CODE_SET.has(errObj.code)) {
    throw new KernelProtocolError(`Unknown ABI ErrorCode: "${errObj.code}"`, httpStatus);
  }
  const code = errObj.code as ErrorCode;
  if (ERROR_CODE_HTTP_STATUS[code] !== httpStatus) {
    throw new KernelProtocolError(`Unexpected HTTP status for ${code}`, httpStatus);
  }
  const detail = errObj.detail === null ? null : validateDetail(errObj.detail);

  return new KernelApiError({
    code,
    message: errObj.message,
    httpStatus,
    detail,
    allow: headerToString(headers["allow"]),
    contentRange: headerToString(headers["content-range"]),
  });
}
