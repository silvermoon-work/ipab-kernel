import type { DownFrame, Id, UpFrame } from "./contracts.js";
import { AppProtocolError } from "./errors.js";
import { MAX_FRAME_BYTES } from "./limits.js";
import {
  isPlainRecord,
  readExactOwnDataProperties,
  validatePayload,
} from "./payload.js";
import { decodeNdjsonLine, parseStrictJson } from "./strict-json.js";

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

const textEncoder = new TextEncoder();

function readKind(value: unknown): {
  record: Record<string, unknown>;
  kind: string;
} {
  if (!isPlainRecord(value)) {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  const descriptor = Object.getOwnPropertyDescriptor(value, "kind");
  if (
    descriptor === undefined ||
    !descriptor.enumerable ||
    descriptor.get !== undefined ||
    descriptor.set !== undefined ||
    typeof descriptor.value !== "string"
  ) {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  return { record: value, kind: descriptor.value };
}

function validateIdField(value: unknown): Id {
  if (typeof value !== "string") {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  if (!UUID_V4_RE.test(value)) {
    throw new AppProtocolError("INVALID_ID");
  }
  return value;
}

function validateDownFrame(value: unknown): DownFrame {
  const { record, kind } = readKind(value);
  if (kind === "request") {
    const props = readExactOwnDataProperties(record, ["kind", "id", "payload"]);
    const id = validateIdField(props["id"]);
    const payload = validatePayload(props["payload"]);
    return { kind: "request", id, payload };
  }
  if (kind === "notify") {
    const props = readExactOwnDataProperties(record, ["kind", "payload"]);
    const payload = validatePayload(props["payload"]);
    return { kind: "notify", payload };
  }
  if (kind === "stop") {
    readExactOwnDataProperties(record, ["kind"]);
    return { kind: "stop" };
  }
  throw new AppProtocolError("INVALID_KIND");
}

function validateUpFrame(value: unknown): UpFrame {
  const { record, kind } = readKind(value);
  if (kind === "response") {
    const props = readExactOwnDataProperties(record, ["kind", "id", "payload"]);
    const id = validateIdField(props["id"]);
    const payload = validatePayload(props["payload"]);
    return { kind: "response", id, payload };
  }
  if (kind === "message") {
    const props = readExactOwnDataProperties(record, ["kind", "payload"]);
    const payload = validatePayload(props["payload"]);
    return { kind: "message", payload };
  }
  throw new AppProtocolError("INVALID_KIND");
}

function encodeValidatedFrame(frame: DownFrame | UpFrame): Uint8Array {
  const bytes = textEncoder.encode(`${JSON.stringify(frame)}\n`);
  if (bytes.byteLength > MAX_FRAME_BYTES) {
    throw new AppProtocolError("FRAME_TOO_LARGE");
  }
  return bytes;
}

export function isId(value: unknown): value is Id {
  return typeof value === "string" && UUID_V4_RE.test(value);
}

export function isDownFrame(value: unknown): value is DownFrame {
  try {
    validateDownFrame(value);
    return true;
  } catch {
    return false;
  }
}

export function isUpFrame(value: unknown): value is UpFrame {
  try {
    validateUpFrame(value);
    return true;
  } catch {
    return false;
  }
}

export function parseDownFrame(line: Uint8Array): DownFrame {
  const text = decodeNdjsonLine(line);
  const parsed = parseStrictJson(text);
  return validateDownFrame(parsed);
}

export function parseUpFrame(line: Uint8Array): UpFrame {
  const text = decodeNdjsonLine(line);
  const parsed = parseStrictJson(text);
  return validateUpFrame(parsed);
}

export function encodeDownFrame(frame: DownFrame): Uint8Array {
  return encodeValidatedFrame(validateDownFrame(frame));
}

export function encodeUpFrame(frame: UpFrame): Uint8Array {
  return encodeValidatedFrame(validateUpFrame(frame));
}
