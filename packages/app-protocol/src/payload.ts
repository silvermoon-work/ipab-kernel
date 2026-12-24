import type { BytesBase64Url, Payload } from "./contracts.js";
import { AppProtocolError } from "./errors.js";
import { MAX_PAYLOAD_BYTES } from "./limits.js";

const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;
const BINARY_CHUNK_SIZE = 8_192;

function decodeBase64UrlSextet(code: number): number {
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61 + 26;
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 52;
  if (code === 0x2d) return 62;
  return 63;
}

export function isPlainRecord(
  value: unknown,
): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function readExactOwnDataProperties(
  record: Record<string, unknown>,
  expectedKeys: readonly string[],
): Record<string, unknown> {
  const keys = Reflect.ownKeys(record);
  if (keys.length !== expectedKeys.length) {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  const values: Record<string, unknown> = Object.create(null) as Record<
    string,
    unknown
  >;
  for (const key of keys) {
    if (typeof key !== "string" || !expectedKeys.includes(key)) {
      throw new AppProtocolError("INVALID_SHAPE");
    }
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (
      descriptor === undefined ||
      !descriptor.enumerable ||
      descriptor.get !== undefined ||
      descriptor.set !== undefined
    ) {
      throw new AppProtocolError("INVALID_SHAPE");
    }
    values[key] = descriptor.value;
  }
  return values;
}

export function assertCanonicalBase64Url(value: string): BytesBase64Url {
  if (!BASE64URL_RE.test(value)) {
    throw new AppProtocolError("INVALID_BASE64URL");
  }
  const remainder = value.length % 4;
  if (remainder === 1) {
    throw new AppProtocolError("INVALID_BASE64URL");
  }
  if (remainder === 2) {
    const last = decodeBase64UrlSextet(value.charCodeAt(value.length - 1));
    if ((last & 0x0f) !== 0) {
      throw new AppProtocolError("INVALID_BASE64URL");
    }
  } else if (remainder === 3) {
    const last = decodeBase64UrlSextet(value.charCodeAt(value.length - 1));
    if ((last & 0x03) !== 0) {
      throw new AppProtocolError("INVALID_BASE64URL");
    }
  }

  const decodedBytes = Math.floor((value.length * 3) / 4);
  if (decodedBytes > MAX_PAYLOAD_BYTES) {
    throw new AppProtocolError("PAYLOAD_TOO_LARGE");
  }
  return value;
}

export function validatePayload(value: unknown): Payload {
  if (!isPlainRecord(value)) {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  const props = readExactOwnDataProperties(value, ["data"]);
  const data = props["data"];
  if (typeof data !== "string") {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  return { data: assertCanonicalBase64Url(data) };
}

export function isPayload(value: unknown): value is Payload {
  try {
    validatePayload(value);
    return true;
  } catch {
    return false;
  }
}

export function encodePayloadBytes(bytes: Uint8Array): Payload {
  if (!(bytes instanceof Uint8Array)) {
    throw new AppProtocolError("INVALID_SHAPE");
  }
  if (bytes.byteLength > MAX_PAYLOAD_BYTES) {
    throw new AppProtocolError("PAYLOAD_TOO_LARGE");
  }
  if (bytes.byteLength === 0) {
    return { data: "" };
  }

  let binary = "";
  for (let offset = 0; offset < bytes.byteLength; offset += BINARY_CHUNK_SIZE) {
    const end = Math.min(offset + BINARY_CHUNK_SIZE, bytes.byteLength);
    binary += String.fromCharCode(...bytes.subarray(offset, end));
  }
  const data = btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
  return { data };
}

export function decodePayloadBytes(payload: Payload): Uint8Array {
  const { data } = validatePayload(payload);
  if (data.length === 0) {
    return new Uint8Array(0);
  }
  const remainder = data.length % 4;
  const padding = remainder === 2 ? "==" : remainder === 3 ? "=" : "";
  const standard = data.replace(/-/g, "+").replace(/_/g, "/") + padding;
  const binary = atob(standard);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
