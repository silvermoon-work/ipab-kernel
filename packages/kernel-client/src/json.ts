/**
 * Strict JSON parser for ABI 1.0.0 wire envelopes (§2.2, §3).
 * Rejects UTF-8 BOM, oversized payloads, duplicate object keys, and malformed JSON.
 */

export class StrictJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StrictJsonError";
  }
}

/**
 * Validate that a JSON string contains no duplicate keys in any object.
 * Assumes valid JSON syntax (verified subsequently by `JSON.parse`).
 */
function assertNoDuplicateKeys(text: string): void {
  const len = text.length;
  let i = 0;

  function skipWs(): void {
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        i++;
      } else {
        break;
      }
    }
  }

  function readString(): string {
    const start = i;
    i++; // opening '"'
    while (i < len) {
      const c = text.charCodeAt(i);
      if (c === 0x5c) {
        i += 2; // escape sequence
      } else if (c === 0x22) {
        i++;
        const value = JSON.parse(text.slice(start, i)) as string;
        if (/[\uD800-\uDFFF]/u.test(value)) {
          throw new StrictJsonError("Invalid Unicode surrogate in JSON string");
        }
        return value;
      } else {
        i++;
      }
    }
    throw new StrictJsonError("Unterminated JSON string");
  }

  function scanValue(): void {
    skipWs();
    if (i >= len) {
      throw new StrictJsonError("Unexpected end of JSON input");
    }
    const c = text.charCodeAt(i);
    if (c === 0x7b) {
      // '{'
      i++;
      skipWs();
      const keys = new Set<string>();
      if (i < len && text.charCodeAt(i) === 0x7d) {
        i++;
        return;
      }
      while (i < len) {
        skipWs();
        if (text.charCodeAt(i) !== 0x22) {
          throw new StrictJsonError("Expected string key in JSON object");
        }
        const key = readString();
        if (keys.has(key)) {
          throw new StrictJsonError(`Duplicate JSON object key: "${key}"`);
        }
        keys.add(key);
        skipWs();
        if (text.charCodeAt(i) !== 0x3a) {
          throw new StrictJsonError("Expected ':' after JSON object key");
        }
        i++;
        scanValue();
        skipWs();
        const sep = text.charCodeAt(i);
        if (sep === 0x2c) {
          i++;
        } else if (sep === 0x7d) {
          i++;
          return;
        } else {
          throw new StrictJsonError("Expected ',' or '}' in JSON object");
        }
      }
      throw new StrictJsonError("Unterminated JSON object");
    } else if (c === 0x5b) {
      // '['
      i++;
      skipWs();
      if (i < len && text.charCodeAt(i) === 0x5d) {
        i++;
        return;
      }
      while (i < len) {
        scanValue();
        skipWs();
        const sep = text.charCodeAt(i);
        if (sep === 0x2c) {
          i++;
        } else if (sep === 0x5d) {
          i++;
          return;
        } else {
          throw new StrictJsonError("Expected ',' or ']' in JSON array");
        }
      }
      throw new StrictJsonError("Unterminated JSON array");
    } else if (c === 0x22) {
      readString();
    } else {
      // Primitive literal (number, true, false, null)
      const start = i;
      while (i < len) {
        const ch = text.charCodeAt(i);
        if (
          ch === 0x20 ||
          ch === 0x09 ||
          ch === 0x0a ||
          ch === 0x0d ||
          ch === 0x2c ||
          ch === 0x5d ||
          ch === 0x7d
        ) {
          break;
        }
        i++;
      }
      if (c === 0x2d || (c >= 0x30 && c <= 0x39)) {
        const number = Number(text.slice(start, i));
        if (!Number.isFinite(number) || (Number.isInteger(number) && !Number.isSafeInteger(number))) {
          throw new StrictJsonError("Non-finite or unsafe JSON number");
        }
      }
    }
  }

  scanValue();
  skipWs();
  if (i !== len) {
    throw new StrictJsonError("Trailing characters after JSON value");
  }
}

export const MAX_CONTROL_REQUEST_BYTES = 2 * 1024 * 1024;
export const MAX_JSON_SUCCESS_BYTES = 4 * 1024 * 1024;
export const MAX_ERROR_RESPONSE_BYTES = 16 * 1024;

export function parseStrictJson(
  raw: Buffer | Uint8Array | string,
  maxBytes: number = MAX_JSON_SUCCESS_BYTES
): unknown {
  const buf = typeof raw === "string" ? Buffer.from(raw, "utf8") : Buffer.from(raw);
  if (buf.length > maxBytes) {
    throw new StrictJsonError(`JSON payload exceeds limit (${buf.length} > ${maxBytes} bytes)`);
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    throw new StrictJsonError("UTF-8 BOM is forbidden in ABI JSON payloads");
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
    assertNoDuplicateKeys(text);
    return JSON.parse(text) as unknown;
  } catch (err) {
    if (err instanceof StrictJsonError) throw err;
    throw new StrictJsonError(`Malformed JSON: ${(err as Error).message}`);
  }
}
