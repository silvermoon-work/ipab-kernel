import { AppProtocolError } from "./errors.js";
import { MAX_FRAME_BYTES } from "./limits.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function hasLoneSurrogate(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        return true;
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

export function decodeNdjsonLine(line: Uint8Array): string {
  if (!(line instanceof Uint8Array)) {
    throw new AppProtocolError("INVALID_LINE");
  }
  if (line.byteLength > MAX_FRAME_BYTES) {
    throw new AppProtocolError("FRAME_TOO_LARGE");
  }
  if (line.byteLength < 2 || line[line.byteLength - 1] !== 0x0a) {
    throw new AppProtocolError("INVALID_LINE");
  }

  const body = line.subarray(0, line.byteLength - 1);
  let hasNonWhitespace = false;
  for (let i = 0; i < body.byteLength; i += 1) {
    const byte = body[i];
    if (byte === 0x0a || byte === 0x0d) {
      throw new AppProtocolError("INVALID_LINE");
    }
    if (byte !== 0x20 && byte !== 0x09) {
      hasNonWhitespace = true;
    }
  }
  if (!hasNonWhitespace) {
    throw new AppProtocolError("INVALID_LINE");
  }

  if (
    body.byteLength >= 3 &&
    body[0] === 0xef &&
    body[1] === 0xbb &&
    body[2] === 0xbf
  ) {
    throw new AppProtocolError("INVALID_UTF8");
  }

  try {
    return utf8Decoder.decode(body);
  } catch {
    throw new AppProtocolError("INVALID_UTF8");
  }
}

export function parseStrictJson(text: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new AppProtocolError("INVALID_JSON");
  }

  const stack: Array<"array" | Set<string>> = [];
  const length = text.length;
  let index = 0;

  while (index < length) {
    const ch = text.charCodeAt(index);
    if (ch === 0x7b) {
      stack.push(new Set<string>());
      index += 1;
    } else if (ch === 0x7d || ch === 0x5d) {
      stack.pop();
      index += 1;
    } else if (ch === 0x5b) {
      stack.push("array");
      index += 1;
    } else if (ch === 0x22) {
      const start = index;
      index += 1;
      while (index < length) {
        const inner = text.charCodeAt(index);
        if (inner === 0x5c) {
          index += 2;
        } else if (inner === 0x22) {
          index += 1;
          break;
        } else {
          index += 1;
        }
      }

      const decoded = JSON.parse(text.slice(start, index)) as string;
      if (hasLoneSurrogate(decoded)) {
        throw new AppProtocolError("INVALID_JSON");
      }

      let lookahead = index;
      while (
        lookahead < length &&
        (text.charCodeAt(lookahead) === 0x20 ||
          text.charCodeAt(lookahead) === 0x09)
      ) {
        lookahead += 1;
      }
      if (lookahead < length && text.charCodeAt(lookahead) === 0x3a) {
        const current = stack[stack.length - 1];
        if (current instanceof Set) {
          if (current.has(decoded)) {
            throw new AppProtocolError("DUPLICATE_KEY");
          }
          current.add(decoded);
        }
      }
    } else {
      index += 1;
    }
  }

  return parsed;
}
