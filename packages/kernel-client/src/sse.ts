import { KernelProtocolError } from "./errors.js";
import type { KernelSseEvent } from "./types.js";
import { encodeQueryValue } from "./range.js";
import { decodeEvent, jsonData, request } from "./v2.js";

const MAX_FILTER_ENTRIES = 128;
const MAX_LINE_BYTES = 256 * 1024;

/**
 * Build and validate the three ABI v2 SSE filters.
 */
export function buildEventsQuery(
  topics: readonly string[],
  sessions: readonly string[],
  roots: readonly string[]
): string {
  const query = Object.entries({ topics, sessions, roots }).map(([key, entries]) => {
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_FILTER_ENTRIES ||
        !jsonData(entries) || entries.some((item) => typeof item !== "string" || item === "" || item.includes(","))) {
      throw new KernelProtocolError(`Invalid ${key} filter`);
    }
    return `${key}=${encodeQueryValue(entries.join(","))}`;
  }).join("&");
  if (!request("GET", `/v2/events?${query}`).ok) throw new KernelProtocolError("Invalid SSE filters");
  return query;
}

/**
 * Streaming SSE frame parser handling arbitrary UTF-8 / chunk fragmentation,
 * CRLF / LF / CR line endings, and strict ABI §6 frame validation.
 */
export class SseFrameParser {
  private readonly decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  private lineBuffer = "";
  private currentId: string | null = null;
  private currentEvent: string | null = null;
  private dataLines: string[] = [];

  push(chunk: Buffer | Uint8Array): KernelSseEvent[] {
    return this.consumeText(this.decode(chunk));
  }

  private decode(chunk?: Uint8Array): string {
    try {
      return this.decoder.decode(chunk, { stream: chunk !== undefined });
    } catch {
      throw new KernelProtocolError("Invalid UTF-8 in SSE stream");
    }
  }

  finish(): KernelSseEvent[] {
    const events = this.consumeText(this.decode(), true);
    if (this.lineBuffer.length > 0 || this.currentId !== null || this.currentEvent !== null || this.dataLines.length > 0) {
      throw new KernelProtocolError("Truncated SSE frame at end of stream");
    }
    return events;
  }

  private consumeText(text: string, final = false): KernelSseEvent[] {
    const out: KernelSseEvent[] = [];
    this.lineBuffer += text;

    let idx = 0;
    while (idx < this.lineBuffer.length) {
      const lf = this.lineBuffer.indexOf("\n", idx);
      const cr = this.lineBuffer.indexOf("\r", idx);
      let end = -1;
      let nextIdx = -1;

      if (cr !== -1 && (lf === -1 || cr < lf)) {
        if (!final && cr + 1 === this.lineBuffer.length) {
          // Wait for potential '\n' in next chunk for '\r\n'
          break;
        }
        end = cr;
        nextIdx = this.lineBuffer.charCodeAt(cr + 1) === 0x0a ? cr + 2 : cr + 1;
      } else if (lf !== -1) {
        end = lf;
        nextIdx = lf + 1;
      } else {
        break;
      }

      const line = this.lineBuffer.slice(idx, end);
      idx = nextIdx;
      const ev = this.processLine(line);
      if (ev !== null) {
        out.push(ev);
      }
    }

    if (idx > 0) {
      this.lineBuffer = this.lineBuffer.slice(idx);
    }
    if (Buffer.byteLength(this.lineBuffer) > MAX_LINE_BYTES) {
      throw new KernelProtocolError("Oversized SSE line");
    }
    return out;
  }

  private processLine(line: string): KernelSseEvent | null {
    if (Buffer.byteLength(line) > MAX_LINE_BYTES) {
      throw new KernelProtocolError("Oversized SSE line");
    }
    if (line === "") {
      return this.dispatchFrame();
    }
    if (line.startsWith(":")) {
      // SSE comment — ignore
      return null;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }

    switch (field) {
      case "id":
        if (this.currentId !== null) throw new KernelProtocolError("Duplicate SSE id");
        this.currentId = value;
        break;
      case "event":
        if (this.currentEvent !== null) throw new KernelProtocolError("Duplicate SSE event");
        this.currentEvent = value;
        break;
      case "data":
        if (this.dataLines.length) throw new KernelProtocolError("Duplicate SSE data");
        this.dataLines.push(value);
        break;
      default:
        // Ignore unknown SSE fields per WHATWG SSE spec
        break;
    }
    return null;
  }

  private dispatchFrame(): KernelSseEvent | null {
    if (this.currentId === null && this.currentEvent === null && this.dataLines.length === 0) {
      return null;
    }
    const id = this.currentId;
    const event = this.currentEvent;
    const dataLines = this.dataLines;

    this.currentId = null;
    this.currentEvent = null;
    this.dataLines = [];

    if (!id || !event || dataLines.length !== 1) {
      throw new KernelProtocolError(
        `Invalid ABI SSE frame: requires id, event, and single-line JSON data`
      );
    }
    const frame = decodeEvent(id, event, dataLines[0]!);
    if (!frame) throw new KernelProtocolError("Invalid ABI v2 SSE frame");
    return frame;
  }
}
