import { describe, expect, it } from "vitest";
import {
  AppProtocolError,
  KERNEL_ENDPOINT_ENV,
  MAX_ARGV_BYTES,
  MAX_ARGV_ITEMS,
  MAX_ARGV_JSON_BYTES,
  MAX_FRAME_BYTES,
  MAX_GLOBAL_WAITERS,
  MAX_PAYLOAD_BYTES,
  MAX_REQUEST_TIMEOUT_MS,
  MAX_SESSION_WAITERS,
  MAX_SESSION_WRITE_QUEUE_BYTES,
  MIN_REQUEST_TIMEOUT_MS,
  NOTIFY_WRITE_TIMEOUT_MS,
  STOP_GRACE_MS,
  decodePayloadBytes,
  encodeDownFrame,
  encodePayloadBytes,
  encodeUpFrame,
  isDownFrame,
  isId,
  isPayload,
  isUpFrame,
  parseDownFrame,
  parseUpFrame,
  readKernelEndpoint,
  validateArgv,
  type AppPort,
  type AppPortHandlers,
  type AppProtocolErrorCode,
  type Down,
  type DownFrame,
  type Payload,
  type Up,
  type UpFrame,
} from "../src/index.js";

const VALID_ID = "550e8400-e29b-41d4-a716-446655440000";
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function expectProtocolError(
  fn: () => unknown,
  code: AppProtocolErrorCode,
  forbiddenInput?: string,
): void {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(Error);
  expect(caught).toBeInstanceOf(AppProtocolError);
  const protocolError = caught as AppProtocolError;
  expect(protocolError.name).toBe("AppProtocolError");
  expect(protocolError.code).toBe(code);
  if (forbiddenInput !== undefined) {
    expect(protocolError.message).not.toContain(forbiddenInput);
  }
}

describe("@ipab/app-protocol v2 constants", { tags: ["unit"] }, () => {
  it("exports normative Kernel ABI 1.0.0 §5.1–§5.2 constants", () => {
    expect(MAX_FRAME_BYTES).toBe(131_072);
    expect(MAX_PAYLOAD_BYTES).toBe(65_536);
    expect(STOP_GRACE_MS).toBe(5_000);
    expect(MIN_REQUEST_TIMEOUT_MS).toBe(1);
    expect(MAX_REQUEST_TIMEOUT_MS).toBe(120_000);
    expect(NOTIFY_WRITE_TIMEOUT_MS).toBe(5_000);
    expect(MAX_SESSION_WAITERS).toBe(32);
    expect(MAX_SESSION_WRITE_QUEUE_BYTES).toBe(1_048_576);
    expect(MAX_GLOBAL_WAITERS).toBe(256);
    expect(MAX_ARGV_ITEMS).toBe(256);
    expect(MAX_ARGV_BYTES).toBe(8_192);
    expect(MAX_ARGV_JSON_BYTES).toBe(9_216);
    expect(KERNEL_ENDPOINT_ENV).toBe("IPAB_KERNEL_ENDPOINT");
  });
});

describe(
  "@ipab/app-protocol v2 golden frames and round-trips",
  { tags: ["unit"] },
  () => {
    it("encodes and parses all five wire frames with byte-for-byte golden output", () => {
      const samplePayload: Payload = { data: "aGVsbG8" };

      const downCases: Array<{ frame: Down; golden: string }> = [
        {
          frame: { kind: "request", id: VALID_ID, payload: samplePayload },
          golden: `{"kind":"request","id":"${VALID_ID}","payload":{"data":"aGVsbG8"}}\n`,
        },
        {
          frame: { kind: "notify", payload: samplePayload },
          golden: '{"kind":"notify","payload":{"data":"aGVsbG8"}}\n',
        },
        {
          frame: { kind: "stop" },
          golden: '{"kind":"stop"}\n',
        },
      ];

      for (const { frame, golden } of downCases) {
        const encoded = encodeDownFrame(frame);
        expect(encoded).toEqual(textEncoder.encode(golden));
        expect(textDecoder.decode(encoded)).toBe(golden);
        const parsed = parseDownFrame(encoded);
        expect(parsed).toEqual(frame);
        expect(isDownFrame(parsed)).toBe(true);
        expect(isUpFrame(parsed)).toBe(false);
      }

      const upCases: Array<{ frame: Up; golden: string }> = [
        {
          frame: { kind: "response", id: VALID_ID, payload: samplePayload },
          golden: `{"kind":"response","id":"${VALID_ID}","payload":{"data":"aGVsbG8"}}\n`,
        },
        {
          frame: { kind: "message", payload: samplePayload },
          golden: '{"kind":"message","payload":{"data":"aGVsbG8"}}\n',
        },
      ];

      for (const { frame, golden } of upCases) {
        const encoded = encodeUpFrame(frame);
        expect(encoded).toEqual(textEncoder.encode(golden));
        expect(textDecoder.decode(encoded)).toBe(golden);
        const parsed = parseUpFrame(encoded);
        expect(parsed).toEqual(frame);
        expect(isUpFrame(parsed)).toBe(true);
        expect(isDownFrame(parsed)).toBe(false);
      }
    });

    it("handles empty payload, arbitrary non-UTF-8 bytes, and Uint8Array subviews", () => {
      const empty = encodePayloadBytes(new Uint8Array(0));
      expect(empty).toEqual({ data: "" });
      expect(decodePayloadBytes(empty)).toEqual(new Uint8Array(0));

      const backing = new Uint8Array([
        0xaa, 0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28, 0xbb,
      ]);
      const subview = backing.subarray(1, 7);
      const payload = encodePayloadBytes(subview);
      expect(decodePayloadBytes(payload)).toEqual(
        new Uint8Array([0xff, 0xfe, 0x00, 0x80, 0xc3, 0x28]),
      );

      const frameBytes = encodeDownFrame({ kind: "notify", payload });
      const paddedBuffer = new Uint8Array(frameBytes.byteLength + 6);
      paddedBuffer.fill(0x21);
      paddedBuffer.set(frameBytes, 3);
      const frameSubview = paddedBuffer.subarray(3, 3 + frameBytes.byteLength);
      const parsed = parseDownFrame(frameSubview);
      expect(parsed).toEqual({ kind: "notify", payload });
      if (parsed.kind === "notify") {
        expect(decodePayloadBytes(parsed.payload)).toEqual(subview);
      }
    });

    it("supports sync/async callback types and union narrowing", async () => {
      const syncHandlers: AppPortHandlers = {
        onRequest: (_id, payload) => payload,
        onNotify: () => undefined,
        onStop: () => undefined,
      };
      const asyncHandlers: AppPortHandlers = {
        onRequest: async (_id, payload) => Promise.resolve(payload),
        onNotify: async () => Promise.resolve(),
        onStop: async () => Promise.resolve(),
      };
      const sent: UpFrame[] = [];
      const port: AppPort = {
        sendResponse: (id, payload) => {
          sent.push({ kind: "response", id, payload });
        },
        sendMessage: async (payload) => {
          sent.push({ kind: "message", payload });
          await Promise.resolve();
        },
      };

      const raw: unknown = {
        kind: "request",
        id: VALID_ID,
        payload: { data: "" },
      };
      expect(isDownFrame(raw)).toBe(true);
      if (isDownFrame(raw)) {
        const narrowed: DownFrame = raw;
        if (narrowed.kind === "request") {
          const res = await syncHandlers.onRequest(
            narrowed.id,
            narrowed.payload,
          );
          await port.sendResponse(narrowed.id, res);
        }
      }
      await asyncHandlers.onNotify({ data: "" });
      await asyncHandlers.onStop();
      await port.sendMessage({ data: "" });
      expect(sent).toHaveLength(2);
    });
  },
);

describe(
  "@ipab/app-protocol v2 frame boundary and NDJSON strictness",
  { tags: ["unit"] },
  () => {
    it("accepts exact 131072-byte lines and rejects 131073-byte lines for both directions", () => {
      const downBase = '{"kind":"stop"}';
      const downExact = textEncoder.encode(
        `${downBase}${" ".repeat(MAX_FRAME_BYTES - downBase.length - 1)}\n`,
      );
      expect(downExact.byteLength).toBe(MAX_FRAME_BYTES);
      expect(parseDownFrame(downExact)).toEqual({ kind: "stop" });

      const downTooLarge = textEncoder.encode(
        `${downBase}${" ".repeat(MAX_FRAME_BYTES - downBase.length)}\n`,
      );
      expect(downTooLarge.byteLength).toBe(MAX_FRAME_BYTES + 1);
      expectProtocolError(
        () => parseDownFrame(downTooLarge),
        "FRAME_TOO_LARGE",
      );

      const upBase = '{"kind":"message","payload":{"data":""}}';
      const upExact = textEncoder.encode(
        `${upBase}${" ".repeat(MAX_FRAME_BYTES - upBase.length - 1)}\n`,
      );
      expect(upExact.byteLength).toBe(MAX_FRAME_BYTES);
      expect(parseUpFrame(upExact)).toEqual({
        kind: "message",
        payload: { data: "" },
      });

      const upTooLarge = textEncoder.encode(
        `${upBase}${" ".repeat(MAX_FRAME_BYTES - upBase.length)}\n`,
      );
      expect(upTooLarge.byteLength).toBe(MAX_FRAME_BYTES + 1);
      expectProtocolError(() => parseUpFrame(upTooLarge), "FRAME_TOO_LARGE");
    });

    it("prioritizes FRAME_TOO_LARGE when UTF-8 byte length exceeds limit despite fewer characters", () => {
      const text = `{"kind":"${"界".repeat(44_000)}"}\n`;
      expect(text.length).toBeLessThan(MAX_FRAME_BYTES);
      const bytes = textEncoder.encode(text);
      expect(bytes.byteLength).toBeGreaterThan(MAX_FRAME_BYTES);
      expectProtocolError(() => parseDownFrame(bytes), "FRAME_TOO_LARGE");
      expectProtocolError(() => parseUpFrame(bytes), "FRAME_TOO_LARGE");
    });

    it("rejects empty, missing LF, double LF, CRLF, embedded CR/LF, multi-frame, and whitespace-only lines", () => {
      const invalidLines: Uint8Array[] = [
        new Uint8Array(0),
        textEncoder.encode("\n"),
        textEncoder.encode("   \t \n"),
        textEncoder.encode('{"kind":"stop"}'),
        textEncoder.encode('{"kind":"stop"}\n\n'),
        textEncoder.encode('{"kind":"stop"}\r\n'),
        textEncoder.encode('{"kind":\r"stop"}\n'),
        textEncoder.encode('{"kind":\n"stop"}\n'),
        textEncoder.encode('{"kind":"stop"}\n{"kind":"stop"}\n'),
      ];
      for (const line of invalidLines) {
        expectProtocolError(() => parseDownFrame(line), "INVALID_LINE");
        expectProtocolError(() => parseUpFrame(line), "INVALID_LINE");
      }
      expectProtocolError(
        () => parseDownFrame("not-bytes" as unknown as Uint8Array),
        "INVALID_LINE",
      );
    });

    it("rejects UTF-8 BOM and malformed UTF-8 sequences", () => {
      const stopBytes = textEncoder.encode('{"kind":"stop"}\n');
      const withBom = new Uint8Array(3 + stopBytes.byteLength);
      withBom.set([0xef, 0xbb, 0xbf], 0);
      withBom.set(stopBytes, 3);
      expectProtocolError(() => parseDownFrame(withBom), "INVALID_UTF8");
      expectProtocolError(() => parseUpFrame(withBom), "INVALID_UTF8");

      const badUtf8 = new Uint8Array([0x7b, 0xff, 0x7d, 0x0a]);
      expectProtocolError(() => parseDownFrame(badUtf8), "INVALID_UTF8");
      expectProtocolError(() => parseUpFrame(badUtf8), "INVALID_UTF8");
    });

    it("rejects invalid JSON, lone surrogates, and duplicate keys including unicode-escaped duplicates", () => {
      const badJsonCases = [
        '{"kind":}\n',
        "not-json\n",
        '{"kind":"\\uD800"}\n',
        '{"kind":"\\uDC00"}\n',
        '{"kind":"\\uD800a"}\n',
        '{"\\uD800":"stop"}\n',
      ];
      for (const raw of badJsonCases) {
        const bytes = textEncoder.encode(raw);
        expectProtocolError(() => parseDownFrame(bytes), "INVALID_JSON", raw);
      }

      // Valid surrogate pair passes JSON check and fails at INVALID_KIND.
      expectProtocolError(
        () => parseDownFrame(textEncoder.encode('{"kind":"\\uD83D\\uDE00"}\n')),
        "INVALID_KIND",
      );

      const dupKeyCases = [
        '{"kind":"stop","kind":"stop"}\n',
        '{"kind":"stop","k\\u0069nd":"stop"}\n',
        '{"kind" \t : "stop", "kind": "stop"}\n',
        '{"kind":"notify","payload":{"data":"","d\\u0061ta":""}}\n',
        '[{"a":1,"a":2}]\n',
      ];
      for (const raw of dupKeyCases) {
        const bytes = textEncoder.encode(raw);
        expectProtocolError(() => parseDownFrame(bytes), "DUPLICATE_KEY");
      }

      // Escaped quotes, braces, brackets, and colons inside string values do not confuse the scanner.
      expectProtocolError(
        () =>
          parseDownFrame(
            textEncoder.encode('{"kind":"\\"{}[]\\\\:\\"kind\\":\\"x\\""}\n'),
          ),
        "INVALID_KIND",
      );
      // Distinct sibling objects inside an array do not trigger DUPLICATE_KEY.
      expectProtocolError(
        () => parseDownFrame(textEncoder.encode('[{"a":1},{"a":2}]\n')),
        "INVALID_SHAPE",
      );
    });
  },
);

describe(
  "@ipab/app-protocol v2 shape, kind, id, and guard validation",
  { tags: ["unit"] },
  () => {
    it("validates canonical lowercase UUIDv4 ids", () => {
      expect(isId(VALID_ID)).toBe(true);
      expect(isId("00000000-0000-4000-8000-000000000000")).toBe(true);
      expect(isId("ffffffff-ffff-4fff-bfff-ffffffffffff")).toBe(true);

      const badIds: unknown[] = [
        "550E8400-E29B-41D4-A716-446655440000", // uppercase
        "550e8400-e29b-31d4-a716-446655440000", // version 3
        "550e8400-e29b-51d4-a716-446655440000", // version 5
        "550e8400-e29b-41d4-c716-446655440000", // variant c
        "550e8400-e29b-41d4-7716-446655440000", // variant 7
        "not-a-uuid",
        "",
        123,
        null,
      ];
      for (const bad of badIds) {
        expect(isId(bad)).toBe(false);
      }

      for (const badStr of badIds.filter(
        (v): v is string => typeof v === "string",
      )) {
        const req = { kind: "request", id: badStr, payload: { data: "" } };
        const res = { kind: "response", id: badStr, payload: { data: "" } };
        expect(isDownFrame(req)).toBe(false);
        expect(isUpFrame(res)).toBe(false);
        expectProtocolError(
          () => encodeDownFrame(req as DownFrame),
          "INVALID_ID",
          badStr || undefined,
        );
        expectProtocolError(
          () => encodeUpFrame(res as UpFrame),
          "INVALID_ID",
          badStr || undefined,
        );
        expectProtocolError(
          () => parseDownFrame(textEncoder.encode(`${JSON.stringify(req)}\n`)),
          "INVALID_ID",
        );
        expectProtocolError(
          () => parseUpFrame(textEncoder.encode(`${JSON.stringify(res)}\n`)),
          "INVALID_ID",
        );
      }
    });

    it("rejects reverse-direction and unknown kinds across parse, encode, and guards", () => {
      const downInvalidKinds = [
        { kind: "response", id: VALID_ID, payload: { data: "" } },
        { kind: "message", payload: { data: "" } },
        { kind: "ping" },
      ];
      for (const frame of downInvalidKinds) {
        expect(isDownFrame(frame)).toBe(false);
        expectProtocolError(
          () => encodeDownFrame(frame as unknown as DownFrame),
          "INVALID_KIND",
        );
        expectProtocolError(
          () =>
            parseDownFrame(textEncoder.encode(`${JSON.stringify(frame)}\n`)),
          "INVALID_KIND",
        );
      }

      const upInvalidKinds = [
        { kind: "request", id: VALID_ID, payload: { data: "" } },
        { kind: "notify", payload: { data: "" } },
        { kind: "stop" },
        { kind: "pong" },
      ];
      for (const frame of upInvalidKinds) {
        expect(isUpFrame(frame)).toBe(false);
        expectProtocolError(
          () => encodeUpFrame(frame as unknown as UpFrame),
          "INVALID_KIND",
        );
        expectProtocolError(
          () => parseUpFrame(textEncoder.encode(`${JSON.stringify(frame)}\n`)),
          "INVALID_KIND",
        );
      }
    });

    it("rejects type-instead-of-kind, missing/extra fields, contentType, stop with payload, null/array, accessors, and non-plain objects", () => {
      const badDownShapes: unknown[] = [
        null,
        [],
        "stop",
        42,
        { type: "stop" },
        { kind: 123 },
        { kind: "stop", payload: { data: "" } },
        { kind: "stop", extra: true },
        { kind: "notify" },
        { kind: "notify", id: VALID_ID, payload: { data: "" } },
        { kind: "notify", payload: null },
        { kind: "notify", payload: [] },
        { kind: "notify", payload: {} },
        { kind: "notify", payload: { data: 123 } },
        {
          kind: "notify",
          payload: { data: "", contentType: "application/json" },
        },
        { kind: "request", id: VALID_ID },
        { kind: "request", payload: { data: "" } },
        { kind: "request", id: 123, payload: { data: "" } },
      ];

      for (const bad of badDownShapes) {
        expect(isDownFrame(bad)).toBe(false);
        expectProtocolError(
          () => encodeDownFrame(bad as DownFrame),
          "INVALID_SHAPE",
        );
        if (bad !== undefined) {
          expectProtocolError(
            () =>
              parseDownFrame(textEncoder.encode(`${JSON.stringify(bad)}\n`)),
            "INVALID_SHAPE",
          );
        }
      }

      const badUpShapes: unknown[] = [
        null,
        [],
        "message",
        42,
        { type: "message", payload: { data: "" } },
        { type: "response", id: VALID_ID, payload: { data: "" } },
        { kind: 123 },
        { kind: "message" },
        { kind: "message", id: VALID_ID, payload: { data: "" } },
        { kind: "message", payload: null },
        { kind: "message", payload: [] },
        { kind: "message", payload: {} },
        { kind: "message", payload: { data: 123 } },
        {
          kind: "message",
          payload: { data: "", contentType: "application/json" },
        },
        { kind: "response", id: VALID_ID },
        { kind: "response", payload: { data: "" } },
        { kind: "response", id: 123, payload: { data: "" } },
        {
          kind: "response",
          id: VALID_ID,
          payload: { data: "", contentType: "application/json" },
        },
        { kind: "response", id: VALID_ID, payload: { data: "" }, extra: true },
      ];

      for (const bad of badUpShapes) {
        expect(isUpFrame(bad)).toBe(false);
        expectProtocolError(
          () => encodeUpFrame(bad as UpFrame),
          "INVALID_SHAPE",
        );
        expectProtocolError(
          () => parseUpFrame(textEncoder.encode(`${JSON.stringify(bad)}\n`)),
          "INVALID_SHAPE",
        );
      }

      // Accessor, non-enumerable, symbol key, custom prototype, and toJSON own property
      const getterDownFrame = Object.defineProperty({}, "kind", {
        enumerable: true,
        get: () => "stop",
      });
      expect(isDownFrame(getterDownFrame)).toBe(false);
      expectProtocolError(
        () => encodeDownFrame(getterDownFrame as DownFrame),
        "INVALID_SHAPE",
      );

      const getterUpFrame = Object.defineProperty(
        { payload: { data: "" } },
        "kind",
        {
          enumerable: true,
          get: () => "message",
        },
      );
      expect(isUpFrame(getterUpFrame)).toBe(false);
      expectProtocolError(
        () => encodeUpFrame(getterUpFrame as UpFrame),
        "INVALID_SHAPE",
      );

      const nonEnumDownFrame = Object.defineProperty(
        { kind: "stop" },
        "hidden",
        {
          enumerable: false,
          value: 1,
        },
      );
      expect(isDownFrame(nonEnumDownFrame)).toBe(false);
      expectProtocolError(
        () => encodeDownFrame(nonEnumDownFrame as DownFrame),
        "INVALID_SHAPE",
      );

      const nonEnumUpFrame = Object.defineProperty(
        { kind: "message", payload: { data: "" } },
        "hidden",
        {
          enumerable: false,
          value: 1,
        },
      );
      expect(isUpFrame(nonEnumUpFrame)).toBe(false);
      expectProtocolError(
        () => encodeUpFrame(nonEnumUpFrame as UpFrame),
        "INVALID_SHAPE",
      );

      const symDownFrame = { kind: "stop", [Symbol("extra")]: true };
      expect(isDownFrame(symDownFrame)).toBe(false);
      expectProtocolError(
        () => encodeDownFrame(symDownFrame as DownFrame),
        "INVALID_SHAPE",
      );

      const symUpFrame = {
        kind: "message",
        payload: { data: "" },
        [Symbol("extra")]: true,
      };
      expect(isUpFrame(symUpFrame)).toBe(false);
      expectProtocolError(
        () => encodeUpFrame(symUpFrame as UpFrame),
        "INVALID_SHAPE",
      );

      const nonEnumPayloadData = Object.defineProperty({}, "data", {
        enumerable: false,
        value: "",
      });
      expect(isPayload(nonEnumPayloadData)).toBe(false);

      class CustomDownFrame {
        kind = "stop" as const;
      }
      expect(isDownFrame(new CustomDownFrame())).toBe(false);
      expectProtocolError(
        () => encodeDownFrame(new CustomDownFrame()),
        "INVALID_SHAPE",
      );

      class CustomUpFrame {
        kind = "message" as const;
        payload = { data: "" };
      }
      expect(isUpFrame(new CustomUpFrame())).toBe(false);
      expectProtocolError(
        () => encodeUpFrame(new CustomUpFrame()),
        "INVALID_SHAPE",
      );

      const downWithToJson = {
        kind: "stop" as const,
        toJSON: () => ({ hacked: true }),
      };
      expect(isDownFrame(downWithToJson)).toBe(false);
      expectProtocolError(
        () => encodeDownFrame(downWithToJson),
        "INVALID_SHAPE",
      );

      const upWithToJson = {
        kind: "message" as const,
        payload: { data: "" },
        toJSON: () => ({ hacked: true }),
      };
      expect(isUpFrame(upWithToJson)).toBe(false);
      expectProtocolError(() => encodeUpFrame(upWithToJson), "INVALID_SHAPE");

      // Null-prototype plain records are accepted in both directions.
      const nullProtoStop = Object.assign(Object.create(null) as object, {
        kind: "stop",
      });
      expect(isDownFrame(nullProtoStop)).toBe(true);
      expect(encodeDownFrame(nullProtoStop as DownFrame)).toEqual(
        textEncoder.encode('{"kind":"stop"}\n'),
      );

      const nullProtoMessage = Object.assign(Object.create(null) as object, {
        kind: "message",
        payload: Object.assign(Object.create(null) as object, { data: "" }),
      });
      expect(isUpFrame(nullProtoMessage)).toBe(true);
      expect(encodeUpFrame(nullProtoMessage as UpFrame)).toEqual(
        textEncoder.encode('{"kind":"message","payload":{"data":""}}\n'),
      );
    });
  },
);

describe(
  "@ipab/app-protocol v2 payload base64url and size limits",
  { tags: ["unit"] },
  () => {
    it("round-trips 0, 1, 2, 3, and 65536 bytes and rejects 65537 bytes everywhere", () => {
      for (const length of [0, 1, 2, 3, MAX_PAYLOAD_BYTES]) {
        const input = new Uint8Array(length);
        for (let i = 0; i < length; i += 1) {
          input[i] = i & 0xff;
        }
        const payload = encodePayloadBytes(input);
        expect(isPayload(payload)).toBe(true);
        expect(decodePayloadBytes(payload)).toEqual(input);

        const encodedDown = encodeDownFrame({ kind: "notify", payload });
        expect(encodedDown.byteLength).toBeLessThanOrEqual(MAX_FRAME_BYTES);
        expect(parseDownFrame(encodedDown)).toEqual({
          kind: "notify",
          payload,
        });

        const encodedUp = encodeUpFrame({ kind: "message", payload });
        expect(encodedUp.byteLength).toBeLessThanOrEqual(MAX_FRAME_BYTES);
        expect(parseUpFrame(encodedUp)).toEqual({ kind: "message", payload });
      }

      const oversized = new Uint8Array(MAX_PAYLOAD_BYTES + 1);
      expectProtocolError(
        () => encodePayloadBytes(oversized),
        "PAYLOAD_TOO_LARGE",
      );
      expectProtocolError(
        () => encodePayloadBytes("not-bytes" as unknown as Uint8Array),
        "INVALID_SHAPE",
      );

      // 65537 zero bytes -> 87383 base64url chars (21845 * 4 + 3, valid canonical base64url)
      const oversizedData = "A".repeat(87_383);
      expect(Math.floor((oversizedData.length * 3) / 4)).toBe(
        MAX_PAYLOAD_BYTES + 1,
      );
      const oversizedPayload: Payload = { data: oversizedData };
      expect(isPayload(oversizedPayload)).toBe(false);
      expectProtocolError(
        () => decodePayloadBytes(oversizedPayload),
        "PAYLOAD_TOO_LARGE",
      );
      expectProtocolError(
        () => encodeDownFrame({ kind: "notify", payload: oversizedPayload }),
        "PAYLOAD_TOO_LARGE",
      );
      expectProtocolError(
        () => encodeUpFrame({ kind: "message", payload: oversizedPayload }),
        "PAYLOAD_TOO_LARGE",
      );
      expectProtocolError(
        () =>
          parseDownFrame(
            textEncoder.encode(
              `{"kind":"notify","payload":{"data":"${oversizedData}"}}\n`,
            ),
          ),
        "PAYLOAD_TOO_LARGE",
      );
      expectProtocolError(
        () =>
          parseUpFrame(
            textEncoder.encode(
              `{"kind":"message","payload":{"data":"${oversizedData}"}}\n`,
            ),
          ),
        "PAYLOAD_TOO_LARGE",
      );
    });

    it("accepts canonical base64url (-_8) and rejects non-canonical or padded encodings", () => {
      expect(isPayload({ data: "-_8" })).toBe(true);
      expect(decodePayloadBytes({ data: "-_8" })).toEqual(
        new Uint8Array([0xfb, 0xff]),
      );
      expect(encodePayloadBytes(new Uint8Array([0xfb, 0xff]))).toEqual({
        data: "-_8",
      });

      const invalidBase64Url = [
        "A",
        "AA=",
        "AAA=",
        "ab+c",
        "ab/c",
        "AA ",
        "AB",
        "AAB",
      ];
      for (const data of invalidBase64Url) {
        const downNotify = { kind: "notify", payload: { data } } as const;
        const downRequest = {
          kind: "request",
          id: VALID_ID,
          payload: { data },
        } as const;
        const upMessage = { kind: "message", payload: { data } } as const;
        const upResponse = {
          kind: "response",
          id: VALID_ID,
          payload: { data },
        } as const;

        expect(isPayload({ data })).toBe(false);
        expect(isDownFrame(downNotify)).toBe(false);
        expect(isDownFrame(downRequest)).toBe(false);
        expect(isUpFrame(upMessage)).toBe(false);
        expect(isUpFrame(upResponse)).toBe(false);

        expectProtocolError(
          () => decodePayloadBytes({ data }),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () => encodeDownFrame(downNotify),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () => encodeDownFrame(downRequest),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () => encodeUpFrame(upMessage),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () => encodeUpFrame(upResponse),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () =>
            parseDownFrame(
              textEncoder.encode(`${JSON.stringify(downNotify)}\n`),
            ),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () =>
            parseUpFrame(textEncoder.encode(`${JSON.stringify(upMessage)}\n`)),
          "INVALID_BASE64URL",
          data,
        );
        expectProtocolError(
          () =>
            parseUpFrame(textEncoder.encode(`${JSON.stringify(upResponse)}\n`)),
          "INVALID_BASE64URL",
          data,
        );
      }
    });
  },
);

describe(
  "@ipab/app-protocol v2 environment and argv validation",
  { tags: ["unit"] },
  () => {
    it("reads IPAB_KERNEL_ENDPOINT verbatim for Unix sockets and Windows pipes and rejects invalid values", () => {
      expect(
        readKernelEndpoint({ [KERNEL_ENDPOINT_ENV]: "/run/ipab/kernel.sock" }),
      ).toBe("/run/ipab/kernel.sock");
      expect(
        readKernelEndpoint({
          [KERNEL_ENDPOINT_ENV]: "\\\\.\\pipe\\ipab-kernel-42",
        }),
      ).toBe("\\\\.\\pipe\\ipab-kernel-42");

      expectProtocolError(() => readKernelEndpoint({}), "MISSING_ENDPOINT");
      expectProtocolError(
        () => readKernelEndpoint({ [KERNEL_ENDPOINT_ENV]: undefined }),
        "MISSING_ENDPOINT",
      );
      expectProtocolError(
        () => readKernelEndpoint(null as unknown as Record<string, string>),
        "MISSING_ENDPOINT",
      );

      const invalidEndpoints: unknown[] = [
        "",
        "   \t  ",
        "/tmp/a\0b.sock",
        "/tmp/\uD800.sock",
        123,
        null,
      ];
      for (const bad of invalidEndpoints) {
        expectProtocolError(
          () =>
            readKernelEndpoint({
              [KERNEL_ENDPOINT_ENV]: bad as string,
            }),
          "INVALID_ENDPOINT",
        );
      }

      // Throwing getter on IPAB_KERNEL_ENDPOINT must normalize to INVALID_ENDPOINT without leaking marker.
      const endpointMarker = "SECRET_ENDPOINT_MARKER_9812";
      const throwingEnv = Object.defineProperty({}, KERNEL_ENDPOINT_ENV, {
        enumerable: true,
        get: () => {
          throw new Error(endpointMarker);
        },
      }) as Record<string, string | undefined>;
      expectProtocolError(
        () => readKernelEndpoint(throwingEnv),
        "INVALID_ENDPOINT",
        endpointMarker,
      );

      // Caller-thrown AppProtocolError with another code/custom message must also normalize to fresh INVALID_ENDPOINT.
      const forgedEnvMarker = "FORGED_ENV_PROTOCOL_ERROR_5123";
      const forgedEnv = Object.defineProperty({}, KERNEL_ENDPOINT_ENV, {
        enumerable: true,
        get: () => {
          const forged = new AppProtocolError("FRAME_TOO_LARGE");
          forged.message = forgedEnvMarker;
          throw forged;
        },
      }) as Record<string, string | undefined>;
      expectProtocolError(
        () => readKernelEndpoint(forgedEnv),
        "INVALID_ENDPOINT",
        forgedEnvMarker,
      );
    });

    it("enforces argv item count, UTF-8 byte sum, compact JSON limit, NUL, Unicode, and dense array rules", () => {
      expect(() => {
        validateArgv([]);
      }).not.toThrow();
      expect(() => {
        validateArgv(Array<string>(MAX_ARGV_ITEMS).fill(""));
      }).not.toThrow();
      expectProtocolError(() => {
        validateArgv(Array<string>(MAX_ARGV_ITEMS + 1).fill(""));
      }, "ARGV_TOO_MANY");

      // Exact 8192 UTF-8 bytes (ASCII and multibyte) vs 8193 bytes
      expect(() => {
        validateArgv(["a".repeat(MAX_ARGV_BYTES)]);
      }).not.toThrow();
      expectProtocolError(() => {
        validateArgv(["a".repeat(MAX_ARGV_BYTES + 1)]);
      }, "ARGV_TOO_LARGE");

      // 2730 * 3 + 2 = 8192 bytes; +1 byte -> 8193 bytes
      expect(() => {
        validateArgv(["界".repeat(2_730), "ab"]);
      }).not.toThrow();
      expectProtocolError(() => {
        validateArgv(["界".repeat(2_730), "abc"]);
      }, "ARGV_TOO_LARGE");

      // Compact JSON boundary: 4606 double quotes -> [" + 4606 * 2 + "] = 9216 bytes
      expect(() => {
        validateArgv(['"'.repeat(4_606)]);
      }).not.toThrow();
      expectProtocolError(() => {
        validateArgv([`${'"'.repeat(4_606)}a`]);
      }, "ARGV_JSON_TOO_LARGE");

      // NUL, lone surrogate, sparse array, non-array, non-string
      expectProtocolError(() => {
        validateArgv(["ok", "bad\0arg"]);
      }, "INVALID_ARGV");
      expectProtocolError(() => {
        validateArgv(["bad\uD800"]);
      }, "INVALID_ARGV");

      const sparse = new Array<string>(2);
      sparse[0] = "present";
      expectProtocolError(() => {
        validateArgv(sparse);
      }, "INVALID_ARGV");

      expectProtocolError(() => {
        validateArgv("not-an-array" as unknown as string[]);
      }, "INVALID_ARGV");
      expectProtocolError(() => {
        validateArgv([123 as unknown as string]);
      }, "INVALID_ARGV");

      // Throwing getter on dense array index must normalize to INVALID_ARGV without leaking marker.
      const argvMarker = "SECRET_ARGV_MARKER_4421";
      const throwingArgv: string[] = ["ok"];
      Object.defineProperty(throwingArgv, 0, {
        enumerable: true,
        get: () => {
          throw new Error(argvMarker);
        },
      });
      expectProtocolError(
        () => {
          validateArgv(throwingArgv);
        },
        "INVALID_ARGV",
        argvMarker,
      );

      // Throwing Proxy on array length/isArray must also normalize to INVALID_ARGV without leaking marker.
      const proxyMarker = "SECRET_PROXY_MARKER_7731";
      const throwingProxy = new Proxy([] as string[], {
        get: (_target, prop) => {
          if (prop === "length") {
            throw new Error(proxyMarker);
          }
          return undefined;
        },
      });
      expectProtocolError(
        () => {
          validateArgv(throwingProxy);
        },
        "INVALID_ARGV",
        proxyMarker,
      );

      // Caller-thrown AppProtocolError from dense index getter or Proxy length trap must normalize to fresh INVALID_ARGV.
      const forgedArgvMarker = "FORGED_ARGV_PROTOCOL_ERROR_6234";
      const forgedArgv: string[] = ["ok"];
      Object.defineProperty(forgedArgv, 0, {
        enumerable: true,
        get: () => {
          const forged = new AppProtocolError("FRAME_TOO_LARGE");
          forged.message = forgedArgvMarker;
          throw forged;
        },
      });
      expectProtocolError(
        () => {
          validateArgv(forgedArgv);
        },
        "INVALID_ARGV",
        forgedArgvMarker,
      );

      const forgedProxyMarker = "FORGED_PROXY_PROTOCOL_ERROR_8345";
      const forgedProxy = new Proxy([] as string[], {
        get: (_target, prop) => {
          if (prop === "length") {
            const forged = new AppProtocolError("ARGV_TOO_MANY");
            forged.message = forgedProxyMarker;
            throw forged;
          }
          return undefined;
        },
      });
      expectProtocolError(
        () => {
          validateArgv(forgedProxy);
        },
        "INVALID_ARGV",
        forgedProxyMarker,
      );
    });
  },
);
