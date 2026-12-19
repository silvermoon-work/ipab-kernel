import { KernelProtocolError } from "./errors.js";

type Check = (value: unknown) => boolean;

function closed(fields: Record<string, Check>): Check {
  const entries = Object.entries(fields);
  return (value) => value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === entries.length &&
    entries.every(([key, check]) => Object.hasOwn(value, key) && check((value as Record<string, unknown>)[key]));
}

const oneOf = (...checks: Check[]): Check => (value) => checks.some((check) => check(value));
const literal = (...values: unknown[]): Check => (value) => values.includes(value);
const nullable = (check: Check): Check => oneOf(literal(null), check);
const list = (check: Check): Check => (value) => Array.isArray(value) && value.every(check);
const text: Check = (value) => typeof value === "string";
const bool: Check = (value) => typeof value === "boolean";
const uint: Check = (value) => typeof value === "number" && Number.isInteger(value) &&
  value >= 0 && value <= 0xffffffff;
const u64: Check = (value) => typeof value === "string" && /^(0|[1-9]\d{0,19})$/.test(value) &&
  BigInt(value) <= 0xffffffffffffffffn;
const id: Check = (value) => typeof value === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const cursor: Check = (value) => typeof value === "string" &&
  /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}:/.test(value) && u64(value.slice(37));
const time: Check = (value) => typeof value === "string" && value.length === 24 &&
  Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
const bytes: Check = (value) => typeof value === "string" &&
  Buffer.from(value, "base64url").toString("base64url") === value;
const cid: Check = (value) => typeof value === "string" && /^b[a-z2-7]+$/.test(value);
const empty = closed({});
const receipt = closed({ cid, protectedUntil: time });
const node = oneOf(
  closed({ kind: literal("file"), size: u64 }),
  closed({ kind: literal("block"), codec: literal("raw"), size: u64 }),
  closed({ kind: literal("directory"), entries: u64, invalidManifest: bool }),
  closed({
    kind: literal("bundle"), entries: u64, tid: cid, manifestCid: cid,
    manifest: closed({ title: text, description: text, entry: text, type: text, preview: nullable(text) }),
  })
);
const entry = closed({ name: text, cid, kind: literal("file", "block", "directory", "bundle") });
const exit = oneOf(
  closed({ kind: literal("code"), code: uint }),
  closed({ kind: literal("signal"), signal: uint }),
  closed({ kind: literal("killed", "unknown") })
);
const state = oneOf(
  closed({ kind: literal("running", "stopping") }),
  closed({ kind: literal("exited"), endedAt: time, exit })
);
const processInfo = closed({ sessionId: id, appCid: cid, argv: list(text), startedAt: time, state });
const snapshot = closed({ process: processInfo, cursor });
const payload = closed({ data: bytes });
const authority = closed({ root: bytes, generation: u64, epoch: u64, roster: nullable(text) });

const responses: Record<string, Check> = {
  "/v1/kernel/ping": empty,
  "/v1/kernel/inspect": closed({
    headCid: cid, cursor, abiVersion: text, deviceId: id,
    implementation: closed({ name: text, version: text }),
  }),
  "/v1/content/inspect": closed({ rootCid: cid, cid, node }),
  "/v1/content/list": closed({ rootCid: cid, cid, entries: list(entry), next: nullable(text) }),
  "/v1/content/probe": closed({ states: list(literal("complete", "partial", "missing")), protectedUntil: time }),
  "/v1/content/commit": closed({ headCid: cid, previousHead: cid, cursor }),
  "/v1/content/file": receipt,
  "/v1/content/car": receipt,
  "/v1/session/start": snapshot,
  "/v1/session/inspect": snapshot,
  "/v1/session/list": closed({ processes: list(processInfo), cursor }),
  "/v1/session/stop": snapshot,
  "/v1/session/kill": snapshot,
  "/v1/session/request": payload,
  "/v1/session/notify": empty,
  "/v1/session/readLogs": closed({ first: u64, next: u64, end: u64, data: bytes, cursor }),
  "/v1/trust/inspect": authority,
  "/v1/trust/install": authority,
  "/v1/trust/evaluate": closed({ trusted: bool, epoch: u64, barrier: bytes }),
  "/v1/trust/apply": closed({ changed: bool }),
  "/v1/trust/list": closed({ epoch: u64, records: list(text), next: nullable(bytes), revision: u64 }),
};

export function validateSuccess<T>(path: string, value: unknown): T {
  if (!responses[path]?.(value)) throw new KernelProtocolError(`Malformed success response for ${path}`, 200);
  return value as T;
}

const events: Record<string, Check> = {
  "content.headChanged": closed({ previousHead: cid, headCid: cid }),
  "session.stateChanged": processInfo,
  "session.message": closed({ sessionId: id, payload }),
  "session.log": closed({ sessionId: id, offset: u64, data: bytes }),
  "trust.changed": closed({ revision: u64, epoch: u64, generation: u64 }),
  "events.checkpoint": empty,
};

export function validateEvent(event: string, watermark: string, data: unknown): void {
  if (!cursor(watermark) || !Object.hasOwn(events, event) || !events[event]?.(data)) {
    throw new KernelProtocolError("Invalid SSE cursor, event name or data");
  }
}
