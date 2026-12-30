// Pure ABI 2.0.0 wire validation; not exported by the client entry point.
import { ERROR_CODE_HTTP_STATUS, ROOT_GC_ERRORS, isErrorCode, type ErrorCode } from "./error-codes.js";
import type { Detail, Failure } from "./errors.js";
import type { ControlOperations, EventName, KernelSseEvent, Receipt, Target } from "./types.js";
import {
  MAX_CONTROL_REQUEST_BYTES, MAX_ERROR_RESPONSE_BYTES, MAX_JSON_SUCCESS_BYTES,
  parseStrictJson, StrictJsonError,
} from "./json.js";

export const ABI_VERSION = "2.0.0";
export const MAX_ROOTS = 1024;
export const MAX_ROOT_WAITERS = 64;

const controls = [
  "kernel.ping", "kernel.inspect", "root.create", "root.inspect", "root.list", "root.renew",
  "root.delete", "content.inspect", "content.list", "content.commit", "content.probe", "gc.run",
  "session.start", "session.inspect", "session.list", "session.stop", "session.kill",
  "session.request", "session.notify", "session.readLogs", "trust.inspect", "trust.install",
  "trust.evaluate", "trust.apply", "trust.list",
] as const;
export type Control = keyof ControlOperations;
type Operation = Control | "content.file" | "content.car" | "content.uploadFile" | "content.uploadCar" | "events";
export const controlPath = (operation: Control): string => `/v2/${operation.replace(".", "/")}`;
const controlRoutes = new Map(controls.map((name) => [controlPath(name), name]));

export { ROOT_GC_ERRORS as newErrors };
type Rejection = { ok: false; status: number; code: ErrorCode; allow?: string };
const invalid: Rejection = { ok: false, status: 400, code: "protocol.invalidRequest" };
const tooLarge: Rejection = { ok: false, status: 413, code: "protocol.tooLarge" };
const invalidEnvelope = { ok: false, reason: "invalidEnvelope" } as const;

export function route(method: string, target: string): { ok: true; operation: Operation } | Rejection {
  const path = target.split("?", 1)[0]!;
  let operation: Operation | undefined;
  let allow = "POST";
  switch (path) {
    case "/v2/events": operation = "events"; allow = "GET"; break;
    case "/v2/content/file": operation = method === "POST" ? "content.uploadFile" : "content.file"; allow = "GET, POST"; break;
    case "/v2/content/car": operation = method === "POST" ? "content.uploadCar" : "content.car"; allow = "GET, POST"; break;
    default: operation = controlRoutes.get(path);
  }
  if (!operation) return { ok: false, status: 404, code: "protocol.unknownRoute" };
  if (!allow.split(", ").includes(method)) return { ok: false, status: 405, code: "protocol.wrongMethod", allow };
  return { ok: true, operation };
}

type Obj = Record<string, unknown>;
type Check = (v: unknown) => boolean;
const obj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const closed = (fields: Record<string, Check>) => (v: unknown): v is Obj =>
  obj(v) && Object.keys(v).length === Object.keys(fields).length &&
  Object.entries(fields).every(([key, check]) => Object.hasOwn(v, key) && check(v[key]));
const is = (...values: unknown[]): Check => (v) => values.includes(v);
const either = (...checks: Check[]): Check => (v) => checks.some((check) => check(v));
const nullable = (check: Check): Check => (v) => v === null || check(v);
const many = (check: Check, min = 0, max = Infinity): Check =>
  (v) => Array.isArray(v) && v.length >= min && v.length <= max && v.every(check);
const integer = (min: number, max: number): Check =>
  (v) => typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
const text = (v: unknown): v is string => typeof v === "string";
const bool: Check = (v) => typeof v === "boolean";
const uint = integer(0, 0xffffffff);
const ttl = integer(1000, 900000);
const u64: Check = (v) => text(v) && /^(?:0|[1-9]\d{0,19})(?![\s\S])/.test(v) && BigInt(v) <= 0xffffffffffffffffn;
const id: Check = (v) => text(v) && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![\s\S])/.test(v);
export const cursor = (v: unknown): v is string => text(v) && v[36] === ":" && id(v.slice(0, 36)) && u64(v.slice(37));
const time: Check = (v) => text(v) && v.length === 24 && Number.isFinite(Date.parse(v)) && new Date(v).toISOString() === v;
const bytes: Check = (v) => text(v) && Buffer.from(v, "base64url").toString("base64url") === v;
const keyId: Check = (v) => text(v) && v.length === 43 && bytes(v);
const rootId: Check = (v) => v === "main" || id(v);

export function cidBytes(v: unknown): Buffer | undefined {
  if (!text(v) || !/^b[a-z2-7]{58}(?![\s\S])/.test(v)) return;
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let buffered = 0;
  let bits = 0;
  const decoded: number[] = [];
  for (const char of v.slice(1)) {
    buffered = (buffered << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      decoded.push(buffered >> bits);
      buffered &= (1 << bits) - 1;
    }
  }
  if (buffered === 0 && decoded.length === 36 && decoded[0] === 1 && decoded[2] === 0x12 && decoded[3] === 32) {
    return Buffer.from(decoded);
  }
}
export const cid = (v: unknown): v is string => [0x55, 0x70].includes(cidBytes(v)?.[1] ?? -1);
const tid: Check = (v) => cidBytes(v)?.[1] === 0x71;
const segment: Check = (v) => text(v) && v.length > 0 && Buffer.byteLength(v) <= 255 &&
  v !== "." && v !== ".." && !/[\\/\p{Cc}]/u.test(v) && v.normalize("NFC") === v;
const path: Check = (v) => {
  if (v === "/") return true;
  if (!text(v) || !v.startsWith("/") || Buffer.byteLength(v) > 4096) return false;
  const parts = v.slice(1).split("/");
  return parts.length <= 256 && parts.every(segment);
};
const empty = closed({});
const rootTarget = closed({ rootId, path });
const cidTarget = closed({ cid, path });
export const target = (v: unknown): v is Target => rootTarget(v) || cidTarget(v);
const condition = either(closed({ kind: is("any", "absent") }), closed({ kind: is("equal"), cid }));
const change = either(closed({ kind: is("bind"), path, cid, expect: condition }),
  closed({ kind: is("remove"), path, expect: condition }));
const head = { rootId, previousHead: cid, headCid: cid };
const rootFields = { rootId, headCid: cid, expiresAt: nullable(time) };
const root: Check = (v) => closed(rootFields)(v) && (v.rootId !== "main" || v.expiresAt === null);
const rootSnapshot: Check = (v) => closed({ ...rootFields, cursor })(v) && (v.rootId !== "main" || v.expiresAt === null);
const payload = closed({ data: (v) => text(v) && bytes(v) && Buffer.from(v, "base64url").length <= 65536 });
const sessionId = closed({ sessionId: id });
const argv = (v: unknown): boolean => Array.isArray(v) && v.length <= 256 &&
  v.every((item) => text(item) && !item.includes("\0")) &&
  v.reduce((total, item) => total + Buffer.byteLength(item), 0) <= 8192 &&
  Buffer.byteLength(JSON.stringify(v)) <= 9216;
const signed: Check = (v) => {
  if (!text(v) || Buffer.byteLength(v) > 65536) return false;
  const parts = v.split(".");
  return parts.length === 3 && parts.every((part) => part.length > 0 && bytes(part)) &&
    Buffer.from(parts[2]!, "base64url").length === 64;
};

const requests: Record<Control, Check> = {
  "kernel.ping": empty, "kernel.inspect": empty, "root.list": empty, "gc.run": empty,
  "root.create": closed({ initialCid: nullable(cid), ttlMs: nullable(ttl) }),
  "root.inspect": closed({ rootId }),
  "root.renew": closed({ rootId, ttlMs: ttl }),
  "root.delete": closed({ rootId }),
  "content.inspect": closed({ target }),
  "content.list": closed({ target, after: nullable(segment), limit: integer(1, 1024) }),
  "content.commit": (v) => {
    if (!closed({ rootId, expectedHead: nullable(cid), changes: many(change, 1, 1024) })(v) ||
        !Array.isArray(v.changes)) return false;
    const paths = new Set<string>();
    for (const item of v.changes) {
      if (item.path === "/" || paths.has(item.path)) return false;
      paths.add(item.path);
    }
    for (const p of paths) {
      for (let slash = p.indexOf("/", 1); slash !== -1; slash = p.indexOf("/", slash + 1)) {
        if (paths.has(p.slice(0, slash))) return false;
      }
    }
    return true;
  },
  "content.probe": closed({ cids: many(cid, 1, 4096) }),
  "session.start": closed({ appCid: cid, argv }),
  "session.inspect": sessionId, "session.stop": sessionId, "session.kill": sessionId,
  "session.list": empty,
  "session.request": closed({ sessionId: id, payload, timeoutMilliseconds: integer(1, 120000) }),
  "session.notify": closed({ sessionId: id, payload }),
  "session.readLogs": closed({ sessionId: id, offset: nullable(u64), limit: integer(1, 262144) }),
  "trust.inspect": empty,
  "trust.install": closed({ roster: signed }),
  "trust.evaluate": closed({ appCid: cid, deviceId: id }),
  "trust.apply": closed({ decision: signed }),
  "trust.list": closed({ appCid: cid, deviceId: nullable(id), after: nullable(keyId), limit: integer(1, 16) }),
};

// Reject values JSON.stringify would drop, invoke, or silently coerce.
export function jsonData(value: unknown, ancestors = new Set<object>()): boolean {
  if (value === null || typeof value === "boolean" || typeof value === "string") return true;
  if (typeof value === "number") return Number.isFinite(value);
  if (typeof value !== "object" || ancestors.has(value)) return false;
  const array = Array.isArray(value);
  const proto = Object.getPrototypeOf(value);
  if (array ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) return false;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (array && keys.length !== value.length + 1) return false;
  ancestors.add(value);
  const valid = keys.every((key, index) => {
    if (array && key === "length") return true;
    if (typeof key !== "string" || (array && key !== String(index))) return false;
    const descriptor = descriptors[key]!;
    return descriptor.enumerable && "value" in descriptor && jsonData(descriptor.value, ancestors);
  });
  ancestors.delete(value);
  return valid;
}

export const validControl = (op: Control, value: unknown): boolean => jsonData(value) && requests[op](value);

function query(raw: string): Obj | undefined {
  // RFC 3986 query: pchar plus '/' and '?'; decodeURIComponent checks %HH and UTF-8.
  if (/[^A-Za-z0-9._~!$&'()*+,;=:@/?%-]/.test(raw)) return;
  const params: Obj = Object.create(null);
  for (const pair of raw.split("&")) {
    const at = pair.indexOf("=");
    if (at < 0) return;
    try {
      const key = decodeURIComponent(pair.slice(0, at));
      const value = decodeURIComponent(pair.slice(at + 1));
      if (!value || Object.hasOwn(params, key)) return;
      params[key] = value;
    } catch (error) {
      if (error instanceof URIError) return;
      throw error;
    }
  }
  return params;
}

const exit = either(closed({ kind: is("code"), code: uint }), closed({ kind: is("signal"), signal: uint }),
  closed({ kind: is("killed", "unknown") }));
const state = either(closed({ kind: is("running", "stopping") }), closed({ kind: is("exited"), endedAt: time, exit }));
const processInfo = closed({ sessionId: id, appCid: cid, argv, startedAt: time, state });
const events: Record<EventName, Check> = {
  "content.headChanged": (v) => closed(head)(v) && v.headCid !== v.previousHead,
  "session.stateChanged": processInfo,
  "session.message": closed({ sessionId: id, payload }),
  "session.log": closed({ sessionId: id, offset: u64,
    data: (v) => text(v) && bytes(v) && Buffer.from(v, "base64url").length <= 16384 }),
  "trust.changed": closed({ revision: u64, epoch: u64, generation: u64 }),
  "events.checkpoint": empty,
};
const eventName = (name: string): name is EventName => Object.hasOwn(events, name);
const topic: Check = (v) => text(v) && (Object.hasOwn(events, v) ||
  ["content.*", "session.*", "trust.*", "events.*"].includes(v));

function filter(raw: unknown, check: Check): "*" | string[] | undefined {
  if (!text(raw)) return;
  if (raw === "*") return raw;
  const items = raw.split(",");
  if (items.length <= 128 && items.every(check)) return items;
}

type Body = string | Uint8Array;
function parse(body: Body, limit: number): unknown {
  try {
    return parseStrictJson(body, limit);
  } catch (error) {
    if (error instanceof StrictJsonError) return undefined;
    throw error;
  }
}

export function request(method: string, rawTarget: string, body?: Body) {
  const resolved = route(method, rawTarget);
  if (!resolved.ok) return resolved;
  const { operation } = resolved;
  if (rawTarget.includes("#")) return invalid;
  const at = rawTarget.indexOf("?");
  const rawQuery = at < 0 ? undefined : rawTarget.slice(at + 1);
  if (operation === "content.file" || operation === "content.car" || operation === "events") {
    if (rawQuery === undefined || body !== undefined) return invalid;
    const params = query(rawQuery);
    if (!params) return invalid;
    if (operation !== "events") return target(params) ? { ...resolved, params: { ...params } } : invalid;
    if (!closed({ topics: text, sessions: text, roots: text })(params)) return invalid;
    const topics = filter(params.topics, topic);
    const sessions = filter(params.sessions, id);
    const roots = filter(params.roots, rootId);
    return topics && sessions && roots ? { ...resolved, params: { topics, sessions, roots } } : invalid;
  }
  if (rawQuery !== undefined) return invalid;
  if (operation === "content.uploadFile" || operation === "content.uploadCar") {
    return body === undefined ? { ...resolved, params: {} } : invalid;
  }
  if (body === undefined) return invalid;
  if (Buffer.byteLength(body) > MAX_CONTROL_REQUEST_BYTES) return tooLarge;
  const params = parse(body, MAX_CONTROL_REQUEST_BYTES);
  if (obj(params) && operation === "content.commit" && closed({ rootId, expectedHead: nullable(cid), changes: many(change) })(params)
      && Array.isArray(params.changes) && params.changes.length > 1024) return tooLarge;
  if (obj(params) && operation === "content.probe" && Array.isArray(params.cids) && params.cids.length > 4096) return tooLarge;
  return requests[operation](params) ? { ...resolved, params } : invalid;
}

const semver: Check = (v) => text(v) &&
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][\w-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][\w-]*))*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?(?![\s\S])/.test(v) && !v.includes("_");
const receipt = closed({ cid, protectedUntil: time });
const snapshot = closed({ process: processInfo, cursor });
const authority = closed({ root: keyId, generation: u64, epoch: u64, roster: nullable(signed) });
const resolvedFields = { rootCid: cid, cid };
const node = either(
  closed({ kind: is("file"), size: u64 }),
  closed({ kind: is("block"), codec: is("raw"), size: u64 }),
  closed({ kind: is("directory"), entries: u64, invalidManifest: bool }),
  closed({ kind: is("bundle"), entries: u64, tid, manifestCid: cid,
    manifest: closed({ title: text, description: text, entry: text, type: text, preview: nullable(text) }) }),
);
const entry = closed({ name: segment, cid, kind: is("file", "block", "directory", "bundle") });
const page = closed({ ...resolvedFields, entries: many(entry, 0, 1024), next: nullable(segment) });
const validPage: Check = (v) => {
  if (!page(v) || !Array.isArray(v.entries)) return false;
  let last: Buffer | undefined;
  for (const item of v.entries) {
    const name = Buffer.from(item.name, "utf8");
    if (last && last.compare(name) >= 0) return false;
    last = name;
  }
  return v.next === null || v.next === v.entries.at(-1)?.name;
};
type Results = { [K in Control]: ControlOperations[K][1] } & {
  "content.uploadFile": Receipt;
  "content.uploadCar": Receipt;
};
const responses: Record<keyof Results, Check> = {
  "kernel.ping": empty,
  "kernel.inspect": closed({ abiVersion: is(ABI_VERSION), implementation: closed({ name: text, version: semver }), deviceId: id, cursor }),
  "root.create": (v) => obj(v) && rootSnapshot(v) && v.rootId !== "main",
  "root.inspect": rootSnapshot,
  "root.renew": (v) => obj(v) && rootSnapshot(v) && v.rootId !== "main" && v.expiresAt !== null,
  "root.delete": empty,
  "root.list": (v) => closed({ roots: many(root, 1, MAX_ROOTS), cursor })(v) && Array.isArray(v.roots) &&
    v.roots.some((r) => r.rootId === "main") && v.roots.every((r, i, roots) => i === 0 || roots[i - 1].rootId < r.rootId),
  "content.commit": closed({ ...head, cursor }),
  "content.inspect": closed({ ...resolvedFields, node }),
  "content.list": validPage,
  "content.probe": closed({ states: many(is("missing", "partial", "complete")), protectedUntil: time }),
  "content.uploadFile": receipt, "content.uploadCar": receipt,
  "gc.run": closed({ generation: u64, markedBlocks: u64, sweptBlocks: u64, reclaimedBytes: u64, skippedNewBlocks: u64 }),
  "session.start": snapshot, "session.inspect": snapshot, "session.stop": snapshot, "session.kill": snapshot,
  "session.list": closed({ processes: many(processInfo), cursor }), "session.request": payload, "session.notify": empty,
  "session.readLogs": closed({ first: u64, next: u64, end: u64, data: bytes, cursor }),
  "trust.inspect": authority, "trust.install": authority,
  "trust.evaluate": closed({ trusted: bool, epoch: u64, barrier: keyId }),
  "trust.apply": closed({ changed: bool }),
  "trust.list": closed({ epoch: u64, records: many(signed), next: nullable(keyId), revision: u64 }),
};

const responseOperation = (name: string): name is keyof Results => Object.hasOwn(responses, name);
function validResult<K extends keyof Results>(operation: K, value: unknown): value is Results[K] {
  return responses[operation](value);
}
export function success<K extends keyof Results>(operation: K, body: Body):
  { ok: true; value: Results[K] } | typeof invalidEnvelope;
export function success(operation: string, body: Body): { ok: true; value: unknown } | typeof invalidEnvelope;
export function success(operation: string, body: Body): { ok: true; value: unknown } | typeof invalidEnvelope {
  const value = parse(body, MAX_JSON_SUCCESS_BYTES);
  return responseOperation(operation) && validResult(operation, value)
    ? { ok: true, value } : invalidEnvelope;
}

export function validExchange(operation: Control, input: unknown, output: unknown): boolean {
  if (!obj(input) || !obj(output)) return false;
  const resolved = () => target(input.target) && (input.target.cid === undefined || input.target.cid === output.rootCid) &&
    (input.target.path !== "/" || output.rootCid === output.cid);
  switch (operation) {
    case "root.inspect":
    case "root.renew":
      return input.rootId === output.rootId;
    case "root.create":
      return (input.initialCid === null || input.initialCid === output.headCid) &&
        (input.ttlMs === null) === (output.expiresAt === null);
    case "content.commit":
      return input.rootId === output.rootId &&
        (input.expectedHead === null || input.expectedHead === output.previousHead);
    case "content.probe":
      return Array.isArray(input.cids) && Array.isArray(output.states) && input.cids.length === output.states.length;
    case "content.list": {
      const after = text(input.after) ? Buffer.from(input.after) : undefined;
      return Array.isArray(output.entries) && typeof input.limit === "number" &&
        output.entries.length <= input.limit && (output.next === null || output.entries.length === input.limit) &&
        (!after || output.entries.every((entry) => Buffer.compare(Buffer.from(entry.name), after) > 0)) && resolved();
    }
    case "content.inspect":
      return resolved();
    default:
      return true;
  }
}

export function event(name: string, body: Body) {
  const value = parse(body, MAX_JSON_SUCCESS_BYTES);
  return eventName(name) && events[name](value) ? { ok: true, value } : invalidEnvelope;
}

function validFrame(frame: { id: string; event: EventName; data: unknown }): frame is KernelSseEvent {
  return cursor(frame.id) && events[frame.event](frame.data);
}
export function decodeEvent(id: string, name: string, body: Body): KernelSseEvent | undefined {
  if (!eventName(name)) return;
  const frame = { id, event: name, data: parse(body, MAX_JSON_SUCCESS_BYTES) };
  if (validFrame(frame)) return frame;
}
const details: Partial<Record<ErrorCode, Check>> = {
  "content.headConflict": closed({ kind: is("head"), actual: cid }),
  "content.pathConflict": closed({ kind: is("path"), index: uint, actual: nullable(cid) }),
  "content.incomplete": closed({ kind: is("missing"), cids: many(cid, 0, 64) }),
  "events.invalidCursor": closed({ kind: is("cursor"), earliest: cursor, current: cursor }),
  "trust.generationConflict": closed({ kind: is("authority"), generation: u64, epoch: u64 }),
  "trust.epochConflict": closed({ kind: is("authority"), generation: u64, epoch: u64 }),
};
const field = nullable(closed({ kind: is("field"),
  pointer: (v) => text(v) && /^(?:\/(?:[^~]|~[01])*)?(?![\s\S])/.test(v) }));

function validDetail(code: ErrorCode, detail: unknown): detail is Detail | null {
  return Object.hasOwn(ROOT_GC_ERRORS, code) ? detail === null : (details[code] ?? field)(detail);
}

export function failure(status: number, body: Body): { ok: true; status: number; value: Failure } | typeof invalidEnvelope {
  const value = parse(body, MAX_ERROR_RESPONSE_BYTES);
  if (!closed({ error: closed({ code: text, message: text, detail: () => true }) })(value) || !obj(value.error)) {
    return invalidEnvelope;
  }
  const { code, message, detail } = value.error;
  if (!isErrorCode(code) || !text(message) || ERROR_CODE_HTTP_STATUS[code] !== status || !validDetail(code, detail)) {
    return invalidEnvelope;
  }
  return { ok: true, status, value: { error: { code, message, detail } } };
}

export function delivers(params: unknown, name: string, data: unknown): boolean {
  if (name === "events.checkpoint") return true;
  if (!obj(params) || !obj(data)) return false;
  const domain = name.split(".", 1)[0];
  const matches = (filter: unknown, value: unknown) => filter === "*" || Array.isArray(filter) && filter.includes(value);
  return (matches(params.topics, name) || matches(params.topics, `${domain}.*`)) &&
    (domain !== "session" || matches(params.sessions, data.sessionId)) &&
    (name !== "content.headChanged" || matches(params.roots, data.rootId));
}
