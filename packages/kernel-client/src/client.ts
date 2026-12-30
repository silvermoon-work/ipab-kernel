import http, { type IncomingMessage } from "node:http";
import path from "node:path";
import { Readable } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import { verifyCar } from "./car.js";
import { deriveEndpoint } from "./endpoint.js";
import {
  KernelProtocolError,
  parseFailureEnvelope,
} from "./errors.js";
import {
  MAX_ERROR_RESPONSE_BYTES,
  MAX_JSON_SUCCESS_BYTES,
} from "./json.js";
import { buildTargetQuery, formatRangeHeader } from "./range.js";
import { SseFrameParser, buildEventsQuery } from "./sse.js";
import { cid, controlPath, cursor, delivers, request, success, validControl, validExchange, type Control } from "./v2.js";
import type {
  Authority,
  Availability,
  ContentCommitRequest,
  ContentCommitResponse,
  ContentInspectRequest,
  ContentListRequest,
  ContentProbeRequest,
  ControlOperations,
  DownloadCarOptions,
  DownloadCarResult,
  DownloadFileOptions,
  DownloadFileResult,
  Empty,
  Evidence,
  GcReport,
  Inspection,
  KernelInfo,
  KernelSseEvent,
  LogWindow,
  Page,
  Payload,
  Receipt,
  RootCreateRequest,
  RootIdRequest,
  RootListResponse,
  RootRenewRequest,
  RootSnapshot,
  SessionIdRequest,
  SessionListResponse,
  SessionNotifyRequest,
  SessionReadLogsRequest,
  SessionRequestParams,
  SessionStartRequest,
  Snapshot,
  SubscribeEventsOptions,
  TrustApplyRequest,
  TrustApplyResponse,
  TrustEvaluateRequest,
  TrustInstallRequest,
  TrustListRequest,
  Verdict,
} from "./types.js";

const MEDIA_TYPE_JSON = "application/json";
const MEDIA_TYPE_OCTET_STREAM = "application/octet-stream";
const MEDIA_TYPE_CAR_V1 = "application/vnd.ipld.car; version=1";
const MEDIA_TYPE_SSE = "text/event-stream";

export type KernelClientOptions =
  | { stateDir: string; endpoint?: never }
  | { endpoint: string; stateDir?: never };

export interface CallOptions {
  signal?: AbortSignal;
}

interface IpcRequest {
  method: string;
  path: string;
  headers: http.OutgoingHttpHeaders;
  signal?: AbortSignal;
  streaming?: boolean;
}

class PipeBusyBeforeConnect extends Error {}

function checkOptions(options: unknown, ...keys: string[]): void {
  if (options === null || typeof options !== "object" || Array.isArray(options) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(options))) {
    throw new KernelProtocolError("Expected a plain options object");
  }
  for (const key of Reflect.ownKeys(options)) {
    const descriptor = Object.getOwnPropertyDescriptor(options, key);
    if (typeof key !== "string" || (!keys.includes(key) && key !== "signal") ||
        !descriptor?.enumerable || !("value" in descriptor) ||
        (key === "signal" && descriptor.value !== undefined && !(descriptor.value instanceof AbortSignal))) {
      throw new KernelProtocolError("Invalid local IPC options");
    }
  }
}

function headerStr(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const val = headers[name.toLowerCase()];
  if (typeof val === "string") return val;
  if (Array.isArray(val)) return val[0];
  return undefined;
}

function mediaTypeMatches(contentType: string | undefined, expected: string): boolean {
  if (!contentType) return false;
  const base = contentType.split(";")[0]?.trim().toLowerCase();
  const expectedBase = expected.split(";")[0]?.trim().toLowerCase();
  return base === expectedBase;
}

function matchesTarget(fixed: string | undefined, path: string, root: string, node: string): boolean {
  return (fixed === undefined || fixed === root) && (path !== "/" || root === node);
}

function matchesRange(sent: unknown, returned: RegExpExecArray): boolean {
  const expected = typeof sent === "string" && /^bytes=(\d*)-(\d*)$/i.exec(sent.trim());
  if (!expected || (!expected[1] && !expected[2])) return false;
  const start = BigInt(returned[1]!);
  const end = BigInt(returned[2]!);
  const size = BigInt(returned[3]!);
  const min = (a: bigint, b: bigint) => a < b ? a : b;
  if (!expected[1]) return BigInt(expected[2]!) > 0n && end === size - 1n &&
    start === size - min(size, BigInt(expected[2]!));
  return start === BigInt(expected[1]) &&
    end === (expected[2] ? min(BigInt(expected[2]), size - 1n) : size - 1n);
}

async function readBoundedBuffer(res: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of res) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buf.length;
    if (total > maxBytes) {
      res.destroy();
      throw new KernelProtocolError(
        `Response body exceeded maximum allowed size (${maxBytes} bytes)`,
        res.statusCode
      );
    }
    chunks.push(buf);
  }
  if (!res.complete || res.rawTrailers.length) throw new KernelProtocolError("Incomplete or trailed HTTP response", res.statusCode);
  return Buffer.concat(chunks, total);
}

async function failResponse(res: IncomingMessage): Promise<never> {
  if (!mediaTypeMatches(res.headers["content-type"], MEDIA_TYPE_JSON) || !res.headers["content-length"]) {
    res.destroy();
    throw new KernelProtocolError("Expected a length-framed JSON Failure response", res.statusCode);
  }
  throw parseFailureEnvelope(await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES), res.statusCode ?? 0, res.headers);
}

async function readJsonResponse(res: IncomingMessage): Promise<Buffer> {
  if (res.statusCode !== 200) return failResponse(res);
  if (!mediaTypeMatches(res.headers["content-type"], MEDIA_TYPE_JSON) || !res.headers["content-length"]) {
    res.destroy();
    throw new KernelProtocolError("Expected a length-framed JSON success response", res.statusCode);
  }
  return readBoundedBuffer(res, MAX_JSON_SUCCESS_BYTES);
}

function validateFraming(res: IncomingMessage): boolean {
  const headers = res.headersDistinct;
  for (const key of ["content-length", "transfer-encoding", "content-type", "etag",
    "accept-ranges", "content-range", "ipab-root-cid", "ipab-node-cid", "allow"]) {
    if ((headers[key]?.length ?? 0) > 1) return false;
  }
  return !headers.trailer && (headers["transfer-encoding"]
    ? res.headers["transfer-encoding"]?.toLowerCase() === "chunked" && !headers["content-length"]
    : !!headers["content-length"]);
}

function completedStream(res: IncomingMessage, carRoot?: string): Readable {
  const body = (async function* () {
    try {
      yield* res;
      if (!res.complete || res.rawTrailers.length) throw new KernelProtocolError("Incomplete or trailed HTTP response", res.statusCode);
    } finally {
      res.destroy();
    }
  })();
  const stream = Readable.from(carRoot === undefined ? body : verifyCar(body, carRoot), { objectMode: false });
  const destroy = stream._destroy.bind(stream);
  stream._destroy = (error, finish) => {
    // Interrupt a pending socket read before Readable.from waits for the iterator to return.
    res.destroy();
    destroy(error, finish);
  };
  res.on("error", (error) => stream.destroy(error));
  stream.on("error", () => {});
  return stream;
}

/**
 * Zero-dependency local IPC HTTP/1.1 client for the IPAB 2.0.0 microkernel ABI.
 */
export class KernelClient {
  readonly endpoint: string;

  readonly kernel: {
    ping: (options?: CallOptions) => Promise<Empty>;
    inspect: (options?: CallOptions) => Promise<KernelInfo>;
  };

  readonly root: {
    create: (req: RootCreateRequest, options?: CallOptions) => Promise<RootSnapshot>;
    inspect: (req: RootIdRequest, options?: CallOptions) => Promise<RootSnapshot>;
    list: (options?: CallOptions) => Promise<RootListResponse>;
    renew: (req: RootRenewRequest, options?: CallOptions) => Promise<RootSnapshot>;
    delete: (req: RootIdRequest, options?: CallOptions) => Promise<Empty>;
  };

  readonly gc: { run: (req?: Empty, options?: CallOptions) => Promise<GcReport> };

  readonly content: {
    inspect: (req: ContentInspectRequest, options?: CallOptions) => Promise<Inspection>;
    list: (req: ContentListRequest, options?: CallOptions) => Promise<Page>;
    probe: (req: ContentProbeRequest, options?: CallOptions) => Promise<Availability>;
    commit: (req: ContentCommitRequest, options?: CallOptions) => Promise<ContentCommitResponse>;
  };

  readonly session: {
    start: (req: SessionStartRequest, options?: CallOptions) => Promise<Snapshot>;
    inspect: (req: SessionIdRequest, options?: CallOptions) => Promise<Snapshot>;
    list: (options?: CallOptions) => Promise<SessionListResponse>;
    stop: (req: SessionIdRequest, options?: CallOptions) => Promise<Snapshot>;
    kill: (req: SessionIdRequest, options?: CallOptions) => Promise<Snapshot>;
    request: (req: SessionRequestParams, options?: CallOptions) => Promise<Payload>;
    notify: (req: SessionNotifyRequest, options?: CallOptions) => Promise<Empty>;
    readLogs: (req: SessionReadLogsRequest, options?: CallOptions) => Promise<LogWindow>;
  };

  readonly trust: {
    inspect: (options?: CallOptions) => Promise<Authority>;
    install: (req: TrustInstallRequest, options?: CallOptions) => Promise<Authority>;
    evaluate: (req: TrustEvaluateRequest, options?: CallOptions) => Promise<Verdict>;
    apply: (req: TrustApplyRequest, options?: CallOptions) => Promise<TrustApplyResponse>;
    list: (req: TrustListRequest, options?: CallOptions) => Promise<Evidence>;
  };

  constructor(options: KernelClientOptions) {
    if ("endpoint" in options && typeof options.endpoint === "string" && options.endpoint.length > 0) {
      this.endpoint = options.endpoint;
    } else if ("stateDir" in options && typeof options.stateDir === "string") {
      this.endpoint = deriveEndpoint(options.stateDir);
    } else {
      throw new Error("KernelClient requires either { stateDir } or { endpoint }");
    }
    if (this.endpoint.includes("\0") || (process.platform === "win32"
      ? !/^\\\\\.\\pipe\\[^\\/:]+$/i.test(this.endpoint)
      : !path.isAbsolute(this.endpoint))) {
      throw new KernelProtocolError("Expected a native local IPC endpoint");
    }

    this.kernel = {
      ping: (opts) => this.postControl("kernel.ping", {}, opts),
      inspect: (opts) => this.postControl("kernel.inspect", {}, opts),
    };

    this.root = {
      create: (req, opts) => this.postControl("root.create", req, opts),
      inspect: (req, opts) => this.postControl("root.inspect", req, opts),
      list: (opts) => this.postControl("root.list", {}, opts),
      renew: (req, opts) => this.postControl("root.renew", req, opts),
      delete: (req, opts) => this.postControl("root.delete", req, opts),
    };

    this.gc = { run: (req = {}, opts) => this.postControl("gc.run", req, opts) };

    this.content = {
      inspect: (req, opts) => this.postControl("content.inspect", req, opts),
      list: (req, opts) => this.postControl("content.list", req, opts),
      probe: (req, opts) => this.postControl("content.probe", req, opts),
      commit: (req, opts) => this.postControl("content.commit", req, opts),
    };

    this.session = {
      start: (req, opts) => this.postControl("session.start", req, opts),
      inspect: (req, opts) => this.postControl("session.inspect", req, opts),
      list: (opts) => this.postControl("session.list", {}, opts),
      stop: (req, opts) => this.postControl("session.stop", req, opts),
      kill: (req, opts) => this.postControl("session.kill", req, opts),
      request: (req, opts) => this.postControl("session.request", req, opts),
      notify: (req, opts) => this.postControl("session.notify", req, opts),
      readLogs: (req, opts) => this.postControl("session.readLogs", req, opts),
    };

    this.trust = {
      inspect: (opts) => this.postControl("trust.inspect", {}, opts),
      install: (req, opts) => this.postControl("trust.install", req, opts),
      evaluate: (req, opts) => this.postControl("trust.evaluate", req, opts),
      apply: (req, opts) => this.postControl("trust.apply", req, opts),
      list: (req, opts) => this.postControl("trust.list", req, opts),
    };
  }

  private async postControl<K extends Control>(
    operation: K,
    body: ControlOperations[K][0],
    options?: CallOptions
  ): Promise<ControlOperations[K][1]> {
    if (options !== undefined) checkOptions(options);
    const routePath = controlPath(operation);
    if (!validControl(operation, body)) throw new KernelProtocolError(`Invalid ${operation} request`);
    const jsonBytes = Buffer.from(JSON.stringify(body), "utf8");
    const encoded = request("POST", routePath, jsonBytes);
    if (!encoded.ok || !("params" in encoded)) throw new KernelProtocolError(`Invalid encoded ${operation} request`);

    const res = await this.sendRequest(
      {
        method: "POST",
        path: routePath,
        headers: {
          Host: "localhost",
          "Content-Type": MEDIA_TYPE_JSON,
          "Content-Length": String(jsonBytes.length),
          Connection: "close",
        },
        signal: options?.signal,
      },
      jsonBytes
    );

    const parsed = success(operation, await readJsonResponse(res));
    if (!parsed.ok || !validExchange(operation, encoded.params, parsed.value)) {
      throw new KernelProtocolError(`Invalid ${operation} response`, res.statusCode);
    }
    return parsed.value;
  }

  /**
   * Stream a raw file upload with backpressure and return its receipt.
   */
  async uploadFile(
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    return this.uploadStream("content.uploadFile", "/v2/content/file", MEDIA_TYPE_OCTET_STREAM, source, options);
  }

  /**
   * Stream a CARv1 archive upload with backpressure and return its receipt.
   */
  async uploadCar(
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    return this.uploadStream("content.uploadCar", "/v2/content/car", MEDIA_TYPE_CAR_V1, source, options);
  }

  private async uploadStream(
    operation: "content.uploadFile" | "content.uploadCar",
    routePath: string,
    contentType: string,
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    if (options !== undefined) checkOptions(options);
    const isBuffer = Buffer.isBuffer(source) || source instanceof Uint8Array;
    if (!isBuffer && !(source instanceof Readable)) throw new KernelProtocolError("Invalid upload source");
    const headers: http.OutgoingHttpHeaders = {
      Host: "localhost",
      "Content-Type": contentType,
      Connection: "close",
    };
    if (isBuffer) {
      headers["Content-Length"] = String(source.byteLength);
    } else {
      headers["Transfer-Encoding"] = "chunked";
    }

    const res = await this.sendRequest(
      {
        method: "POST",
        path: routePath,
        headers,
        signal: options?.signal,
        streaming: true,
      },
      source
    );

    const parsed = success(operation, await readJsonResponse(res));
    if (!parsed.ok) throw new KernelProtocolError("Invalid upload receipt", res.statusCode);
    return parsed.value;
  }

  /**
   * Stream a file or raw-block download, supporting HTTP single ranges.
   */
  async downloadFile(options: DownloadFileOptions): Promise<DownloadFileResult> {
    checkOptions(options, "target", "range");
    const { target, range: requestedRange, signal } = options;
    const query = buildTargetQuery(target);
    const { cid: fixed, path: requestedPath } = target;
    const headers: http.OutgoingHttpHeaders = {
      Host: "localhost",
      Connection: "close",
    };
    if (requestedRange !== undefined) {
      headers["Range"] = formatRangeHeader(requestedRange);
    }

    const res = await this.sendRequest({
      method: "GET",
      path: `/v2/content/file?${query}`,
      headers,
      signal,
      streaming: true,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200 && status !== 206) {
      if (status === 416 && !/^bytes \*\/(?:0|[1-9]\d*)$/.test(res.headers["content-range"] ?? "")) {
        res.destroy();
        throw new KernelProtocolError("Missing or invalid unsatisfied Content-Range", status);
      }
      return failResponse(res);
    }

    const rootCid = headerStr(res.headers, "ipab-root-cid");
    const nodeCid = headerStr(res.headers, "ipab-node-cid");
    const etag = headerStr(res.headers, "etag");
    const acceptRanges = headerStr(res.headers, "accept-ranges");
    const clRaw = headerStr(res.headers, "content-length");
    const contentLength = clRaw !== undefined ? Number(clRaw) : NaN;
    const contentRange = headerStr(res.headers, "content-range") ?? null;

    const range = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(contentRange ?? "");
    if (!cid(rootCid) || !cid(nodeCid) || !matchesTarget(fixed, requestedPath, rootCid, nodeCid) ||
        !clRaw || !/^\d+$/.test(clRaw) || !Number.isSafeInteger(contentLength) ||
        !mediaTypeMatches(res.headers["content-type"], MEDIA_TYPE_OCTET_STREAM) ||
        etag !== `"${nodeCid}"` || acceptRanges !== "bytes" ||
        (status === 200 ? requestedRange !== undefined || contentRange !== null :
          requestedRange === undefined || !range || contentLength === 0 ||
          !matchesRange(headers["Range"], range) ||
          BigInt(range[2]!) - BigInt(range[1]!) + 1n !== BigInt(contentLength) ||
          BigInt(range[2]!) >= BigInt(range[3]!))) {
      res.destroy();
      throw new KernelProtocolError("Missing or inconsistent file download headers", status);
    }

    return {
      status,
      rootCid,
      nodeCid,
      etag,
      acceptRanges,
      contentLength,
      contentRange,
      stream: completedStream(res),
    };
  }

  /**
   * Stream a complete CARv1 export.
   */
  async downloadCar(options: DownloadCarOptions): Promise<DownloadCarResult> {
    checkOptions(options, "target");
    const { target, signal } = options;
    const query = buildTargetQuery(target);
    const { cid: fixed, path: requestedPath } = target;
    const res = await this.sendRequest({
      method: "GET",
      path: `/v2/content/car?${query}`,
      headers: {
        Host: "localhost",
        Connection: "close",
      },
      signal,
      streaming: true,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      return failResponse(res);
    }

    const rootCid = headerStr(res.headers, "ipab-root-cid");
    const nodeCid = headerStr(res.headers, "ipab-node-cid");
    if (!cid(rootCid) || !cid(nodeCid) || !matchesTarget(fixed, requestedPath, rootCid, nodeCid) ||
        !/^application\/vnd\.ipld\.car\s*;\s*version=1$/i.test(res.headers["content-type"] ?? "") ||
        res.headers["transfer-encoding"] !== "chunked") {
      res.destroy();
      throw new KernelProtocolError("Missing required CAR download headers", status);
    }

    return {
      rootCid,
      nodeCid,
      stream: completedStream(res, nodeCid),
    };
  }

  /**
   * Subscribe to the local v2 SSE event plane.
   * - Validates HTTP status before opening stream: `409 events.invalidCursor` or `400` throws `KernelApiError` immediately.
   * - Supports `Last-Event-ID` resume and `events.checkpoint` safe-watermark `id`.
   * - Cleanly tears down the underlying IPC socket on `AbortSignal` or consumer break.
   */
  async *subscribeEvents(options: SubscribeEventsOptions): AsyncIterable<KernelSseEvent> {
    checkOptions(options, "topics", "sessions", "roots", "lastEventId");
    const path = `/v2/events?${buildEventsQuery(options.topics, options.sessions, options.roots)}`;
    const filters = request("GET", path);
    if (!filters.ok || !("params" in filters)) throw new KernelProtocolError("Invalid SSE filters");
    const headers: http.OutgoingHttpHeaders = {
      Host: "localhost",
      Accept: MEDIA_TYPE_SSE,
      Connection: "close",
    };
    const lastEventId = options.lastEventId;
    if (lastEventId !== undefined) {
      if (!cursor(lastEventId)) throw new KernelProtocolError("Invalid Last-Event-ID");
      headers["Last-Event-ID"] = lastEventId;
    }

    const res = await this.sendRequest({
      method: "GET",
      path,
      headers,
      signal: options.signal,
      streaming: true,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      return failResponse(res);
    }

    const ct = headerStr(res.headers, "content-type");
    if (!mediaTypeMatches(ct, MEDIA_TYPE_SSE) || res.headers["transfer-encoding"] !== "chunked") {
      res.destroy();
      throw new KernelProtocolError(`Unexpected SSE Content-Type: "${ct ?? ""}"`, status);
    }

    const parser = new SseFrameParser();
    let previous = lastEventId;
    const check = (event: KernelSseEvent): KernelSseEvent => {
      const checkpoint = event.event === "events.checkpoint";
      if (!delivers(filters.params, event.event, event.data) ||
          (previous === undefined ? !checkpoint :
            previous.slice(0, 36) !== event.id.slice(0, 36) ||
            BigInt(event.id.slice(37)) < BigInt(previous.slice(37)) ||
            (!checkpoint && previous === event.id))) {
        throw new KernelProtocolError("SSE event violates filters or cursor order");
      }
      previous = event.id;
      return event;
    };

    try {
      for await (const chunk of res) {
        const events = parser.push(
          Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array)
        );
        for (const ev of events) {
          yield check(ev);
        }
      }
      if (!res.complete || res.rawTrailers.length) throw new KernelProtocolError("Incomplete or trailed SSE stream", status);
      for (const ev of parser.finish()) yield check(ev);
      if (previous === undefined) throw new KernelProtocolError("Missing initial SSE checkpoint");
    } finally {
      if (!res.destroyed) {
        res.destroy();
      }
    }
  }

  private async sendRequest(reqOptions: IpcRequest, body?: Readable | Uint8Array): Promise<IncomingMessage> {
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          return await this.sendOnce(reqOptions, body);
        } catch (error) {
          if (!(error instanceof PipeBusyBeforeConnect)) throw error;
          if (attempt === 4) throw error.cause;
          try {
            await delay(10 << attempt, undefined, { signal: reqOptions.signal });
          } catch (error) {
            reqOptions.signal?.throwIfAborted();
            throw error;
          }
        }
      }
    } catch (error) {
      if (body instanceof Readable && !body.readableEnded) body.destroy();
      throw error;
    }
  }

  private sendOnce(
    reqOptions: IpcRequest,
    body?: Readable | Buffer | Uint8Array
  ): Promise<IncomingMessage> {
    return new Promise<IncomingMessage>((resolve, reject) => {
      if (reqOptions.signal?.aborted) {
        reject(reqOptions.signal.reason ?? new Error("Request aborted"));
        return;
      }
      if (body instanceof Readable && body.destroyed) {
        reject(body.errored ?? new KernelProtocolError("Upload source closed before completion"));
        return;
      }

      const req = http.request({
        socketPath: this.endpoint,
        method: reqOptions.method,
        path: reqOptions.path,
        headers: reqOptions.headers,
        agent: false,
        maxHeaderSize: 32 * 1024,
      });

      let settled = false;
      let connected = false;
      let response: IncomingMessage | undefined;
      const onAbort = (): void => {
        const reason = reqOptions.signal?.reason ?? new Error("Request aborted");
        response?.destroy(reason);
        req.destroy();
        if (!settled) {
          settled = true;
          reject(reason);
        }
      };
      reqOptions.signal?.addEventListener("abort", onAbort, { once: true });

      const cleanupAbort = (): void => {
        reqOptions.signal?.removeEventListener("abort", onAbort);
      };

      req.once("response", (res) => {
        if (settled) {
          res.destroy();
          return;
        }
        settled = true;
        response = res;
        // An abort can arrive before a returned stream is first consumed.
        res.on("error", () => {});
        // Cancellation must remain active while a response body is being read.
        res.once("close", cleanupAbort);
        if (!validateFraming(res)) {
          res.destroy();
          reject(new KernelProtocolError("Invalid HTTP response framing", res.statusCode));
          return;
        }
        if (body !== undefined && reqOptions.streaming && res.statusCode === 200 &&
            (!req.writableFinished || (body instanceof Readable && !body.readableEnded))) {
          res.destroy();
          reject(new KernelProtocolError("Upload receipt arrived before the request was fully sent", res.statusCode));
          return;
        }
        resolve(res);
      });

      req.once("error", (err) => {
        cleanupAbort();
        if (!settled) {
          settled = true;
          const busy = process.platform === "win32" && !connected && "code" in err && err.code === "EBUSY" &&
            (!("syscall" in err) || err.syscall === "connect") && (!(body instanceof Readable) || body.errored !== err);
          reject(busy ? new PipeBusyBeforeConnect("Named pipe busy before connect", { cause: err }) : err);
        }
      });
      if (reqOptions.streaming) req.setTimeout(60_000, () => {
        const error = new KernelProtocolError("IPC request made no progress for 60 seconds");
        response?.destroy(error);
        req.destroy(error);
      });

      req.once("socket", (socket) => {
        const transmit = () => {
          if (settled || req.destroyed) return;
          connected = true;
          if (body instanceof Readable) body.pipe(req);
          else req.end(body);
        };
        if (socket.connecting) socket.once("connect", transmit);
        else transmit();
      });

      if (body instanceof Readable) {
        const onError = (err: Error): void => {
          // A valid early response owns the result even if the source fails during teardown.
          if (!response) req.destroy(err);
        };
        body.once("error", onError);
        const onClose = () => {
          if (!settled && !body.readableEnded) {
            req.destroy(body.errored ?? new KernelProtocolError("Upload source closed before completion"));
          }
        };
        body.once("close", onClose);
        const detach = () => {
          body.unpipe(req);
          if (connected && !body.readableEnded) body.destroy();
        };
        req.once("response", detach);
        req.once("close", () => {
          detach();
          body.removeListener("error", onError);
          body.removeListener("close", onClose);
        });
      }
    });
  }
}
