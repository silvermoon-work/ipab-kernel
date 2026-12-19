import http, { type IncomingMessage } from "node:http";
import { Readable } from "node:stream";
import { deriveEndpoint } from "./endpoint.js";
import {
  KernelProtocolError,
  parseFailureEnvelope,
  parseStrictJson,
} from "./errors.js";
import {
  MAX_CONTROL_REQUEST_BYTES,
  MAX_ERROR_RESPONSE_BYTES,
  MAX_JSON_SUCCESS_BYTES,
} from "./json.js";
import { buildTargetQuery, formatRangeHeader } from "./range.js";
import { SseFrameParser, buildEventsQuery } from "./sse.js";
import { validateSuccess } from "./wire.js";
import type {
  Authority,
  Availability,
  ContentCommitRequest,
  ContentCommitResponse,
  ContentInspectRequest,
  ContentListRequest,
  ContentProbeRequest,
  DownloadCarOptions,
  DownloadCarResult,
  DownloadFileOptions,
  DownloadFileResult,
  Empty,
  Evidence,
  Inspection,
  KernelInfo,
  KernelSseEvent,
  LogWindow,
  Page,
  Payload,
  Receipt,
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
  return Buffer.concat(chunks, total);
}

/**
 * Zero-dependency local IPC HTTP/1.1 client for the IPAB 1.0.0 microkernel ABI.
 */
export class KernelClient {
  readonly endpoint: string;

  readonly kernel: {
    ping: (options?: CallOptions) => Promise<Empty>;
    inspect: (options?: CallOptions) => Promise<KernelInfo>;
  };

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

    this.kernel = {
      ping: (opts) => this.postControl<Empty>("/v1/kernel/ping", {}, opts),
      inspect: (opts) => this.postControl<KernelInfo>("/v1/kernel/inspect", {}, opts),
    };

    this.content = {
      inspect: (req, opts) => this.postControl<Inspection>("/v1/content/inspect", req, opts),
      list: (req, opts) => this.postControl<Page>("/v1/content/list", req, opts),
      probe: (req, opts) => this.postControl<Availability>("/v1/content/probe", req, opts),
      commit: (req, opts) =>
        this.postControl<ContentCommitResponse>("/v1/content/commit", req, opts),
    };

    this.session = {
      start: (req, opts) => this.postControl<Snapshot>("/v1/session/start", req, opts),
      inspect: (req, opts) => this.postControl<Snapshot>("/v1/session/inspect", req, opts),
      list: (opts) => this.postControl<SessionListResponse>("/v1/session/list", {}, opts),
      stop: (req, opts) => this.postControl<Snapshot>("/v1/session/stop", req, opts),
      kill: (req, opts) => this.postControl<Snapshot>("/v1/session/kill", req, opts),
      request: (req, opts) => this.postControl<Payload>("/v1/session/request", req, opts),
      notify: (req, opts) => this.postControl<Empty>("/v1/session/notify", req, opts),
      readLogs: (req, opts) => this.postControl<LogWindow>("/v1/session/readLogs", req, opts),
    };

    this.trust = {
      inspect: (opts) => this.postControl<Authority>("/v1/trust/inspect", {}, opts),
      install: (req, opts) => this.postControl<Authority>("/v1/trust/install", req, opts),
      evaluate: (req, opts) => this.postControl<Verdict>("/v1/trust/evaluate", req, opts),
      apply: (req, opts) => this.postControl<TrustApplyResponse>("/v1/trust/apply", req, opts),
      list: (req, opts) => this.postControl<Evidence>("/v1/trust/list", req, opts),
    };
  }

  private async postControl<T>(
    routePath: string,
    body: unknown,
    options?: CallOptions
  ): Promise<T> {
    const jsonBytes = Buffer.from(JSON.stringify(body), "utf8");
    if (jsonBytes.length > MAX_CONTROL_REQUEST_BYTES) {
      throw new KernelProtocolError(
        `Control request body exceeds 2 MiB limit (${jsonBytes.length} bytes)`
      );
    }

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

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      const errBuf = await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES);
      throw parseFailureEnvelope(errBuf, status, res.headers);
    }

    const ct = headerStr(res.headers, "content-type");
    if (!mediaTypeMatches(ct, MEDIA_TYPE_JSON)) {
      res.destroy();
      throw new KernelProtocolError(`Unexpected response Content-Type: "${ct ?? ""}"`, status);
    }

    const raw = await readBoundedBuffer(res, MAX_JSON_SUCCESS_BYTES);
    return validateSuccess<T>(routePath, parseStrictJson(raw, MAX_JSON_SUCCESS_BYTES));
  }

  /**
   * Stream a raw file upload (`POST /v1/content/file`) with backpressure and return its `Receipt`.
   */
  async uploadFile(
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    return this.uploadStream("/v1/content/file", MEDIA_TYPE_OCTET_STREAM, source, options);
  }

  /**
   * Stream a CARv1 archive upload (`POST /v1/content/car`) with backpressure and return its `Receipt`.
   */
  async uploadCar(
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    return this.uploadStream("/v1/content/car", MEDIA_TYPE_CAR_V1, source, options);
  }

  private async uploadStream(
    routePath: string,
    contentType: string,
    source: Readable | Buffer | Uint8Array,
    options?: CallOptions
  ): Promise<Receipt> {
    const isBuffer = Buffer.isBuffer(source) || source instanceof Uint8Array;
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
      },
      source
    );

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      const errBuf = await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES);
      throw parseFailureEnvelope(errBuf, status, res.headers);
    }

    const ct = headerStr(res.headers, "content-type");
    if (!mediaTypeMatches(ct, MEDIA_TYPE_JSON)) {
      res.destroy();
      throw new KernelProtocolError(`Unexpected upload response Content-Type: "${ct ?? ""}"`, status);
    }

    const raw = await readBoundedBuffer(res, MAX_JSON_SUCCESS_BYTES);
    return validateSuccess<Receipt>(routePath, parseStrictJson(raw, MAX_JSON_SUCCESS_BYTES));
  }

  /**
   * Stream a file or raw-block download (`GET /v1/content/file`), supporting HTTP `Range` (200/206/416/400).
   */
  async downloadFile(options: DownloadFileOptions): Promise<DownloadFileResult> {
    const query = buildTargetQuery(options.target);
    const headers: http.OutgoingHttpHeaders = {
      Host: "localhost",
      Connection: "close",
    };
    if (options.range !== undefined) {
      headers["Range"] = formatRangeHeader(options.range);
    }

    const res = await this.sendRequest({
      method: "GET",
      path: `/v1/content/file?${query}`,
      headers,
      signal: options.signal,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200 && status !== 206) {
      const errBuf = await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES);
      throw parseFailureEnvelope(errBuf, status, res.headers);
    }

    const rootCid = headerStr(res.headers, "ipab-root-cid");
    const nodeCid = headerStr(res.headers, "ipab-node-cid");
    const etag = headerStr(res.headers, "etag");
    const acceptRanges = headerStr(res.headers, "accept-ranges");
    const clRaw = headerStr(res.headers, "content-length");
    const contentLength = clRaw !== undefined ? Number(clRaw) : NaN;
    const contentRange = headerStr(res.headers, "content-range") ?? null;

    const range = /^bytes (\d+)-(\d+)\/(\d+)$/.exec(contentRange ?? "");
    if (!rootCid || !nodeCid || !Number.isSafeInteger(contentLength) ||
        !mediaTypeMatches(res.headers["content-type"], MEDIA_TYPE_OCTET_STREAM) ||
        etag !== `"${nodeCid}"` || acceptRanges !== "bytes" ||
        (status === 200 ? options.range !== undefined || contentRange !== null :
          options.range === undefined || !range || contentLength === 0 ||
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
      stream: res,
    };
  }

  /**
   * Stream a CARv1 export (`GET /v1/content/car`).
   */
  async downloadCar(options: DownloadCarOptions): Promise<DownloadCarResult> {
    const query = buildTargetQuery(options.target);
    const res = await this.sendRequest({
      method: "GET",
      path: `/v1/content/car?${query}`,
      headers: {
        Host: "localhost",
        Connection: "close",
      },
      signal: options.signal,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      const errBuf = await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES);
      throw parseFailureEnvelope(errBuf, status, res.headers);
    }

    const rootCid = headerStr(res.headers, "ipab-root-cid");
    const nodeCid = headerStr(res.headers, "ipab-node-cid");
    if (!rootCid || !nodeCid ||
        !/^application\/vnd\.ipld\.car\s*;\s*version=1$/i.test(res.headers["content-type"] ?? "") ||
        res.headers["transfer-encoding"] !== "chunked") {
      res.destroy();
      throw new KernelProtocolError("Missing required CAR download headers", status);
    }

    return {
      rootCid,
      nodeCid,
      stream: res,
    };
  }

  /**
   * Subscribe to the local SSE event plane (`GET /v1/events`).
   * - Validates HTTP status before opening stream: `409 events.invalidCursor` or `400` throws `KernelApiError` immediately.
   * - Supports `Last-Event-ID` resume and `events.checkpoint` safe-watermark `id`.
   * - Cleanly tears down the underlying IPC socket on `AbortSignal` or consumer break.
   */
  async *subscribeEvents(options: SubscribeEventsOptions): AsyncIterable<KernelSseEvent> {
    const query = buildEventsQuery(options.topics, options.sessions);
    const headers: http.OutgoingHttpHeaders = {
      Host: "localhost",
      Accept: MEDIA_TYPE_SSE,
      Connection: "close",
    };
    if (options.lastEventId !== undefined) {
      headers["Last-Event-ID"] = options.lastEventId;
    }

    const res = await this.sendRequest({
      method: "GET",
      path: `/v1/events?${query}`,
      headers,
      signal: options.signal,
    });

    const status = res.statusCode ?? 0;
    if (status !== 200) {
      const errBuf = await readBoundedBuffer(res, MAX_ERROR_RESPONSE_BYTES);
      throw parseFailureEnvelope(errBuf, status, res.headers);
    }

    const ct = headerStr(res.headers, "content-type");
    if (!mediaTypeMatches(ct, MEDIA_TYPE_SSE)) {
      res.destroy();
      throw new KernelProtocolError(`Unexpected SSE Content-Type: "${ct ?? ""}"`, status);
    }

    const parser = new SseFrameParser();
    const signal = options.signal;

    try {
      for await (const chunk of res) {
        if (signal?.aborted) {
          break;
        }
        const events = parser.push(
          Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array)
        );
        for (const ev of events) {
          yield ev;
          if (signal?.aborted) {
            return;
          }
        }
      }
      if (!signal?.aborted) {
        for (const ev of parser.finish()) {
          yield ev;
        }
      }
    } catch (err) {
      if (signal?.aborted) {
        return;
      }
      throw err;
    } finally {
      if (!res.destroyed) {
        res.destroy();
      }
    }
  }

  private sendRequest(
    reqOptions: {
      method: string;
      path: string;
      headers: http.OutgoingHttpHeaders;
      signal?: AbortSignal;
    },
    body?: Readable | Buffer | Uint8Array
  ): Promise<IncomingMessage> {
    return new Promise<IncomingMessage>((resolve, reject) => {
      if (reqOptions.signal?.aborted) {
        reject(reqOptions.signal.reason ?? new Error("Request aborted"));
        return;
      }

      const req = http.request({
        socketPath: this.endpoint,
        method: reqOptions.method,
        path: reqOptions.path,
        headers: reqOptions.headers,
        agent: false,
      });

      let settled = false;
      const onAbort = (): void => {
        req.destroy();
        if (!settled) {
          settled = true;
          reject(reqOptions.signal?.reason ?? new Error("Request aborted"));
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
        // Cancellation must remain active while a response body is being read.
        res.once("close", cleanupAbort);
        if ((res.statusCode ?? 0) >= 300 &&
            !mediaTypeMatches(res.headers["content-type"], MEDIA_TYPE_JSON)) {
          res.destroy();
          reject(new KernelProtocolError("Expected JSON Failure response", res.statusCode));
          return;
        }
        resolve(res);
      });

      req.once("error", (err) => {
        cleanupAbort();
        if (!settled) {
          settled = true;
          reject(err);
        }
      });

      if (body === undefined) {
        req.end();
      } else if (Buffer.isBuffer(body) || body instanceof Uint8Array) {
        req.end(body);
      } else {
        const onError = (err: Error): void => { req.destroy(err); };
        body.once("error", onError);
        req.once("close", () => {
          body.unpipe(req);
          body.removeListener("error", onError);
          if (!body.readableEnded) body.destroy();
        });
        body.pipe(req);
      }
    });
  }
}
