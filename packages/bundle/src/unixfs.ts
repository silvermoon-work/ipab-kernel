import * as dagPb from "@ipld/dag-pb";
import {
  exporter,
  type ExportContentOptions,
  type UnixFSEntry,
} from "ipfs-unixfs-exporter";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";
import { ContentBundleError } from "./errors.js";
import type { BundleLimits, OpenBundleOptions } from "./types.js";

export type UnixfsNode = Extract<
  UnixFSEntry,
  { type: "directory" | "file" | "raw" }
>;

export interface UnixfsReaderOptions {
  readonly cacheBlocks?: boolean;
  readonly blockTimeoutMs?: number;
}

export interface ComposedSignal {
  readonly signal: AbortSignal;
  readonly dispose: () => void;
}

const NOOP = () => {};
const DEFAULT_BLOCK_TIMEOUT_MS = 30_000;
const STREAM_WINDOW_BYTES = 262_144;

export function composeSignals(
  ...inputs: readonly (AbortSignal | undefined)[]
): ComposedSignal {
  const unique: AbortSignal[] = [];
  for (const candidate of inputs) {
    if (!candidate) continue;
    if (candidate.aborted) {
      return { signal: candidate, dispose: NOOP };
    }
    if (!unique.includes(candidate)) {
      unique.push(candidate);
    }
  }
  if (unique.length === 0) {
    return { signal: new AbortController().signal, dispose: NOOP };
  }
  if (unique.length === 1) {
    return { signal: unique[0]!, dispose: NOOP };
  }

  const controller = new AbortController();
  let disposed = false;
  const cleanups: Array<() => void> = [];

  const dispose = () => {
    if (disposed) return;
    disposed = true;
    for (const cleanup of cleanups) cleanup();
    cleanups.length = 0;
  };

  for (const source of unique) {
    const onAbort = () => {
      dispose();
      if (!controller.signal.aborted) {
        controller.abort(source.reason);
      }
    };
    source.addEventListener("abort", onAbort, { once: true });
    cleanups.push(() => {
      source.removeEventListener("abort", onAbort);
    });
  }

  return { signal: controller.signal, dispose };
}

function abortError(signal: AbortSignal): Error {
  const reason: unknown = signal.reason;
  return reason instanceof Error
    ? reason
    : new Error("Content operation aborted.", { cause: reason });
}

export function unixfsReader(
  source: Pick<OpenBundleOptions, "resolveCid">,
  limits: BundleLimits,
  signal = new AbortController().signal,
  options: UnixfsReaderOptions = {},
) {
  const cache = options.cacheBlocks ? new Map<string, Uint8Array>() : undefined;
  const blockTimeoutMs = options.blockTimeoutMs ?? DEFAULT_BLOCK_TIMEOUT_MS;
  const seen = new Set<string>();
  let total = 0;

  async function block(
    cid: CID,
    callSignal?: AbortSignal,
  ): Promise<Uint8Array> {
    const deadline = new AbortController();
    const { signal: request, dispose } = composeSignals(
      signal,
      callSignal,
      deadline.signal,
    );
    try {
      request.throwIfAborted();
      const key = cid.toV1().toString();
      const cached = cache?.get(key);
      if (cached) return Uint8Array.from(cached);

      const timer = setTimeout(() => {
        deadline.abort(
          new DOMException(
            `Block read timed out for ${cid.toString()}.`,
            "TimeoutError",
          ),
        );
      }, blockTimeoutMs);
      let onAbort = NOOP;
      try {
        let bytes: Uint8Array;
        try {
          bytes = await Promise.race([
            Promise.resolve().then(() => {
              request.throwIfAborted();
              return source.resolveCid(CID.decode(Uint8Array.from(cid.bytes)), {
                signal: request,
              });
            }),
            new Promise<never>((_, reject) => {
              onAbort = () => {
                reject(abortError(request));
              };
              request.addEventListener("abort", onAbort, { once: true });
              if (request.aborted) onAbort();
            }),
          ]);
        } catch (cause) {
          if (request.aborted) throw abortError(request);
          // Resolver failures are not missing UnixFS paths.
          throw new Error(`Cannot acquire block ${cid.toString()}.`, { cause });
        }
        request.throwIfAborted();
        if (
          !(bytes instanceof Uint8Array) ||
          cid.multihash.code !== sha256.code
        )
          throw new Error("Expected a SHA-256 block.");
        if (bytes.byteLength > limits.blockBytes)
          throw new ContentBundleError(
            "LIMIT_EXCEEDED",
            "Block byte limit exceeded.",
          );
        if (Number.isFinite(limits.bytes) || Number.isFinite(limits.blocks)) {
          if (!seen.has(key)) {
            if (
              seen.size + 1 > limits.blocks ||
              total + bytes.byteLength > limits.bytes
            )
              throw new ContentBundleError(
                "LIMIT_EXCEEDED",
                "Bundle block/byte budget exceeded.",
              );
            seen.add(key);
            total += bytes.byteLength;
          }
        }
        const snapshot = Uint8Array.from(bytes);
        const hash = await sha256.digest(snapshot);
        request.throwIfAborted();
        if (
          hash.digest.length !== cid.multihash.digest.length ||
          !cid.multihash.digest.every((byte, i) => hash.digest[i] === byte)
        )
          throw new Error(`Corrupt block ${cid.toString()}.`);
        cache?.set(key, snapshot);
        return cache ? Uint8Array.from(snapshot) : snapshot;
      } finally {
        clearTimeout(timer);
        request.removeEventListener("abort", onAbort);
      }
    } finally {
      dispose();
    }
  }

  async function verify(root: CID): Promise<void> {
    // Shared subtrees can occur at different depths.
    const heights = new Map<string, number>();
    async function visit(cid: CID, depth: number): Promise<number> {
      signal.throwIfAborted();
      const key = cid.toV1().toString();
      const known = heights.get(key);
      if (depth + (known ?? 0) > limits.depth)
        throw new ContentBundleError("LIMIT_EXCEEDED", "DAG depth exceeded.");
      if (known !== undefined) return known;
      const bytes = await block(cid);
      let height = 0;
      if (cid.code === dagPb.code) {
        for (const link of dagPb.decode(bytes).Links)
          height = Math.max(height, 1 + (await visit(link.Hash, depth + 1)));
      } else if (cid.code !== 0x55) {
        throw new Error("Unsupported UnixFS codec.");
      }
      heights.set(key, height);
      return height;
    }
    await visit(root, 0);
  }

  async function read(path: string): Promise<UnixfsNode> {
    signal.throwIfAborted();
    const slashIndex = path.indexOf("/");
    if (slashIndex !== -1) {
      const segments = path
        .slice(slashIndex + 1)
        .split("/")
        .filter(Boolean);
      if (segments.length > limits.depth)
        throw new ContentBundleError("LIMIT_EXCEEDED", "DAG depth exceeded.");
    }
    const entry = await exporter(
      path,
      {
        async *get(cid, getOptions?: { signal?: AbortSignal }) {
          yield await block(cid, getOptions?.signal);
        },
      },
      { signal },
    );
    if (entry.type === "directory") return entry;
    if (entry.type !== "file" && entry.type !== "raw")
      throw new ContentBundleError(
        "CONTENT_INVALID",
        "Unsupported UnixFS node.",
      );
    if (entry.size > BigInt(Number.MAX_SAFE_INTEGER))
      throw new ContentBundleError("LIMIT_EXCEEDED", "File size exceeded.");
    const totalSize = Number(entry.size);
    return {
      ...entry,
      async *content(contentOptions: ExportContentOptions = {}) {
        const { signal: activeSignal, dispose } = composeSignals(
          signal,
          contentOptions.signal,
        );
        try {
          activeSignal.throwIfAborted();
          const start = contentOptions.offset ?? 0;
          const length = contentOptions.length ?? totalSize - start;
          if (
            !Number.isSafeInteger(start) ||
            !Number.isSafeInteger(length) ||
            start < 0 ||
            length < 0 ||
            start + length > totalSize
          )
            throw new RangeError("Invalid UnixFS content range.");
          // Bound eager exporter read-ahead to one window per pull.
          for (
            let offset = start;
            offset < start + length;
            offset += STREAM_WINDOW_BYTES
          ) {
            activeSignal.throwIfAborted();
            for await (const chunk of entry.content({
              signal: activeSignal,
              blockReadConcurrency: 1,
              offset,
              length: Math.min(STREAM_WINDOW_BYTES, start + length - offset),
            })) {
              activeSignal.throwIfAborted();
              if (chunk.byteLength) yield chunk;
            }
          }
          activeSignal.throwIfAborted();
        } finally {
          dispose();
        }
      },
    };
  }
  return { read, verify };
}
