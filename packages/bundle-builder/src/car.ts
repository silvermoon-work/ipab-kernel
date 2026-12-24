import {
  blockLength,
  createWriter,
  headerLength,
} from "@ipld/car/buffer-writer";
import * as dagPb from "@ipld/dag-pb";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";
import { UnixFS } from "ipfs-unixfs";
import { importer } from "ipfs-unixfs-importer";
import { fixedSize } from "ipfs-unixfs-importer/chunker";
import { balanced } from "ipfs-unixfs-importer/layout";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ContentBundleError,
  encodeSchema,
  openBundle,
  resolveBundleLimits,
  safePath,
} from "@ipab/bundle";
import type {
  BundleLimits,
  BundleManifest,
  SchemaBlock,
  EntryValidation,
} from "@ipab/bundle";
import { listTree, streamChunks } from "./tree.js";
import type { ReadonlyFileTree, ReadOptions } from "./tree.js";

export interface BundleCarOptions extends ReadOptions {
  readonly limits?: Partial<BundleLimits>;
  readonly imports?: readonly {
    path: string;
    cid: CID;
    resolveCid(this: void, cid: CID, options: ReadOptions): Promise<Uint8Array>;
  }[];
}
export interface EncodedBundleCar {
  readonly cid: CID;
  readonly manifest: BundleManifest | null;
  readonly schema: SchemaBlock;
  readonly validation: EntryValidation | null;
  readonly stream: ReadableStream<Uint8Array>;
  readonly retainedBytes: number;
  close(): Promise<void>;
}
export async function encodeBundleCar(
  input: ReadonlyFileTree,
  options: BundleCarOptions = {},
): Promise<EncodedBundleCar> {
  const limits = resolveBundleLimits(options.limits);
  options.signal?.throwIfAborted();
  const lifetime = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([options.signal, lifetime.signal])
    : lifetime.signal;
  const directory = await mkdtemp(join(tmpdir(), "ipab-bundle-"));
  const blocks = new Map<string, { cid: CID; length: number }>();
  let retained = 0;
  const put = async (
    cid: CID,
    value: Uint8Array | Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
  ) => {
    signal.throwIfAborted();
    const parts: Uint8Array[] = [];
    let length = 0;
    for await (const part of value instanceof Uint8Array ? [value] : value) {
      length += part.length;
      if (length > limits.blockBytes)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "Block byte limit exceeded.",
        );
      parts.push(part);
    }
    const key = cid.toV1().toString();
    if (!blocks.has(key)) {
      if (blocks.size >= limits.blocks || retained + length > limits.bytes)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "Block count/byte budget exceeded.",
        );
      const bytes = new Uint8Array(length);
      let offset = 0;
      for (const part of parts) {
        bytes.set(part, offset);
        offset += part.length;
      }
      await writeFile(join(directory, key), bytes, { flag: "wx", signal });
      blocks.set(key, { cid, length });
      retained += length;
    }
    return cid;
  };
  const get = async (cid: CID): Promise<Uint8Array> => {
    signal.throwIfAborted();
    const block = blocks.get(cid.toV1().toString());
    if (!block)
      throw new ContentBundleError(
        "CONTENT_UNAVAILABLE",
        `Missing block ${cid.toString()}.`,
      );
    return readFile(join(directory, cid.toV1().toString()), { signal });
  };
  const close = async () => {
    lifetime.abort(new ContentBundleError("ABORTED", "CAR output closed."));
    await rm(directory, { recursive: true, force: true });
    blocks.clear();
    retained = 0;
  };
  try {
    const candidates: { path: string; content?: AsyncIterable<Uint8Array> }[] =
      [];
    let files = 0,
      total = 0;
    const content = async function* (path: string) {
      for await (const chunk of streamChunks(
        await input.read(path, { signal }),
        { signal },
      )) {
        total += chunk.length;
        if (total > limits.bytes)
          throw new ContentBundleError(
            "LIMIT_EXCEEDED",
            "Input byte budget exceeded.",
            path,
          );
        yield chunk;
      }
    };
    const walk = async (path: string, depth: number): Promise<void> => {
      signal.throwIfAborted();
      if (depth > limits.depth)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "File tree depth exceeded.",
          path,
        );
      for (const entry of await listTree(input, path, { signal })) {
        const child = path ? `${path}/${entry.name}` : entry.name;
        if (entry.kind === "directory") {
          candidates.push({ path: child });
          await walk(child, depth + 1);
        } else {
          if (++files > limits.files)
            throw new ContentBundleError(
              "LIMIT_EXCEEDED",
              "File count exceeded.",
            );
          candidates.push({ path: child, content: content(child) });
        }
      }
    };
    await walk("", 0);
    if (!candidates.length)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        "Bundle requires a nonempty file tree.",
      );
    candidates.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    let root: CID | undefined;
    for await (const entry of importer(
      candidates,
      { put },
      {
        cidVersion: 1,
        rawLeaves: true,
        wrapWithDirectory: true,
        reduceSingleLeafToSelf: false,
        shardSplitThresholdBytes: 262_144,
        shardSplitStrategy: "block-bytes",
        shardFanoutBits: 8,
        fileImportConcurrency: 1,
        blockWriteConcurrency: 1,
        chunker: fixedSize({ chunkSize: 262_144 }),
        layout: balanced({ maxChildrenPerNode: 174 }),
      },
    ))
      root = entry.cid;
    if (!root)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        "Bundle requires a nonempty file tree.",
      );
    const imported = new Set<string>();
    const load = async (
      cid: CID,
      source: NonNullable<BundleCarOptions["imports"]>[number]["resolveCid"],
      depth: number,
    ): Promise<number> => {
      signal.throwIfAborted();
      if (depth > limits.depth)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "Imported DAG depth exceeded.",
        );
      const key = cid.toV1().toString();
      if (!imported.has(key)) {
        const bytes = await source(cid, { signal });
        const hash = await sha256.digest(bytes);
        if (
          cid.multihash.code !== sha256.code ||
          cid.multihash.digest.length !== hash.digest.length ||
          !hash.digest.every(
            (byte, index) => byte === cid.multihash.digest[index],
          ) ||
          ![dagPb.code, 0x55].includes(cid.code)
        )
          throw new ContentBundleError(
            "CONTENT_INVALID",
            "Invalid imported UnixFS block.",
          );
        await put(cid, bytes);
        imported.add(key);
        if (cid.code === dagPb.code)
          for (const link of dagPb.decode(bytes).Links)
            await load(link.Hash, source, depth + 1);
      }
      const bytes = await get(cid);
      return (
        bytes.length +
        (cid.code === dagPb.code
          ? dagPb
              .decode(bytes)
              .Links.reduce((sum, link) => sum + (link.Tsize ?? 0), 0)
          : 0)
      );
    };
    const insert = async (
      directory: CID,
      parts: string[],
      child: CID,
      childSize: number,
    ): Promise<CID> => {
      const node = dagPb.decode(await get(directory));
      if (!node.Data || UnixFS.unmarshal(node.Data).type !== "directory")
        throw new ContentBundleError(
          "PATH_INVALID",
          "Import target crosses a file.",
        );
      const name = parts[0]!;
      const existing = node.Links.find(
        (link) => link.Name?.toLowerCase() === name.toLowerCase(),
      );
      if (existing && (parts.length === 1 || existing.Name !== name))
        throw new ContentBundleError(
          "PATH_INVALID",
          "CID import target collision.",
          name,
        );
      let hash = child;
      let size = childSize;
      if (parts.length > 1) {
        let parent = existing?.Hash;
        if (!parent) {
          const empty = dagPb.encode(
            dagPb.prepare({
              Data: new UnixFS({ type: "directory" }).marshal(),
              Links: [],
            }),
          );
          parent = CID.createV1(dagPb.code, await sha256.digest(empty));
          await put(parent, empty);
        }
        hash = await insert(parent, parts.slice(1), child, childSize);
        const bytes = await get(hash);
        size =
          bytes.length +
          dagPb
            .decode(bytes)
            .Links.reduce((sum, link) => sum + (link.Tsize ?? 0), 0);
      }
      const bytes = dagPb.encode(
        dagPb.prepare({
          Data: node.Data,
          Links: [
            ...node.Links.filter((link) => link !== existing),
            { Name: name, Hash: hash, Tsize: size },
          ],
        }),
      );
      const cid = CID.createV1(dagPb.code, await sha256.digest(bytes));
      await put(cid, bytes);
      return cid;
    };
    const importPaths: string[] = [];
    for (const item of options.imports ?? []) {
      safePath(item.path);
      const key = item.path.toLowerCase();
      if (
        importPaths.some(
          (previous) =>
            previous === key ||
            previous.startsWith(`${key}/`) ||
            key.startsWith(`${previous}/`),
        )
      )
        throw new ContentBundleError(
          "PATH_INVALID",
          "CID import targets must not overlap.",
        );
      importPaths.push(key);
      const size = await load(item.cid, item.resolveCid, 0);
      root = await insert(root, item.path.split("/"), item.cid, size);
    }
    const bundle = await openBundle(root, { resolveCid: get, signal, limits });
    await put(bundle.schema.cid, bundle.schema.bytes);
    const reached = new Map<string, CID>();
    const reach = async (cid: CID, depth: number): Promise<void> => {
      const key = cid.toV1().toString();
      if (reached.has(key)) return;
      if (depth > limits.depth)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "CAR DAG depth exceeded.",
        );
      const bytes = await get(cid);
      reached.set(key, cid);
      if (cid.code === dagPb.code)
        for (const link of dagPb.decode(bytes).Links)
          await reach(link.Hash, depth + 1);
    };
    await reach(root, 0);
    await reach(bundle.schema.cid, 0);
    const ordered = [...reached.values()]
      .filter((cid) => !cid.equals(root))
      .sort((a, b) => {
        const left = a.bytes,
          right = b.bytes;
        for (let i = 0; i < Math.min(left.length, right.length); i++)
          if (left[i] !== right[i]) return left[i]! - right[i]!;
        return left.length - right.length;
      });
    ordered.unshift(root);
    const headerSize = headerLength({ roots: [root] });
    async function* output() {
      signal.throwIfAborted();
      yield createWriter(new ArrayBuffer(headerSize), {
        roots: [root!],
      }).close();
      for (const cid of ordered) {
        signal.throwIfAborted();
        const block = { cid, bytes: await get(cid) };
        const record = createWriter(new ArrayBuffer(blockLength(block)), {
          headerSize: 0,
        });
        record.write(block);
        yield record.bytes;
      }
    }
    const iterator = output();
    let stopped = false;
    const release = async () => {
      if (!stopped) {
        stopped = true;
        await iterator.return(undefined);
        await close();
      }
    };
    const stream = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          try {
            const item = await iterator.next();
            if (item.done) {
              await release();
              controller.close();
            } else controller.enqueue(item.value);
          } catch (cause) {
            try {
              await release();
            } finally {
              controller.error(cause);
            }
          }
        },
        cancel: release,
      },
      { highWaterMark: 0 },
    );
    const rootBytes = Uint8Array.from(root.bytes);
    return Object.freeze({
      get cid() {
        return CID.decode(Uint8Array.from(rootBytes));
      },
      stream,
      manifest: bundle.manifest,
      schema: bundle.schema,
      validation: bundle.validation,
      get retainedBytes() {
        return retained;
      },
      close: release,
    });
  } catch (cause) {
    await close();
    throw cause;
  }
}

export async function encodeSchemaCar(
  definition: unknown,
  options: BundleCarOptions = {},
): Promise<EncodedBundleCar> {
  const limits = resolveBundleLimits(options.limits);
  let nodes = 0;
  const schema = await encodeSchema(definition, {
    schemaBytes: limits.schemaBytes,
    nodes: limits.nodes,
    depth: limits.validationDepth,
    jsonDepth: limits.jsonDepth,
    charge() {
      options.signal?.throwIfAborted();
      if (++nodes > limits.nodes)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "Schema work budget exceeded.",
        );
    },
  });
  const block = { cid: schema.cid, bytes: schema.bytes };
  if (
    block.bytes.length >
    Math.min(limits.blockBytes, limits.bytes, limits.parsingBytes)
  )
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      "Schema CAR exceeds byte budget.",
    );
  const writer = createWriter(
    new ArrayBuffer(headerLength({ roots: [block.cid] }) + blockLength(block)),
    {
      roots: [block.cid],
    },
  );
  writer.write(block);
  const lifetime = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([options.signal, lifetime.signal])
    : lifetime.signal;
  let bytes = writer.close();
  const release = () => {
    bytes = new Uint8Array();
    lifetime.abort(new ContentBundleError("ABORTED", "CAR output closed."));
    return Promise.resolve();
  };
  const stream = new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        try {
          signal.throwIfAborted();
          controller.enqueue(bytes);
          await release();
          controller.close();
        } catch (cause) {
          await release();
          controller.error(cause);
        }
      },
      cancel: release,
    },
    { highWaterMark: 0 },
  );
  return Object.freeze({
    get cid() {
      return schema.cid;
    },
    schema,
    manifest: null,
    validation: null,
    stream,
    get retainedBytes() {
      return bytes.length;
    },
    close: release,
  });
}
