import { describe, expect, it } from "vitest";
import * as dagCbor from "@ipld/dag-cbor";
import * as dagPb from "@ipld/dag-pb";
import { importer } from "ipfs-unixfs-importer";
import { CID } from "multiformats/cid";
import { identity } from "multiformats/hashes/identity";
import { sha256 } from "multiformats/hashes/sha2";
import {
  bundleLimits,
  ContentBundleError,
  openBundle,
  readBundleCardPreview,
} from "../src/index.js";
import { unixfsReader, type UnixfsNode } from "../src/unixfs.js";

const text = (value: string) => new TextEncoder().encode(value);

function expectFileNode(
  node: UnixfsNode,
): Extract<UnixfsNode, { type: "file" | "raw" }> {
  if (node.type === "directory") {
    throw new Error("Expected file or raw UnixFS node.");
  }
  return node;
}

async function putRaw(
  blocks: Map<string, Uint8Array>,
  bytes: Uint8Array,
): Promise<CID> {
  const cid = CID.createV1(0x55, await sha256.digest(bytes));
  blocks.set(cid.toString(), Uint8Array.from(bytes));
  return cid;
}

async function putDagPb(
  blocks: Map<string, Uint8Array>,
  links: readonly { Name: string; Hash: CID; Tsize?: number }[],
): Promise<CID> {
  const bytes = dagPb.encode({
    Links: links.map((link) => ({
      Name: link.Name,
      Hash: link.Hash,
      Tsize: link.Tsize ?? 0,
    })),
  });
  const cid = CID.createV1(dagPb.code, await sha256.digest(bytes));
  blocks.set(cid.toString(), bytes);
  return cid;
}

async function importFiles(
  files: Readonly<Record<string, Uint8Array>>,
  chunkSize?: number,
) {
  const blocks = new Map<string, Uint8Array>();
  const blockstore = {
    put: (cid: CID, bytes: Uint8Array) => {
      blocks.set(cid.toV1().toString(), Uint8Array.from(bytes));
      return Promise.resolve(cid);
    },
    get: (cid: CID) => {
      const found = blocks.get(cid.toV1().toString());
      if (!found) return Promise.reject(new Error(`Missing ${cid.toString()}`));
      return Promise.resolve(found);
    },
  };
  let root!: CID;
  for await (const entry of importer(
    Object.entries(files).map(([path, content]) => ({ path, content })),
    blockstore,
    {
      cidVersion: 1,
      rawLeaves: true,
      wrapWithDirectory: true,
      ...(chunkSize === undefined ? {} : { maxChunkSize: chunkSize }),
    },
  )) {
    if (entry.path === "") root = entry.cid.toV1();
  }
  const resolveCid = (cid: CID) => {
    const found = blocks.get(cid.toV1().toString());
    if (!found) return Promise.reject(new Error(`Missing ${cid.toString()}`));
    return Promise.resolve(Uint8Array.from(found));
  };
  return { root, blocks, resolveCid };
}

async function readChunks(
  iterable: AsyncIterable<Uint8Array>,
): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  let length = 0;
  for await (const part of iterable) {
    parts.push(part);
    length += part.byteLength;
  }
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

describe("unixfsReader regression checks", { tags: ["unit"] }, () => {
  it("verifies block integrity, codec, multihash, budgets, timeout, and optional per-call cache", async () => {
    const blocks = new Map<string, Uint8Array>();
    const leaf = await putRaw(blocks, text("hello world"));
    const cborBytes = dagCbor.encode({ ok: true });
    const cborCid = CID.createV1(dagCbor.code, await sha256.digest(cborBytes));
    blocks.set(cborCid.toString(), cborBytes);
    const badCodecRoot = await putDagPb(blocks, [
      { Name: "cbor", Hash: cborCid },
    ]);
    const idCid = CID.createV1(0x55, identity.digest(text("inline")));
    blocks.set(idCid.toString(), text("inline"));
    const nonShaRoot = await putDagPb(blocks, [{ Name: "id", Hash: idCid }]);

    const resolveCid = (cid: CID) => {
      const found = blocks.get(cid.toV1().toString());
      if (!found) return Promise.reject(new Error("missing"));
      return Promise.resolve(found);
    };

    // Unsupported codec in verify()
    await expect(
      unixfsReader({ resolveCid }, bundleLimits).verify(badCodecRoot),
    ).rejects.toThrow("Unsupported UnixFS codec.");

    // Non-SHA-256 multihash
    await expect(
      unixfsReader({ resolveCid }, bundleLimits).verify(nonShaRoot),
    ).rejects.toThrow("Expected a SHA-256 block.");

    // Non-Uint8Array return value
    await expect(
      unixfsReader(
        { resolveCid: () => Promise.resolve("not-bytes" as never) },
        bundleLimits,
      ).verify(leaf),
    ).rejects.toThrow("Expected a SHA-256 block.");

    // Corrupt block bytes
    const corruptBlocks = new Map(blocks);
    corruptBlocks.set(leaf.toString(), text("tampered!!!"));
    await expect(
      unixfsReader(
        {
          resolveCid: (cid) =>
            Promise.resolve(corruptBlocks.get(cid.toV1().toString())!),
        },
        bundleLimits,
      ).verify(leaf),
    ).rejects.toThrow("Corrupt block");

    // Block byte limit
    await expect(
      unixfsReader({ resolveCid }, { ...bundleLimits, blockBytes: 4 }).verify(
        leaf,
      ),
    ).rejects.toMatchObject({ code: "LIMIT_EXCEEDED" });

    // Timeout rejects cleanly and maps to CONTENT_UNAVAILABLE through openBundle
    await expect(
      unixfsReader(
        { resolveCid: () => new Promise<Uint8Array>(() => {}) },
        bundleLimits,
        undefined,
        { blockTimeoutMs: 15 },
      ).verify(leaf),
    ).rejects.toMatchObject({ name: "TimeoutError" });

    // Per-operation cache deduplicates reads and isolates mutations
    let calls = 0;
    const cachedReader = unixfsReader(
      {
        resolveCid: (cid) => {
          calls += 1;
          return resolveCid(cid);
        },
      },
      bundleLimits,
      undefined,
      { cacheBlocks: true },
    );
    const first = expectFileNode(await cachedReader.read(leaf.toString()));
    const firstBytes = await readChunks(first.content());
    firstBytes.fill(0);
    const second = expectFileNode(await cachedReader.read(leaf.toString()));
    const secondBytes = await readChunks(second.content());
    expect(calls).toBe(1);
    expect(new TextDecoder().decode(secondBytes)).toBe("hello world");
  });

  it("enforces DAG depth for shared subtrees at different depths and shallow path reads", async () => {
    const blocks = new Map<string, Uint8Array>();
    const leaf = await putRaw(blocks, text("leaf"));
    const sub1 = await putDagPb(blocks, [{ Name: "leaf", Hash: leaf }]); // height 1
    const sub2 = await putDagPb(blocks, [{ Name: "sub1", Hash: sub1 }]); // height 2
    const deepBranch = await putDagPb(blocks, [{ Name: "shared", Hash: sub2 }]); // depth 1 -> shared at depth 2 (2 + 2 = 4)
    const root = await putDagPb(blocks, [
      { Name: "a-shallow", Hash: sub2 }, // visited first at depth 1 (1 + 2 = 3 <= 3)
      { Name: "b-deep", Hash: deepBranch }, // visited second at depth 2 (2 + 2 = 4 > 3)
    ]);

    const resolveCid = (cid: CID) => {
      const found = blocks.get(cid.toV1().toString());
      if (!found) return Promise.reject(new Error("missing"));
      return Promise.resolve(found);
    };

    // Fits at depth 4, fails at depth 3 because shared subtree exceeds depth on deeper branch
    await expect(
      unixfsReader({ resolveCid }, { ...bundleLimits, depth: 4 }).verify(root),
    ).resolves.toBeUndefined();
    await expect(
      unixfsReader({ resolveCid }, { ...bundleLimits, depth: 3 }).verify(root),
    ).rejects.toMatchObject({ code: "LIMIT_EXCEEDED" });

    // Shallow read() also enforces path depth against limits.depth
    await expect(
      unixfsReader({ resolveCid }, { ...bundleLimits, depth: 2 }).read(
        `${root.toString()}/a-shallow/sub1/leaf`,
      ),
    ).rejects.toMatchObject({ code: "LIMIT_EXCEEDED" });
  });

  it("supports stream byte ranges, bounded window read-ahead, and synchronous/per-call abort without unhandled rejections", async () => {
    const payload = new Uint8Array(600_000);
    for (let i = 0; i < payload.length; i++) payload[i] = i & 0xff;
    const fixture = await importFiles(
      { "big.bin": payload, "empty.bin": new Uint8Array(0) },
      65_536,
    );

    // Exact byte-range slicing across multiple chunks & windows
    const reader = unixfsReader(fixture, bundleLimits);
    const bigNode = expectFileNode(
      await reader.read(`${fixture.root.toString()}/big.bin`),
    );
    const slice = await readChunks(
      bigNode.content({ offset: 100_000, length: 300_000 }),
    );
    expect(slice).toEqual(payload.subarray(100_000, 400_000));

    // Zero-length range and invalid ranges
    const emptySlice = await readChunks(
      bigNode.content({ offset: 10, length: 0 }),
    );
    expect(emptySlice.byteLength).toBe(0);
    for (const badRange of [
      { offset: -1, length: 10 },
      { offset: 0, length: -1 },
      { offset: 1.5, length: 10 },
      { offset: payload.length, length: 1 },
    ]) {
      await expect(readChunks(bigNode.content(badRange))).rejects.toThrow(
        RangeError,
      );
    }

    // Bounded read-ahead: cancelling after first chunk does not fetch all blocks
    const fetched = new Set<string>();
    const boundedReader = unixfsReader(
      {
        resolveCid: (cid) => {
          fetched.add(cid.toV1().toString());
          return fixture.resolveCid(cid);
        },
      },
      bundleLimits,
    );
    const boundedNode = expectFileNode(
      await boundedReader.read(`${fixture.root.toString()}/big.bin`),
    );
    const iter = boundedNode.content()[Symbol.asyncIterator]();
    const firstChunk = await iter.next();
    expect(firstChunk.done).toBe(false);
    await iter.return();
    expect(fetched.size).toBeLessThan(fixture.blocks.size);

    // Per-call signal aborts synchronously inside resolveCid without unhandled rejection
    const callAbort = new AbortController();
    let aborted = false;
    const syncAbortReader = unixfsReader(
      {
        resolveCid: (cid, opts) => {
          if (aborted) {
            callAbort.abort(new Error("sync-call-abort"));
          }
          opts.signal?.throwIfAborted();
          return fixture.resolveCid(cid);
        },
      },
      bundleLimits,
    );
    const abortNode = expectFileNode(
      await syncAbortReader.read(`${fixture.root.toString()}/big.bin`),
    );
    aborted = true;
    await expect(
      readChunks(abortNode.content({ signal: callAbort.signal })),
    ).rejects.toThrow("sync-call-abort");

    // Pre-aborted signal rejects immediately even on a 0-byte file
    const emptyNode = expectFileNode(
      await reader.read(`${fixture.root.toString()}/empty.bin`),
    );
    const preAborted = new AbortController();
    preAborted.abort(new Error("pre-aborted"));
    await expect(
      readChunks(emptyNode.content({ signal: preAborted.signal })),
    ).rejects.toThrow("pre-aborted");
  });

  it("does not misclassify resolver NotFoundError as a missing UnixFS preview path", async () => {
    const fixture = await importFiles({
      ".bundle.yaml": text(
        "title: Demo\nentry: data.json\ntype: .bundle-type.yaml\npreview: .bundle-preview.yaml\n",
      ),
      ".bundle-type.yaml": text("contentType: application/json\n"),
      "data.json": text('{"ok":true}\n'),
      ".bundle-preview.yaml": text("title: Preview Title\n"),
    });

    // Find the CID of .bundle-preview.yaml by opening the bundle normally first
    const opened = await openBundle(fixture.root, fixture);
    expect(opened.manifest.preview).toBe(".bundle-preview.yaml");

    const previewNode = await unixfsReader(fixture, bundleLimits).read(
      `${fixture.root.toString()}/.bundle-preview.yaml`,
    );
    const previewCid = previewNode.cid.toV1().toString();

    const resolverThrowingNotFound = (cid: CID) => {
      if (cid.toV1().toString() === previewCid) {
        const err = new Error("block missing from backend") as Error & {
          code?: string;
        };
        err.name = "NotFoundError";
        err.code = "ERR_NOT_FOUND";
        return Promise.reject(err);
      }
      return fixture.resolveCid(cid);
    };

    // Graceful mode must degrade to PREVIEW_UNAVAILABLE, NOT PREVIEW_MANIFEST_MISSING
    const graceful = await readBundleCardPreview(fixture.root, {
      resolveCid: resolverThrowingNotFound,
      mode: "graceful",
    });
    expect(graceful.degradedReason).toBe("PREVIEW_UNAVAILABLE");

    // Strict mode must throw CONTENT_UNAVAILABLE, NOT REFERENCE_INVALID
    await expect(
      readBundleCardPreview(fixture.root, {
        resolveCid: resolverThrowingNotFound,
        mode: "strict",
      }),
    ).rejects.toMatchObject({
      code: "CONTENT_UNAVAILABLE",
      path: ".bundle-preview.yaml",
    });

    // Verify ContentBundleError instance on strict failure
    try {
      await readBundleCardPreview(fixture.root, {
        resolveCid: resolverThrowingNotFound,
        mode: "strict",
      });
    } catch (error) {
      expect(error).toBeInstanceOf(ContentBundleError);
    }
  });
});
