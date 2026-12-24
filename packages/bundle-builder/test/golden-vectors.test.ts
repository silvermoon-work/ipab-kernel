import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { CarReader } from "@ipld/car";
import * as dagPb from "@ipld/dag-pb";
import { parseBundleType } from "@ipab/bundle";
import { UnixFS } from "ipfs-unixfs";
import { importer } from "ipfs-unixfs-importer";
import { fixedSize } from "ipfs-unixfs-importer/chunker";
import { balanced } from "ipfs-unixfs-importer/layout";
import type { CID } from "multiformats/cid";
import { describe, expect, it } from "vitest";
import { encodeBundleCar, encodeSchemaCar, memoryTree } from "../src/index.js";

/**
 * Live golden test vectors loaded directly from
 * `spec/golden-vectors/unixfs-v1.json` and `spec/golden-vectors/bundle-tid.json`
 * (shared with Rust kernel tests).
 */
interface RawFileVector {
  readonly id: string;
  readonly input: {
    readonly kind: "file";
    readonly byteLength: number;
  };
  readonly expected: {
    readonly rootCid: string;
    readonly blockCount: number;
    readonly tsize: number;
    readonly rootBlockBytes: number;
    readonly rootSha256Hex: string;
    readonly rootLinks: number;
    readonly rootBlockHex?: string;
    readonly tailGroup?: {
      readonly cid: string;
      readonly tsize: number;
      readonly blockHex: string;
    };
  };
}

interface RawDirectoryVector {
  readonly id: string;
  readonly input: {
    readonly kind: "directory";
    readonly entries:
      | { readonly names: readonly string[] }
      | {
          readonly count: number;
          readonly decimalWidth: number;
          readonly lastSuffix: string;
        };
  };
  readonly expected: {
    readonly rootCid: string;
    readonly blockCount: number;
    readonly tsize: number;
    readonly rootBlockBytes: number;
    readonly rootSha256Hex: string;
    readonly rootLinks: number;
    readonly layout: "Directory" | "HAMTShard";
    readonly rootBlockHex?: string;
    readonly sortedNames?: readonly string[];
    readonly rootDataHex?: string;
  };
}

interface UnixfsGoldenFile {
  readonly schemaVersion: number;
  readonly specVersion: string;
  readonly suite: string;
  readonly vectors: readonly (RawFileVector | RawDirectoryVector)[];
}

interface RawTypeVector {
  readonly id: string;
  readonly input: {
    readonly kind: "type";
    readonly yaml: string;
  };
  readonly expected: {
    readonly valid: true;
    readonly dagCborHex: string;
    readonly tid: string;
  };
}

interface BundleTidGoldenFile {
  readonly schemaVersion: number;
  readonly suite: string;
  readonly vectors: readonly {
    readonly id: string;
    readonly input: { readonly kind: string; readonly yaml: string };
    readonly expected: {
      readonly valid: boolean;
      readonly dagCborHex?: string;
      readonly tid?: string;
    };
  }[];
}

const UNIXFS_GOLDEN_URL = new URL(
  "../../../spec/golden-vectors/unixfs-v1.json",
  import.meta.url,
);
const UNIXFS_GOLDEN = JSON.parse(
  readFileSync(UNIXFS_GOLDEN_URL, "utf8"),
) as UnixfsGoldenFile;

const FILE_VECTORS = UNIXFS_GOLDEN.vectors.filter(
  (v): v is RawFileVector => v.input.kind === "file",
);
const DIRECTORY_VECTORS = UNIXFS_GOLDEN.vectors.filter(
  (v): v is RawDirectoryVector => v.input.kind === "directory",
);

const BUNDLE_TID_GOLDEN_URL = new URL(
  "../../../spec/golden-vectors/bundle-tid.json",
  import.meta.url,
);
const BUNDLE_TID_GOLDEN = JSON.parse(
  readFileSync(BUNDLE_TID_GOLDEN_URL, "utf8"),
) as BundleTidGoldenFile;

const TYPE_VECTORS = BUNDLE_TID_GOLDEN.vectors.filter(
  (v): v is RawTypeVector => v.input.kind === "type" && v.expected.valid,
);

function generatePatternBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    bytes[i] = i % 251;
  }
  return bytes;
}

function createMemoryBlockstore(): {
  blocks: Map<string, Uint8Array>;
  put: (
    cid: CID,
    value: Uint8Array | Iterable<Uint8Array> | AsyncIterable<Uint8Array>,
  ) => Promise<CID>;
} {
  const blocks = new Map<string, Uint8Array>();
  return {
    blocks,
    async put(cid, value) {
      const chunks: Uint8Array[] = [];
      let total = 0;
      for await (const chunk of value instanceof Uint8Array ? [value] : value) {
        chunks.push(chunk);
        total += chunk.length;
      }
      const merged = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.length;
      }
      blocks.set(cid.toV1().toString(), merged);
      return cid;
    },
  };
}

function measureReachableDag(
  rootCid: CID,
  blocks: ReadonlyMap<string, Uint8Array>,
): { blockCount: number; tsize: number } {
  const visited = new Set<string>();
  const tsizeCache = new Map<string, number>();

  const walk = (cid: CID): number => {
    const key = cid.toV1().toString();
    visited.add(key);
    const cached = tsizeCache.get(key);
    if (cached !== undefined) return cached;
    const bytes = blocks.get(key);
    expect(bytes).toBeDefined();
    let size = bytes!.length;
    if (cid.code === dagPb.code) {
      const node = dagPb.decode(bytes!);
      for (const link of node.Links) {
        size += walk(link.Hash);
      }
    }
    tsizeCache.set(key, size);
    return size;
  };

  const tsize = walk(rootCid);
  return { blockCount: visited.size, tsize };
}

function directoryEntryNames(
  entries: RawDirectoryVector["input"]["entries"],
): string[] {
  if ("names" in entries) return [...entries.names];
  const names: string[] = [];
  for (let i = 0; i < entries.count; i++) {
    const base = String(i).padStart(entries.decimalWidth, "0");
    names.push(i === entries.count - 1 ? `${base}${entries.lastSuffix}` : base);
  }
  return names;
}

describe(
  "ipab-kernel golden vectors: spec/golden-vectors/unixfs-v1.json",
  { tags: ["unit"] },
  () => {
    it("loads every vector from spec/golden-vectors/unixfs-v1.json", () => {
      expect(UNIXFS_GOLDEN.schemaVersion).toBe(1);
      expect(UNIXFS_GOLDEN.suite).toBe("unixfs-v1");
      expect(FILE_VECTORS.length).toBeGreaterThan(0);
      expect(DIRECTORY_VECTORS.length).toBeGreaterThan(0);
      expect(FILE_VECTORS.length + DIRECTORY_VECTORS.length).toBe(
        UNIXFS_GOLDEN.vectors.length,
      );
    });

    it.each(FILE_VECTORS)(
      "matches ABI §4.1 UnixFS file CID, block structure, and tsize for $id",
      { timeout: 30_000 },
      async (vector) => {
        const store = createMemoryBlockstore();
        const bytes = generatePatternBytes(vector.input.byteLength);
        let rootCid: CID | undefined;

        for await (const entry of importer([{ content: bytes }], store, {
          cidVersion: 1,
          rawLeaves: true,
          reduceSingleLeafToSelf: false,
          chunker: fixedSize({ chunkSize: 262_144 }),
          layout: balanced({ maxChildrenPerNode: 174 }),
          wrapWithDirectory: false,
          shardSplitThresholdBytes: 262_144,
          shardSplitStrategy: "block-bytes",
          shardFanoutBits: 8,
        })) {
          rootCid = entry.cid;
        }

        expect(rootCid).toBeDefined();
        expect(rootCid!.toString()).toBe(vector.expected.rootCid);

        const rootBlock = store.blocks.get(vector.expected.rootCid);
        expect(rootBlock).toBeDefined();
        expect(rootBlock!.length).toBe(vector.expected.rootBlockBytes);
        expect(createHash("sha256").update(rootBlock!).digest("hex")).toBe(
          vector.expected.rootSha256Hex,
        );
        if (vector.expected.rootBlockHex !== undefined) {
          expect(Buffer.from(rootBlock!).toString("hex")).toBe(
            vector.expected.rootBlockHex,
          );
        }

        const rootNode = dagPb.decode(rootBlock!);
        expect(rootNode.Links).toHaveLength(vector.expected.rootLinks);

        const stats = measureReachableDag(rootCid!, store.blocks);
        expect(stats.blockCount).toBe(vector.expected.blockCount);
        expect(stats.tsize).toBe(vector.expected.tsize);

        if (vector.expected.tailGroup !== undefined) {
          const tailLink = rootNode.Links[1];
          expect(tailLink).toBeDefined();
          expect(tailLink!.Hash.toString()).toBe(vector.expected.tailGroup.cid);
          expect(tailLink!.Tsize).toBe(vector.expected.tailGroup.tsize);
          const tailBlock = store.blocks.get(vector.expected.tailGroup.cid);
          expect(tailBlock).toBeDefined();
          expect(Buffer.from(tailBlock!).toString("hex")).toBe(
            vector.expected.tailGroup.blockHex,
          );
        }
      },
    );

    it.each(DIRECTORY_VECTORS)(
      "matches ABI §4.1 UnixFS directory & HAMTShard CID for $id",
      { timeout: 30_000 },
      async (vector) => {
        const store = createMemoryBlockstore();
        const fileBytes = generatePatternBytes(1);
        const candidates = directoryEntryNames(vector.input.entries).map(
          (name) => ({
            path: name,
            content: fileBytes,
          }),
        );

        let rootCid: CID | undefined;
        for await (const entry of importer(candidates, store, {
          cidVersion: 1,
          rawLeaves: true,
          reduceSingleLeafToSelf: false,
          chunker: fixedSize({ chunkSize: 262_144 }),
          layout: balanced({ maxChildrenPerNode: 174 }),
          wrapWithDirectory: true,
          shardSplitThresholdBytes: 262_144,
          shardSplitStrategy: "block-bytes",
          shardFanoutBits: 8,
        })) {
          rootCid = entry.cid;
        }

        expect(rootCid).toBeDefined();
        expect(rootCid!.toString()).toBe(vector.expected.rootCid);

        const rootBlock = store.blocks.get(vector.expected.rootCid);
        expect(rootBlock).toBeDefined();
        expect(rootBlock!.length).toBe(vector.expected.rootBlockBytes);
        expect(createHash("sha256").update(rootBlock!).digest("hex")).toBe(
          vector.expected.rootSha256Hex,
        );
        if (vector.expected.rootBlockHex !== undefined) {
          expect(Buffer.from(rootBlock!).toString("hex")).toBe(
            vector.expected.rootBlockHex,
          );
        }

        const rootNode = dagPb.decode(rootBlock!);
        expect(rootNode.Links).toHaveLength(vector.expected.rootLinks);

        const unixfs = UnixFS.unmarshal(rootNode.Data!);
        const actualLayout =
          unixfs.type === "hamt-sharded-directory" ? "HAMTShard" : "Directory";
        expect(actualLayout).toBe(vector.expected.layout);

        if (vector.expected.sortedNames !== undefined) {
          expect(rootNode.Links.map((link) => link.Name)).toEqual(
            vector.expected.sortedNames,
          );
        }
        if (vector.expected.rootDataHex !== undefined) {
          expect(Buffer.from(rootNode.Data!).toString("hex")).toBe(
            vector.expected.rootDataHex,
          );
        }

        const stats = measureReachableDag(rootCid!, store.blocks);
        expect(stats.blockCount).toBe(vector.expected.blockCount);
        expect(stats.tsize).toBe(vector.expected.tsize);
      },
    );

    it.each(TYPE_VECTORS)(
      "aligns encodeSchemaCar CID and DAG-CBOR bytes with bundle-tid.json for $id",
      async (vector) => {
        const parsed = parseBundleType(Buffer.from(vector.input.yaml, "utf8"));
        const car = await encodeSchemaCar(parsed);
        expect(car.cid.toString()).toBe(vector.expected.tid);
        expect(Buffer.from(car.schema.bytes).toString("hex")).toBe(
          vector.expected.dagCborHex,
        );
      },
    );

    it("aligns encodeBundleCar file CIDs with ABI §4.1 including <= 256 KiB single-leaf files", async () => {
      const targetIds = [
        ["zero.bin", "file-0"],
        ["one.bin", "file-1"],
        ["eleven.bin", "file-11"],
        ["exact.bin", "file-262144"],
        ["multi.bin", "file-262145"],
      ] as const;

      const entries = new Map<string, Uint8Array>([
        [
          ".bundle.yaml",
          Buffer.from(
            "title: Golden\nentry: multi.bin\ntype: type.yaml\n",
            "utf8",
          ),
        ],
        [
          "type.yaml",
          Buffer.from("contentType: application/octet-stream\n", "utf8"),
        ],
      ]);

      for (const [name, vectorId] of targetIds) {
        const vector = FILE_VECTORS.find((v) => v.id === vectorId);
        expect(vector).toBeDefined();
        entries.set(name, generatePatternBytes(vector!.input.byteLength));
      }

      const car = await encodeBundleCar(memoryTree(entries));
      try {
        const chunks: Uint8Array[] = [];
        const reader = car.stream.getReader();
        for (;;) {
          const next = await reader.read();
          if (next.done) break;
          chunks.push(next.value);
        }
        const carReader = await CarReader.fromBytes(Buffer.concat(chunks));
        const rootBlock = await carReader.get(car.cid);
        expect(rootBlock).toBeDefined();
        const rootNode = dagPb.decode(rootBlock!.bytes);

        for (const [name, vectorId] of targetIds) {
          const vector = FILE_VECTORS.find((v) => v.id === vectorId);
          expect(vector).toBeDefined();
          const link = rootNode.Links.find((item) => item.Name === name);
          expect(link?.Hash.toString()).toBe(vector!.expected.rootCid);
          const block = await carReader.get(link!.Hash);
          expect(block).toBeDefined();
          expect(Buffer.from(block!.bytes).toString("hex")).toBe(
            vector!.expected.rootBlockHex,
          );
        }
      } finally {
        await car.close();
      }
    });
  },
);
