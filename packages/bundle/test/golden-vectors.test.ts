import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { importer } from "ipfs-unixfs-importer";
import { fixedSize } from "ipfs-unixfs-importer/chunker";
import { balanced } from "ipfs-unixfs-importer/layout";
import type { CID } from "multiformats/cid";
import {
  ContentBundleError,
  decodeSchema,
  encodeSchema,
  parseBundleManifest,
  parseBundleType,
} from "../src/index.js";

/**
 * Live golden test vectors loaded directly from
 * `spec/golden-vectors/bundle-tid.json` (shared with Rust kernel tests).
 */
interface RawTypeVector {
  readonly id: string;
  readonly input: {
    readonly kind: "type";
    readonly yaml: string;
  };
  readonly expected: {
    readonly valid: true;
    readonly normalized: Record<string, unknown>;
    readonly dagCborHex: string;
    readonly tid: string;
  };
}

interface RawValidManifestVector {
  readonly id: string;
  readonly input: {
    readonly kind: "manifest";
    readonly yaml: string;
  };
  readonly expected: {
    readonly valid: true;
    readonly normalized: {
      readonly title: string;
      readonly description: string;
      readonly entry: string;
      readonly type: string;
      readonly preview: string | null;
    };
    readonly manifestCid: string;
  };
}

interface RawInvalidManifestVector {
  readonly id: string;
  readonly input: {
    readonly kind: "manifest";
    readonly yaml: string;
  };
  readonly expected: {
    readonly valid: false;
  };
}

type RawBundleTidVector =
  RawTypeVector | RawValidManifestVector | RawInvalidManifestVector;

interface BundleTidGoldenFile {
  readonly schemaVersion: number;
  readonly specVersion: string;
  readonly suite: string;
  readonly vectors: readonly RawBundleTidVector[];
}

const GOLDEN_URL = new URL(
  "../../../spec/golden-vectors/bundle-tid.json",
  import.meta.url,
);
const GOLDEN_FILE = JSON.parse(
  readFileSync(GOLDEN_URL, "utf8"),
) as BundleTidGoldenFile;

const TYPE_VECTORS = GOLDEN_FILE.vectors.filter(
  (v): v is RawTypeVector => v.input.kind === "type" && v.expected.valid,
);
const VALID_MANIFEST_VECTORS = GOLDEN_FILE.vectors.filter(
  (v): v is RawValidManifestVector =>
    v.input.kind === "manifest" && v.expected.valid,
);
const INVALID_MANIFEST_VECTORS = GOLDEN_FILE.vectors.filter(
  (v): v is RawInvalidManifestVector =>
    v.input.kind === "manifest" && !v.expected.valid,
);

async function unixfsFileCid(bytes: Uint8Array): Promise<string> {
  const blockstore = {
    put: (cid: CID): Promise<CID> => Promise.resolve(cid),
  };
  let rootCid: CID | undefined;
  for await (const entry of importer([{ content: bytes }], blockstore, {
    cidVersion: 1,
    rawLeaves: true,
    reduceSingleLeafToSelf: false,
    chunker: fixedSize({ chunkSize: 262_144 }),
    layout: balanced({ maxChildrenPerNode: 174 }),
    wrapWithDirectory: false,
  })) {
    rootCid = entry.cid;
  }
  expect(rootCid).toBeDefined();
  return rootCid!.toString();
}

describe(
  "ipab-kernel golden vectors: spec/golden-vectors/bundle-tid.json",
  { tags: ["unit"] },
  () => {
    it("loads every vector from spec/golden-vectors/bundle-tid.json", () => {
      expect(GOLDEN_FILE.schemaVersion).toBe(1);
      expect(GOLDEN_FILE.suite).toBe("bundle-tid");
      expect(TYPE_VECTORS.length).toBeGreaterThan(0);
      expect(VALID_MANIFEST_VECTORS.length).toBeGreaterThan(0);
      expect(INVALID_MANIFEST_VECTORS.length).toBeGreaterThan(0);
      expect(
        TYPE_VECTORS.length +
          VALID_MANIFEST_VECTORS.length +
          INVALID_MANIFEST_VECTORS.length,
      ).toBe(GOLDEN_FILE.vectors.length);
    });

    it.each(TYPE_VECTORS)(
      "matches canonical DAG-CBOR bytes and TID for $id",
      async (vector) => {
        const parsed = parseBundleType(Buffer.from(vector.input.yaml, "utf8"));
        expect(parsed).toEqual(vector.expected.normalized);

        const encoded = await encodeSchema(parsed);
        expect(Buffer.from(encoded.bytes).toString("hex")).toBe(
          vector.expected.dagCborHex,
        );
        expect(encoded.cid.toString()).toBe(vector.expected.tid);

        const decoded = await decodeSchema(encoded.cid, encoded.bytes);
        expect(decoded.type).toEqual(parsed);
        expect(decoded.cid.toString()).toBe(vector.expected.tid);
      },
    );

    it.each(VALID_MANIFEST_VECTORS)(
      "matches five-field ABI manifest view and manifestCid for $id",
      async (vector) => {
        const bytes = Buffer.from(vector.input.yaml, "utf8");
        const parsed = parseBundleManifest(bytes, 65_536);
        const projected = {
          title: parsed.title,
          description: parsed.description,
          entry: parsed.entry,
          type: parsed.type,
          preview: parsed.preview ?? null,
        };
        expect(projected).toEqual(vector.expected.normalized);
        expect(await unixfsFileCid(bytes)).toBe(vector.expected.manifestCid);
      },
    );

    it.each(INVALID_MANIFEST_VECTORS)(
      "rejects invalid manifest vector $id",
      (vector) => {
        const bytes = Buffer.from(vector.input.yaml, "utf8");
        let caught: unknown;
        try {
          parseBundleManifest(bytes, 65_536);
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(ContentBundleError);
        expect(["PATH_INVALID", "MANIFEST_INVALID"]).toContain(
          (caught as ContentBundleError).code,
        );
      },
    );
  },
);
