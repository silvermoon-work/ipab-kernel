import { describe, expect, it } from "vitest";
import { CarBlockIterator } from "@ipld/car/iterator";
import type { CID } from "multiformats/cid";
import {
  ContentBundleError,
  canonicalJson,
  openBundle,
  readBundleCardPreview,
  readBundleSnapshot,
  readBundleThumbnail,
} from "@ipab/bundle";
import {
  encodeBundleCar,
  memoryTree,
  withBundleCardPreview,
} from "../src/index.js";

const text = (value: string) => new TextEncoder().encode(value);

const VALID_PNG = Uint8Array.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49,
  0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
  0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44,
  0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d,
  0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42,
  0x60, 0x82,
]);

const VALID_PNG_ALT = Uint8Array.from([...VALID_PNG, 0x00]);

const VALID_SVG = text(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100"><rect width="200" height="100" fill="#10b981"/></svg>',
);

function makeBaseTree() {
  return memoryTree(
    new Map<string, Uint8Array>([
      [
        ".bundle.yaml",
        canonicalJson({
          title: "QA Builder Bundle",
          description: "Mixed preview round-trip",
          entry: "note.json",
          type: ".bundle-type.yaml",
        }),
      ],
      [
        ".bundle-type.yaml",
        canonicalJson({
          contentType: "application/json",
          schema: { type: "object" },
        }),
      ],
      ["note.json", text('{"ok":true}')],
    ]),
  );
}

async function consume(
  stream: ReadableStream<Uint8Array>,
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const part of stream) chunks.push(part);
  const out = new Uint8Array(chunks.reduce((sum, c) => sum + c.length, 0));
  let offset = 0;
  for (const part of chunks) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

async function decodeCar(bytes: Uint8Array) {
  const iterator = await CarBlockIterator.fromIterable(
    ReadableStream.from([bytes]),
  );
  const roots = await iterator.getRoots();
  const blocks = new Map<string, Uint8Array>();
  for await (const block of iterator) {
    blocks.set(block.cid.toString(), block.bytes);
  }
  return {
    root: roots[0]!,
    resolveCid: (cid: CID) => {
      const value = blocks.get(cid.toString());
      if (!value) throw new Error(`Missing block ${cid.toString()}`);
      return Promise.resolve(value);
    },
  };
}

describe(
  "bundle-builder preview & SVG QA edge cases",
  { tags: ["unit"] },
  () => {
    it("rejects path traversal, reserved control paths, undeclared snapshots, and conflicting overlay bytes", () => {
      const base = makeBaseTree();

      for (const badPreviewPath of [
        ".bundle.yaml",
        ".bundle-ignore",
        "../escape.yaml",
        "meta\\preview.yaml",
      ]) {
        expect(() =>
          withBundleCardPreview(base, {
            previewPath: badPreviewPath,
            preview: { title: "Bad" },
          }),
        ).toThrow(ContentBundleError);
      }

      // SVG rejected as thumbnailBytes
      expect(() =>
        withBundleCardPreview(base, {
          previewPath: ".bundle-preview.yaml",
          preview: {
            thumbnail: {
              path: "preview/cover.svg",
              alt: "",
              width: null,
              height: null,
            },
          },
          thumbnailBytes: VALID_SVG,
        }),
      ).toThrow(ContentBundleError);

      // Unsafe SVG rejected immediately in snapshotFiles
      expect(() =>
        withBundleCardPreview(base, {
          previewPath: ".bundle-preview.yaml",
          preview: {
            snapshots: [{ id: "s1", path: "preview/evil.svg" }],
          },
          snapshotFiles: {
            "preview/evil.svg": text("<svg><script>alert(1)</script></svg>"),
          },
        }),
      ).toThrow(ContentBundleError);

      // Undeclared snapshotFiles key rejected
      expect(() =>
        withBundleCardPreview(base, {
          previewPath: ".bundle-preview.yaml",
          preview: {
            snapshots: [{ id: "s1", path: "preview/s1.png" }],
          },
          snapshotFiles: {
            "preview/s1.png": VALID_PNG,
            "preview/undeclared.png": VALID_PNG,
          },
        }),
      ).toThrow(ContentBundleError);

      // Conflicting bytes when thumbnail and snapshot share the same path
      expect(() =>
        withBundleCardPreview(base, {
          previewPath: ".bundle-preview.yaml",
          preview: {
            thumbnail: {
              path: "preview/shared.png",
              alt: "",
              width: null,
              height: null,
            },
            snapshots: [{ id: "s1", path: "preview/shared.png" }],
          },
          thumbnailBytes: VALID_PNG,
          snapshotFiles: {
            "preview/shared.png": VALID_PNG_ALT,
          },
        }),
      ).toThrow(ContentBundleError);
    });

    it("round-trips CAR with raster thumbnail + mixed raster/SVG snapshots and preserves TID", async () => {
      const base = makeBaseTree();
      const baseCar = await encodeBundleCar(base);
      const baseSchemaCid = baseCar.schema.cid.toString();
      await baseCar.close();

      const treeWithPreview = withBundleCardPreview(base, {
        previewPath: ".bundle-preview.yaml",
        preview: {
          title: "Architecture Spec",
          description: "Multi-page raster and vector snapshots",
          layout: "large",
          thumbnail: {
            path: "preview/cover.png",
            alt: "Cover",
            width: 800,
            height: 600,
          },
          snapshots: [
            { id: "cover", path: "preview/cover.png", title: "Cover Page" },
            {
              id: "diagram",
              path: "preview/diagram.svg",
              title: "System Graph",
            },
          ],
        },
        thumbnailBytes: VALID_PNG,
        snapshotFiles: {
          "preview/cover.png": VALID_PNG,
          "preview/diagram.svg": VALID_SVG,
        },
      });

      const car = await encodeBundleCar(treeWithPreview);
      try {
        expect(car.schema.cid.toString()).toBe(baseSchemaCid);
        const carBytes = await consume(car.stream);
        const decoded = await decodeCar(carBytes);

        const bundle = await openBundle(decoded.root, {
          resolveCid: decoded.resolveCid,
        });
        expect(bundle.schemaKey).toBe(baseSchemaCid);
        expect(bundle.preview?.snapshots).toHaveLength(2);

        const card = await readBundleCardPreview(decoded.root, {
          resolveCid: decoded.resolveCid,
          mode: "strict",
        });
        expect(card.degradedReason).toBeNull();
        expect(card.thumbnail?.mimeType).toBe("image/png");
        expect(card.snapshots.map((s) => [s.id, s.mimeType])).toEqual([
          ["cover", "image/png"],
          ["diagram", "image/svg+xml"],
        ]);

        const thumb = await readBundleThumbnail(decoded.root, {
          resolveCid: decoded.resolveCid,
        });
        expect(thumb.bytes).toEqual(VALID_PNG);

        const svgSnap = await readBundleSnapshot(decoded.root, "diagram", {
          resolveCid: decoded.resolveCid,
        });
        expect(svgSnap.mimeType).toBe("image/svg+xml");
        expect(svgSnap.bytes).toEqual(VALID_SVG);
      } finally {
        await car.close();
      }
    });
  },
);
