import { afterEach, describe, expect, it } from "vitest";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { randomUUID } from "node:crypto";
import { CarBlockIterator } from "@ipld/car/iterator";
import type { CID } from "multiformats/cid";
import {
  ContentBundleError,
  bundleLimits,
  canonicalJson,
  openBundle,
  parseBundleManifest,
  parseBundlePreview,
  readBundleCardPreview,
} from "@ipab/bundle";
import type { BundlePreviewMetadata } from "@ipab/bundle";
import {
  encodeBundleCar,
  encodePreviewManifest,
  memoryTree,
  readBytes,
  withBundleCardPreview,
} from "../src/index.js";
import type { BundleCardPreviewInput, ReadonlyFileTree } from "../src/index.js";
import { filesystemTree } from "../src/node.js";

const text = (value: string) => new TextEncoder().encode(value);
const decodeUtf8 = (bytes: Uint8Array) =>
  new TextDecoder("utf-8", { fatal: true }).decode(bytes);

const VALID_PNG = Uint8Array.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49,
  0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
  0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44,
  0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d,
  0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42,
  0x60, 0x82,
]);

const VALID_JPEG = Uint8Array.from([
  0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01,
  0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9,
]);

const VALID_WEBP = Uint8Array.from([
  0x52, 0x49, 0x46, 0x46, 0x1a, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56,
  0x50, 0x38, 0x4c, 0x0d, 0x00, 0x00, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x10, 0x07,
  0x10, 0x11, 0x11, 0x88, 0x88, 0xfe, 0x07, 0x00,
]);

function makeFtyp(
  majorBrand: string,
  compatibleBrands: readonly string[],
): Uint8Array {
  const size = 16 + compatibleBrands.length * 4;
  const bytes = new Uint8Array(size);
  bytes[0] = (size >>> 24) & 0xff;
  bytes[1] = (size >>> 16) & 0xff;
  bytes[2] = (size >>> 8) & 0xff;
  bytes[3] = size & 0xff;
  bytes.set(text("ftyp"), 4);
  bytes.set(text(majorBrand), 8);
  compatibleBrands.forEach((brand, index) => {
    bytes.set(text(brand), 16 + index * 4);
  });
  return bytes;
}

const VALID_AVIF = makeFtyp("avif", ["mif1", "miaf"]);
const ANIMATED_AVIF = makeFtyp("avis", ["avif", "mif1"]);

const TYPE_DEFINITION = {
  schema: { type: "object" },
  contentType: "application/json",
};

function makeBaseTree(
  overrides: Readonly<Record<string, Uint8Array>> = {},
  manifest: Record<string, unknown> = {
    title: "Project Plan",
    description: "Q2 milestone plan",
    entry: "note.json",
    type: ".bundle-type.yaml",
  },
): ReadonlyFileTree {
  const files = new Map<string, Uint8Array>([
    [".bundle.yaml", canonicalJson(manifest)],
    [".bundle-type.yaml", canonicalJson(TYPE_DEFINITION)],
    ["note.json", text('{"ok":true}')],
    ["assets/readme.txt", text("keep me")],
  ]);
  for (const [key, value] of Object.entries(overrides)) {
    files.set(key, value);
  }
  return memoryTree(files);
}

async function consume(
  stream: ReadableStream<Uint8Array>,
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const part of stream) chunks.push(part);
  const result = new Uint8Array(
    chunks.reduce((sum, part) => sum + part.length, 0),
  );
  let offset = 0;
  for (const part of chunks) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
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
    blocks,
    resolveCid: (cid: CID) => {
      const value = blocks.get(cid.toString());
      if (!value) throw new Error(`Missing block ${cid.toString()}`);
      return Promise.resolve(value);
    },
  };
}

function expectBundleError(
  action: () => unknown,
  code: ContentBundleError["code"],
): void {
  try {
    action();
    expect.unreachable(`Expected ContentBundleError(${code})`);
  } catch (error) {
    expect(error).toBeInstanceOf(ContentBundleError);
    expect((error as ContentBundleError).code).toBe(code);
  }
}

async function expectBundleErrorAsync(
  action: () => Promise<unknown>,
  code: ContentBundleError["code"],
): Promise<void> {
  try {
    await action();
    expect.unreachable(`Expected ContentBundleError(${code})`);
  } catch (error) {
    expect(error).toBeInstanceOf(ContentBundleError);
    expect((error as ContentBundleError).code).toBe(code);
  }
}

const tempDirs: string[] = [];
afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

describe("encodePreviewManifest", { tags: ["unit"] }, () => {
  it("serializes valid preview metadata to canonical LF-terminated single-document YAML and round-trips", () => {
    const validPreview: BundlePreviewMetadata = {
      title: "Q2 产品里程碑计划",
      description: "覆盖 M4 交付物、跨设备同步验证与发布窗口安排",
      layout: "large",
      thumbnail: {
        path: "preview/cover.webp",
        alt: "封面",
        width: 1200,
        height: 630,
      },
    };

    const bytes = encodePreviewManifest(validPreview);
    const yaml = decodeUtf8(bytes);

    expect(yaml.endsWith("\n")).toBe(true);
    expect(yaml.endsWith("\n\n")).toBe(false);
    expect(yaml).not.toContain("\r\n");
    expect(yaml).toContain("layout: large\n");
    expect(yaml).toContain("  path: preview/cover.webp\n");
    expect(parseBundlePreview(bytes)).toEqual(validPreview);
  });

  it("handles empty preview objects and thumbnails with omitted dimensions/alt", () => {
    const emptyBytes = encodePreviewManifest({});
    expect(decodeUtf8(emptyBytes)).toBe("{}\n");
    expect(parseBundlePreview(emptyBytes)).toEqual({});

    const parsedWithoutDims = parseBundlePreview(
      text("thumbnail:\n  path: preview/cover.png\n"),
    );
    expect(parsedWithoutDims).toEqual({
      thumbnail: {
        path: "preview/cover.png",
        alt: "",
        width: null,
        height: null,
      },
    });
    const reencoded = encodePreviewManifest(parsedWithoutDims);
    expect(decodeUtf8(reencoded)).toBe(
      "thumbnail:\n  path: preview/cover.png\n",
    );
    expect(parseBundlePreview(reencoded)).toEqual(parsedWithoutDims);
  });

  it("quotes YAML-sensitive strings cleanly without losing fidelity", () => {
    const trickyCases: readonly BundlePreviewMetadata[] = [
      {
        title: "true",
        description: "",
        layout: "compact",
      },
      {
        title: "123",
        description:
          "Key: value # not a comment\r\nLine 2\u2028Line 3\u2029End",
      },
      {
        title: "- leading dash",
        description: "  spaced  ",
      },
      {
        title: ".inf",
        description: "---",
      },
      {
        title: "0x1a",
        description: "quote \"double\" and 'single'",
      },
    ];

    for (const preview of trickyCases) {
      const bytes = encodePreviewManifest(preview);
      const yaml = decodeUtf8(bytes);
      expect(yaml.endsWith("\n")).toBe(true);
      expect(yaml).not.toContain("\r\n");
      expect(parseBundlePreview(bytes)).toEqual(preview);
    }
  });

  it("rejects unknown keys, single-sided dimensions, non-objects, and unsafe thumbnail paths", () => {
    expectBundleError(
      () =>
        encodePreviewManifest({
          title: "Card",
          caption: "legacy field",
        } as unknown as BundlePreviewMetadata),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: {
            path: "preview/cover.png",
            alt: "Cover",
            width: 1200,
          },
        } as unknown as BundlePreviewMetadata),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: {
            path: "preview/cover.png",
            alt: "Cover",
            width: 1200,
            height: null,
          },
        }),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: {
            path: "preview/cover.png",
            alt: "",
            width: null,
            height: null,
            extra: true,
          },
        } as unknown as BundlePreviewMetadata),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () => encodePreviewManifest(null as unknown as BundlePreviewMetadata),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: "preview/cover.png",
        } as unknown as BundlePreviewMetadata),
      "MANIFEST_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: {
            path: "../bad.png",
            alt: "",
            width: null,
            height: null,
          },
        }),
      "PATH_INVALID",
    );
    expectBundleError(
      () =>
        encodePreviewManifest({
          thumbnail: {
            path: ".hidden/cover.png",
            alt: "",
            width: null,
            height: null,
          },
        }),
      "PATH_INVALID",
    );
  });
});

describe(
  "withBundleCardPreview & encodeBundleCar (TC-C14)",
  { tags: ["unit"] },
  () => {
    it("attaches explicit .bundle-preview.yaml and custom meta/card.yaml immutably while preserving TID", async () => {
      const baseTree = makeBaseTree();
      const baseCar = await encodeBundleCar(baseTree);
      const baseSchemaCid = baseCar.schema.cid.toString();
      await baseCar.close();

      const validPreview: BundlePreviewMetadata = {
        title: "Q2 产品里程碑计划",
        description: "覆盖 M4 交付物",
        layout: "large",
        thumbnail: {
          path: "preview/cover.webp",
          alt: "封面",
          width: 1200,
          height: 630,
        },
      };

      for (const previewPath of [".bundle-preview.yaml", "meta/card.yaml"]) {
        const mutableThumb = Uint8Array.from(VALID_WEBP);
        const wrapped = withBundleCardPreview(baseTree, {
          previewPath,
          preview: validPreview,
          thumbnailBytes: mutableThumb,
        });

        // Mutating caller's buffer after wrapping must not affect wrapped tree.
        mutableThumb.fill(0);

        // Original tree remains completely untouched.
        const originalManifest = parseBundleManifest(
          await readBytes(baseTree, ".bundle.yaml", bundleLimits.manifestBytes),
        );
        expect(originalManifest.preview).toBeUndefined();
        await expect(baseTree.read(previewPath)).rejects.toThrow();
        await expect(baseTree.read("preview/cover.webp")).rejects.toThrow();

        // Wrapped tree exposes updated .bundle.yaml, preview file, thumbnail, and existing files.
        const updatedManifest = parseBundleManifest(
          await readBytes(wrapped, ".bundle.yaml", bundleLimits.manifestBytes),
        );
        expect(updatedManifest).toEqual({
          title: "Project Plan",
          description: "Q2 milestone plan",
          entry: "note.json",
          type: ".bundle-type.yaml",
          preview: previewPath,
        });
        expect(
          decodeUtf8(await readBytes(wrapped, "assets/readme.txt", 1024)),
        ).toBe("keep me");

        const encoded = await encodeBundleCar(wrapped);
        expect(encoded.schema.cid.toString()).toBe(baseSchemaCid);
        const decoded = await decodeCar(await consume(encoded.stream));

        const bundle = await openBundle(decoded.root, {
          resolveCid: decoded.resolveCid,
        });
        expect(bundle.manifest.preview).toBe(previewPath);
        expect(bundle.preview).toEqual(validPreview);
        expect(bundle.schemaKey).toBe(baseSchemaCid);

        const card = await readBundleCardPreview(decoded.root, {
          resolveCid: decoded.resolveCid,
          mode: "strict",
        });
        expect(card.schemaCid).toBe(baseSchemaCid);
        expect(card.source).toBe("preview-file");
        expect(card.degradedReason).toBeNull();
        expect(card.layout).toBe("large");
        expect(card.thumbnail).toEqual({
          path: "preview/cover.webp",
          mimeType: "image/webp",
          bytes: VALID_WEBP.byteLength,
          alt: "封面",
          width: 1200,
          height: 630,
        });
      }
    });

    it("supports all allowed static raster formats (PNG, JPEG, WebP, AVIF) and manifests without description", async () => {
      const baseTree = makeBaseTree(
        {},
        {
          title: "Minimal Bundle",
          entry: "note.json",
          type: ".bundle-type.yaml",
        },
      );
      const baseCar = await encodeBundleCar(baseTree);
      const baseSchemaCid = baseCar.schema.cid.toString();
      await baseCar.close();

      const formats = [
        { path: "thumbs/cover.png", bytes: VALID_PNG, mime: "image/png" },
        { path: "thumbs/cover.jpg", bytes: VALID_JPEG, mime: "image/jpeg" },
        { path: "thumbs/cover.webp", bytes: VALID_WEBP, mime: "image/webp" },
        { path: "thumbs/cover.avif", bytes: VALID_AVIF, mime: "image/avif" },
      ] as const;

      for (const fmt of formats) {
        const wrapped = withBundleCardPreview(baseTree, {
          previewPath: "meta/card.yaml",
          preview: {
            title: `Card ${fmt.mime}`,
            thumbnail: {
              path: fmt.path,
              alt: "",
              width: null,
              height: null,
            },
          },
          thumbnailBytes: fmt.bytes,
        });
        const encoded = await encodeBundleCar(wrapped);
        expect(encoded.schema.cid.toString()).toBe(baseSchemaCid);
        const decoded = await decodeCar(await consume(encoded.stream));
        const card = await readBundleCardPreview(decoded.root, {
          resolveCid: decoded.resolveCid,
          mode: "strict",
        });
        expect(card.thumbnail?.mimeType).toBe(fmt.mime);
        expect(card.description).toBe("");
      }
    });

    it("merges shared directories, replaces existing preview/thumbnail files, and supports reusing existing tree images", async () => {
      const existingTree = makeBaseTree({
        "meta/keep.txt": text("sibling"),
        "meta/card.yaml": text("title: Old\n"),
        "preview/cover.png": VALID_PNG,
      });

      // Replace existing preview file while reusing existing thumbnail in tree (thumbnailBytes omitted).
      const wrappedReuse = withBundleCardPreview(existingTree, {
        previewPath: "meta/card.yaml",
        preview: {
          title: "Updated Card",
          thumbnail: {
            path: "preview/cover.png",
            alt: "Existing PNG",
            width: 1,
            height: 1,
          },
        },
      });

      const metaEntries = await wrappedReuse.list("meta");
      expect(metaEntries).toEqual([
        { name: "card.yaml", kind: "file" },
        { name: "keep.txt", kind: "file" },
      ]);

      const encoded = await encodeBundleCar(wrappedReuse);
      const decoded = await decodeCar(await consume(encoded.stream));
      const bundle = await openBundle(decoded.root, {
        resolveCid: decoded.resolveCid,
      });
      expect(bundle.preview?.title).toBe("Updated Card");
      expect(bundle.files).toContain("meta/keep.txt");
      expect(bundle.files).toContain("preview/cover.png");
    });

    it("works over filesystemTree when previewPath introduces new subdirectories", async () => {
      const dir = resolve(
        "packages/bundle-builder/.test-work",
        `preview-${randomUUID()}`,
      );
      tempDirs.push(dir);
      await mkdir(dir, { recursive: true });
      await writeFile(
        join(dir, ".bundle.yaml"),
        canonicalJson({
          title: "FS Bundle",
          entry: "note.json",
          type: ".bundle-type.yaml",
        }),
      );
      await writeFile(
        join(dir, ".bundle-type.yaml"),
        canonicalJson(TYPE_DEFINITION),
      );
      await writeFile(join(dir, "note.json"), text("{}"));

      const fsTree = await filesystemTree(dir);
      const wrapped = withBundleCardPreview(fsTree, {
        previewPath: "meta/nested/card.yaml",
        preview: {
          title: "FS Preview",
          thumbnail: {
            path: "meta/nested/cover.png",
            alt: "FS",
            width: 1,
            height: 1,
          },
        },
        thumbnailBytes: VALID_PNG,
      });

      expect(await wrapped.list("meta/nested")).toEqual([
        { name: "card.yaml", kind: "file" },
        { name: "cover.png", kind: "file" },
      ]);

      const encoded = await encodeBundleCar(wrapped);
      const decoded = await decodeCar(await consume(encoded.stream));
      const bundle = await openBundle(decoded.root, {
        resolveCid: decoded.resolveCid,
      });
      expect(bundle.manifest.preview).toBe("meta/nested/card.yaml");
      expect(bundle.preview?.title).toBe("FS Preview");
    });

    it("strictly enforces explicit previewPath and rejects invalid/reserved/conflicting inputs", async () => {
      const baseTree = makeBaseTree();
      const preview: BundlePreviewMetadata = { title: "Card" };

      expectBundleError(
        () =>
          withBundleCardPreview(
            baseTree,
            null as unknown as BundleCardPreviewInput,
          ),
        "OPTIONS_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            preview,
          } as unknown as BundleCardPreviewInput),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "",
            preview,
          }),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "   ",
            preview,
          }),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "../bad.yaml",
            preview,
          }),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle.yaml",
            preview,
          }),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".BUNDLE-IGNORE/card.yaml",
            preview,
          }),
        "PATH_INVALID",
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "preview/cover.png",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
            },
          }),
        "PATH_INVALID",
      );

      // Conflicts with entry / type fail closed when reading .bundle.yaml / encoding CAR.
      const conflictEntry = withBundleCardPreview(baseTree, {
        previewPath: "note.json",
        preview,
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(conflictEntry),
        "PATH_INVALID",
      );

      const conflictType = withBundleCardPreview(baseTree, {
        previewPath: ".bundle-type.yaml",
        preview,
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(conflictType),
        "PATH_INVALID",
      );

      const customTypeTree = makeBaseTree(
        { "schema/type.yaml": canonicalJson(TYPE_DEFINITION) },
        {
          title: "Custom Type",
          entry: "note.json",
          type: "schema/type.yaml",
        },
      );
      const conflictThumbType = withBundleCardPreview(customTypeTree, {
        previewPath: "meta/card.yaml",
        preview: {
          thumbnail: {
            path: "schema/type.yaml",
            alt: "",
            width: null,
            height: null,
          },
        },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(conflictThumbType),
        "PATH_INVALID",
      );
    });

    it("rejects invalid thumbnailBytes synchronously (missing declaration, wrong type, empty, >512 KiB, SVG, HTML-as-PNG, animated AVIF)", () => {
      const baseTree = makeBaseTree();

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: { title: "No Thumb" },
            thumbnailBytes: VALID_PNG,
          }),
        "MANIFEST_INVALID",
      );

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: "not-bytes" as unknown as Uint8Array,
          }),
        "CONTENT_INVALID",
      );

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: new Uint8Array(0),
          }),
        "CONTENT_INVALID",
      );

      const oversizedPng = new Uint8Array(524_289);
      oversizedPng.set(VALID_PNG, 0);
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: oversizedPng,
          }),
        "LIMIT_EXCEEDED",
      );

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.svg",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: text("<svg xmlns='http://www.w3.org/2000/svg'/>"),
          }),
        "CONTENT_INVALID",
      );

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: text("<html><script>alert(1)</script></html>"),
          }),
        "CONTENT_INVALID",
      );

      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "meta/card.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.avif",
                alt: "",
                width: null,
                height: null,
              },
            },
            thumbnailBytes: ANIMATED_AVIF,
          }),
        "CONTENT_INVALID",
      );
    });

    it("fails closed during encodeBundleCar when thumbnailBytes is omitted and tree thumbnail is missing or invalid", async () => {
      // Missing thumbnail file
      const missingThumb = withBundleCardPreview(makeBaseTree(), {
        previewPath: "meta/card.yaml",
        preview: {
          thumbnail: {
            path: "preview/missing.png",
            alt: "",
            width: null,
            height: null,
          },
        },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(missingThumb),
        "REFERENCE_INVALID",
      );

      // SVG thumbnail already in tree
      const svgThumb = withBundleCardPreview(
        makeBaseTree({
          "preview/cover.svg": text("<svg/>"),
        }),
        {
          previewPath: "meta/card.yaml",
          preview: {
            thumbnail: {
              path: "preview/cover.svg",
              alt: "",
              width: null,
              height: null,
            },
          },
        },
      );
      await expectBundleErrorAsync(
        () => encodeBundleCar(svgThumb),
        "CONTENT_INVALID",
      );

      // HTML disguised as PNG already in tree
      const htmlAsPng = withBundleCardPreview(
        makeBaseTree({
          "preview/cover.png": text("<html><body>fake</body></html>"),
        }),
        {
          previewPath: "meta/card.yaml",
          preview: {
            thumbnail: {
              path: "preview/cover.png",
              alt: "",
              width: null,
              height: null,
            },
          },
        },
      );
      await expectBundleErrorAsync(
        () => encodeBundleCar(htmlAsPng),
        "CONTENT_INVALID",
      );

      // Oversized (>512 KiB) PNG already in tree
      const oversizedPng = new Uint8Array(524_289);
      oversizedPng.set(VALID_PNG, 0);
      const oversizedThumb = withBundleCardPreview(
        makeBaseTree({
          "preview/cover.png": oversizedPng,
        }),
        {
          previewPath: "meta/card.yaml",
          preview: {
            thumbnail: {
              path: "preview/cover.png",
              alt: "",
              width: null,
              height: null,
            },
          },
        },
      );
      await expectBundleErrorAsync(
        () => encodeBundleCar(oversizedThumb),
        "LIMIT_EXCEEDED",
      );
    });

    it("handles file/directory collisions, unrelated missing directories, unexpected list errors, and aborts", async () => {
      const fileAtMeta = makeBaseTree({ meta: text("i am a file") });
      const collisionDir = withBundleCardPreview(fileAtMeta, {
        previewPath: "meta/card.yaml",
        preview: { title: "Collide" },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(collisionDir),
        "PATH_INVALID",
      );

      const dirAtCard = makeBaseTree({ "meta/card.yaml/child.txt": text("x") });
      const collisionFile = withBundleCardPreview(dirAtCard, {
        previewPath: "meta/card.yaml",
        preview: { title: "Collide" },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(collisionFile),
        "PATH_INVALID",
      );

      const wrapped = withBundleCardPreview(makeBaseTree(), {
        previewPath: "meta/card.yaml",
        preview: { title: "Card" },
      });
      await expectBundleErrorAsync(() => wrapped.list("nope"), "PATH_INVALID");

      const controller = new AbortController();
      controller.abort(new Error("stop"));
      await expect(
        wrapped.list("", { signal: controller.signal }),
      ).rejects.toThrow("stop");
      await expect(
        wrapped.read("meta/card.yaml", { signal: controller.signal }),
      ).rejects.toThrow("stop");

      const failingTree: ReadonlyFileTree = {
        list() {
          return Promise.reject(new Error("boom"));
        },
        read() {
          return Promise.reject(new Error("boom"));
        },
      };
      const wrappedFailing = withBundleCardPreview(failingTree, {
        previewPath: "meta/card.yaml",
        preview: { title: "Card" },
      });
      await expect(wrappedFailing.list("meta")).rejects.toThrow("boom");
    });
  },
);

const VALID_SVG = text(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 80"><rect width="120" height="80" fill="#fff"/><text x="10" y="40">State</text></svg>',
);
const UNSAFE_SCRIPT_SVG = text(
  '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
);

describe(
  "TC-04.1 & TC-04.2: encodePreviewManifest and withBundleCardPreview snapshotFiles",
  { tags: ["unit"] },
  () => {
    it("encodePreviewManifest omits empty snapshots and round-trips populated snapshots cleanly", () => {
      const withoutSnapshots = encodePreviewManifest({ title: "No Snaps" });
      const withEmptySnapshots = encodePreviewManifest({
        title: "No Snaps",
        snapshots: [],
      });
      expect(decodeUtf8(withEmptySnapshots)).toBe(decodeUtf8(withoutSnapshots));
      expect(decodeUtf8(withEmptySnapshots)).not.toContain("snapshots:");

      const withSnapshots: BundlePreviewMetadata = {
        title: "Architecture",
        layout: "large",
        snapshots: [
          {
            id: "state-order",
            path: "preview/state-order.svg",
            title: "订单状态机",
            alt: "状态流转图",
            width: 1200,
            height: 800,
          },
          {
            id: "slide-01",
            path: "preview/slide-01.webp",
          },
        ],
      };
      const bytes = encodePreviewManifest(withSnapshots);
      const yaml = decodeUtf8(bytes);
      expect(yaml).toContain("snapshots:\n");
      expect(yaml).toContain("  - id: state-order\n");
      expect(yaml).toContain("    path: preview/state-order.svg\n");
      expect(parseBundlePreview(bytes)).toEqual(withSnapshots);
    });

    it("TC-04.1: overlays thumbnail + snapshotFiles (SVG & raster), validates pre-existing tree snapshots, isolates input buffers, and encodes valid CAR", async () => {
      const baseTree = makeBaseTree({
        "preview/existing-slide.webp": VALID_WEBP,
      });
      const mutableSvg = Uint8Array.from(VALID_SVG);
      const mutableThumb = Uint8Array.from(VALID_PNG);

      const wrapped = withBundleCardPreview(baseTree, {
        previewPath: ".bundle-preview.yaml",
        preview: {
          title: "UML + Slides",
          layout: "large",
          thumbnail: {
            path: "preview/thumb.png",
            alt: "Thumb",
            width: 640,
            height: 360,
          },
          snapshots: [
            {
              id: "state-order",
              path: "preview/state.svg",
              title: "State Machine",
              alt: "Order states",
              width: 1200,
              height: 800,
            },
            {
              id: "slide-01",
              path: "preview/existing-slide.webp",
              title: "Slide 1",
              width: 1920,
              height: 1080,
            },
            {
              id: "cover-reuse",
              path: "preview/thumb.png",
              title: "Cover",
            },
          ],
        },
        thumbnailBytes: mutableThumb,
        snapshotFiles: {
          "preview/state.svg": mutableSvg,
          "preview/thumb.png": Uint8Array.from(VALID_PNG),
        },
      });

      // Mutate caller buffers to verify defensive copy
      mutableSvg.fill(0);
      mutableThumb.fill(0);

      const encoded = await encodeBundleCar(wrapped);
      const decoded = await decodeCar(await consume(encoded.stream));
      const bundle = await openBundle(decoded.root, {
        resolveCid: decoded.resolveCid,
      });

      expect(bundle.manifest.preview).toBe(".bundle-preview.yaml");
      expect(bundle.preview?.snapshots).toHaveLength(3);
      expect(bundle.preview?.snapshots?.[0]?.id).toBe("state-order");
      expect(bundle.preview?.snapshots?.[1]?.id).toBe("slide-01");
      expect(bundle.preview?.snapshots?.[2]?.id).toBe("cover-reuse");

      const svgFromBundle = await consume(
        await bundle.readFile("preview/state.svg"),
      );
      expect(svgFromBundle).toEqual(VALID_SVG);
      const webpFromBundle = await consume(
        await bundle.readFile("preview/existing-slide.webp"),
      );
      expect(webpFromBundle).toEqual(VALID_WEBP);

      const card = await readBundleCardPreview(decoded.root, {
        resolveCid: decoded.resolveCid,
        mode: "strict",
      });
      expect(card.snapshots).toHaveLength(3);
      expect(card.snapshots[0]?.mimeType).toBe("image/svg+xml");
      expect(card.snapshots[1]?.mimeType).toBe("image/webp");
      expect(card.snapshots[2]?.mimeType).toBe("image/png");
    });

    it("TC-04.2: strictly rejects invalid snapshotFiles, unsafe SVG, magic mismatch, oversized payloads, undeclared keys, conflicts, and missing/invalid tree snapshots", async () => {
      const baseTree = makeBaseTree();

      // Non-plain snapshotFiles
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: { title: "Card" },
            snapshotFiles: [] as unknown as Record<string, Uint8Array>,
          }),
        "OPTIONS_INVALID",
      );

      // Undeclared key in snapshotFiles
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.svg" }],
            },
            snapshotFiles: {
              "preview/s1.svg": VALID_SVG,
              "preview/extra.png": VALID_PNG,
            },
          }),
        "MANIFEST_INVALID",
      );

      // Non-Uint8Array value in snapshotFiles
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.svg" }],
            },
            snapshotFiles: {
              "preview/s1.svg": "not-bytes" as unknown as Uint8Array,
            },
          }),
        "CONTENT_INVALID",
      );

      // Unsafe SVG with <script>
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.svg" }],
            },
            snapshotFiles: {
              "preview/s1.svg": UNSAFE_SCRIPT_SVG,
            },
          }),
        "CONTENT_INVALID",
      );

      // Magic bytes mismatch with extension
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.webp" }],
            },
            snapshotFiles: {
              "preview/s1.webp": VALID_PNG,
            },
          }),
        "CONTENT_INVALID",
      );

      // Oversized SVG (> 512 KiB)
      const oversizedSvg = text(
        `<svg xmlns="http://www.w3.org/2000/svg"><desc>${"a".repeat(524_289)}</desc></svg>`,
      );
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.svg" }],
            },
            snapshotFiles: {
              "preview/s1.svg": oversizedSvg,
            },
          }),
        "LIMIT_EXCEEDED",
      );

      // Oversized raster (> 1 MiB)
      const oversizedRaster = new Uint8Array(1_048_577);
      oversizedRaster.set(VALID_PNG, 0);
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.png" }],
            },
            snapshotFiles: {
              "preview/s1.png": oversizedRaster,
            },
          }),
        "LIMIT_EXCEEDED",
      );

      // Snapshot path conflicts with previewPath
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: "preview/s1.svg",
            preview: {
              snapshots: [{ id: "s1", path: "preview/s1.svg" }],
            },
            snapshotFiles: {
              "preview/s1.svg": VALID_SVG,
            },
          }),
        "PATH_INVALID",
      );

      // Conflicting bytes when thumbnailBytes and snapshotFiles share a path
      expectBundleError(
        () =>
          withBundleCardPreview(baseTree, {
            previewPath: ".bundle-preview.yaml",
            preview: {
              thumbnail: {
                path: "preview/cover.png",
                alt: "",
                width: null,
                height: null,
              },
              snapshots: [{ id: "s1", path: "preview/cover.png" }],
            },
            thumbnailBytes: VALID_PNG,
            snapshotFiles: {
              "preview/cover.png": Uint8Array.from([...VALID_PNG, 0x00]),
            },
          }),
        "CONTENT_INVALID",
      );

      // Snapshot not in snapshotFiles and missing from baseTree -> REFERENCE_INVALID
      const missingSnap = withBundleCardPreview(baseTree, {
        previewPath: ".bundle-preview.yaml",
        preview: {
          snapshots: [{ id: "s1", path: "preview/missing.svg" }],
        },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(missingSnap),
        "REFERENCE_INVALID",
      );

      // Snapshot in baseTree with unsafe SVG -> CONTENT_INVALID
      const unsafeTreeSnap = withBundleCardPreview(
        makeBaseTree({ "preview/bad.svg": UNSAFE_SCRIPT_SVG }),
        {
          previewPath: ".bundle-preview.yaml",
          preview: {
            snapshots: [{ id: "s1", path: "preview/bad.svg" }],
          },
        },
      );
      await expectBundleErrorAsync(
        () => encodeBundleCar(unsafeTreeSnap),
        "CONTENT_INVALID",
      );

      // Snapshot path conflicts with manifest.type -> PATH_INVALID
      const customTypeTree = makeBaseTree(
        { "schema/type.png": canonicalJson(TYPE_DEFINITION) },
        {
          title: "Custom Type",
          entry: "note.json",
          type: "schema/type.png",
        },
      );
      const conflictTypeSnap = withBundleCardPreview(customTypeTree, {
        previewPath: ".bundle-preview.yaml",
        preview: {
          snapshots: [{ id: "s1", path: "schema/type.png" }],
        },
        snapshotFiles: {
          "schema/type.png": VALID_PNG,
        },
      });
      await expectBundleErrorAsync(
        () => encodeBundleCar(conflictTypeSnap),
        "PATH_INVALID",
      );
    });
  },
);
