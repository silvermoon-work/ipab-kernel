import { describe, expect, it } from "vitest";
import { importer } from "ipfs-unixfs-importer";
import type { CID } from "multiformats/cid";
import {
  ContentBundleError,
  canonicalJson,
  openBundle,
  readBundleCardPreview,
  readBundleSnapshot,
  readBundleThumbnail,
  validateBundleSnapshotPath,
  validateBundleThumbnailPath,
  validateSnapshotBytes,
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

const VALID_SVG = text(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#0ea5e9"/></svg>',
);

async function buildBundleTree(files: Record<string, Uint8Array>) {
  const blocks = new Map<string, Uint8Array>();
  let root: CID | undefined;
  for await (const item of importer(
    Object.entries(files).map(([path, content]) => ({ path, content })),
    {
      put(cid, bytes) {
        if (!(bytes instanceof Uint8Array))
          throw new Error("Unexpected block bytes.");
        blocks.set(cid.toString(), bytes);
        return Promise.resolve(cid);
      },
    },
    { cidVersion: 1, rawLeaves: true, wrapWithDirectory: true },
  )) {
    root = item.cid;
  }
  if (!root) throw new Error("Empty tree.");
  const resolveCid = (cid: CID, options: { signal?: AbortSignal } = {}) => {
    options.signal?.throwIfAborted();
    const bytes = blocks.get(cid.toString());
    if (!bytes) throw new Error(`Missing block: ${cid.toString()}`);
    return Promise.resolve(bytes);
  };
  return { root, resolveCid };
}

describe(
  "bundle preview & shallow open QA edge cases",
  { tags: ["unit"] },
  () => {
    it("enforces thumbnail vs snapshot format boundary: SVG rejected as thumbnail, accepted as snapshot", async () => {
      const fixture = await buildBundleTree({
        ".bundle.yaml": canonicalJson({
          title: "Diagram Bundle",
          description: "Vector preview test",
          entry: "doc.json",
          type: ".bundle-type.yaml",
          preview: ".bundle-preview.yaml",
        }),
        ".bundle-type.yaml": canonicalJson({
          contentType: "application/json",
          schema: { type: "object" },
        }),
        "doc.json": text('{"ok":true}'),
        ".bundle-preview.yaml": text(
          [
            "title: Diagram Card",
            "thumbnail:",
            "  path: preview/diagram.svg",
            "snapshots:",
            "  - id: vector-1",
            "    path: preview/diagram.svg",
            "    title: Architecture",
            "",
          ].join("\n"),
        ),
        "preview/diagram.svg": VALID_SVG,
      });

      // Graceful card preview degrades thumbnail due to SVG not allowed as thumbnail, while preserving snapshots
      const graceful = await readBundleCardPreview(fixture.root, {
        resolveCid: fixture.resolveCid,
        mode: "graceful",
      });
      expect(graceful.thumbnail).toBeNull();
      expect(graceful.degradedReason).toBe("THUMBNAIL_MIME_UNSUPPORTED");
      expect(graceful.snapshots).toHaveLength(1);
      expect(graceful.snapshots[0]?.mimeType).toBe("image/svg+xml");

      // Strict card preview and readBundleThumbnail reject SVG thumbnail
      await expect(
        readBundleCardPreview(fixture.root, {
          resolveCid: fixture.resolveCid,
          mode: "strict",
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof ContentBundleError && err.code === "CONTENT_INVALID",
      );
      await expect(
        readBundleThumbnail(fixture.root, { resolveCid: fixture.resolveCid }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof ContentBundleError && err.code === "CONTENT_INVALID",
      );

      // Reading the same SVG as a snapshot succeeds
      const snap = await readBundleSnapshot(fixture.root, "vector-1", {
        resolveCid: fixture.resolveCid,
      });
      expect(snap.mimeType).toBe("image/svg+xml");
      expect(snap.bytes).toEqual(VALID_SVG);
    });

    it("maintains shallow vs full openBundle consistency for valid bundles and isolates preview validation to full open", async () => {
      const validFixture = await buildBundleTree({
        ".bundle.yaml": canonicalJson({
          title: "Consistency Bundle",
          description: "Shallow vs full",
          entry: "doc.json",
          type: ".bundle-type.yaml",
          preview: ".bundle-preview.yaml",
        }),
        ".bundle-type.yaml": canonicalJson({
          contentType: "application/json",
          schema: { type: "object" },
        }),
        "doc.json": text('{"hello":"world"}'),
        ".bundle-preview.yaml": text(
          [
            "title: Preview Title",
            "thumbnail:",
            "  path: preview/thumb.png",
            "snapshots:",
            "  - id: page-1",
            "    path: preview/page-1.svg",
            "",
          ].join("\n"),
        ),
        "preview/thumb.png": VALID_PNG,
        "preview/page-1.svg": VALID_SVG,
      });

      const full = await openBundle(validFixture.root, {
        resolveCid: validFixture.resolveCid,
      });
      const shallow = await openBundle(validFixture.root, {
        resolveCid: validFixture.resolveCid,
        shallow: true,
      });

      expect(shallow.shallow).toBe(true);
      expect(shallow.schemaKey).toBe(full.schemaKey);
      expect(shallow.manifest).toEqual(full.manifest);
      expect(full.shallow).toBe(false);
      expect(full.preview?.title).toBe("Preview Title");
      expect(full.preview?.snapshots).toHaveLength(1);
      expect("preview" in shallow).toBe(false);

      // If preview snapshot is broken (unsafe SVG), full openBundle rejects while shallow openBundle still opens core entry
      const brokenPreviewFixture = await buildBundleTree({
        ".bundle.yaml": canonicalJson({
          title: "Broken Preview Bundle",
          description: "Unsafe SVG snapshot",
          entry: "doc.json",
          type: ".bundle-type.yaml",
          preview: ".bundle-preview.yaml",
        }),
        ".bundle-type.yaml": canonicalJson({
          contentType: "application/json",
          schema: { type: "object" },
        }),
        "doc.json": text('{"hello":"world"}'),
        ".bundle-preview.yaml": text(
          [
            "snapshots:",
            "  - id: bad-svg",
            "    path: preview/bad.svg",
            "",
          ].join("\n"),
        ),
        "preview/bad.svg": text("<svg><script>alert(1)</script></svg>"),
      });

      await expect(
        openBundle(brokenPreviewFixture.root, {
          resolveCid: brokenPreviewFixture.resolveCid,
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof ContentBundleError && err.code === "CONTENT_INVALID",
      );

      const shallowBroken = await openBundle(brokenPreviewFixture.root, {
        resolveCid: brokenPreviewFixture.resolveCid,
        shallow: true,
      });
      expect(shallowBroken.shallow).toBe(true);
      expect(shallowBroken.manifest.title).toBe("Broken Preview Bundle");
      expect("preview" in shallowBroken).toBe(false);
    });

    it("rejects path traversal, hidden segments, and manifest path conflicts for thumbnails and snapshots", () => {
      const manifest = {
        type: ".bundle-type.yaml",
        preview: "meta/preview.yaml",
      };

      const badPaths = [
        "",
        "   ",
        "../escape.png",
        "preview/../../escape.png",
        "preview/./cover.png",
        "/abs/cover.png",
        "preview\\cover.png",
        "preview/.hidden/cover.png",
        ".hidden.png",
        ".bundle-type.yaml",
        "meta/preview.yaml",
        "meta/preview.yaml/sub.png",
      ];

      for (const bad of badPaths) {
        expect(() => validateBundleThumbnailPath(bad, manifest)).toThrow(
          ContentBundleError,
        );
        expect(() => validateBundleSnapshotPath(bad, manifest)).toThrow(
          ContentBundleError,
        );
      }
      const literal = "preview/%2e%2e/cover #1%.png";
      expect(validateBundleThumbnailPath(literal, manifest)).toBe(literal);
      expect(validateBundleSnapshotPath(literal, manifest)).toBe(literal);
    });

    it("enforces exact raster and SVG snapshot byte limits independently", () => {
      const exactSvg = VALID_SVG;
      expect(
        validateSnapshotBytes(exactSvg, "preview/a.svg", {
          maxSvgBytes: exactSvg.byteLength,
          maxRasterBytes: 10,
        }),
      ).toBe("image/svg+xml");

      expect(() =>
        validateSnapshotBytes(exactSvg, "preview/a.svg", {
          maxSvgBytes: exactSvg.byteLength - 1,
          maxRasterBytes: 10_000,
        }),
      ).toThrow(ContentBundleError);

      expect(
        validateSnapshotBytes(VALID_PNG, "preview/a.png", {
          maxRasterBytes: VALID_PNG.byteLength,
          maxSvgBytes: 10,
        }),
      ).toBe("image/png");

      expect(() =>
        validateSnapshotBytes(VALID_PNG, "preview/a.png", {
          maxRasterBytes: VALID_PNG.byteLength - 1,
          maxSvgBytes: 10_000,
        }),
      ).toThrow(ContentBundleError);
    });

    it("preserves valid title, description, and thumbnail in graceful mode when snapshots list is invalid", async () => {
      const fixture = await buildBundleTree({
        ".bundle.yaml": canonicalJson({
          title: "Fallback Title",
          description: "Fallback Desc",
          entry: "doc.json",
          type: ".bundle-type.yaml",
          preview: ".bundle-preview.yaml",
        }),
        ".bundle-type.yaml": canonicalJson({
          contentType: "application/json",
          schema: { type: "object" },
        }),
        "doc.json": text('{"ok":true}'),
        ".bundle-preview.yaml": text(
          [
            "title: Custom Preview Title",
            "description: Custom Preview Desc",
            "thumbnail:",
            "  path: preview/cover.png",
            "snapshots:",
            "  - id: INVALID ID WITH SPACES",
            "    path: preview/s1.png",
            "",
          ].join("\n"),
        ),
        "preview/cover.png": VALID_PNG,
      });

      const graceful = await readBundleCardPreview(fixture.root, {
        resolveCid: fixture.resolveCid,
        mode: "graceful",
      });
      expect(graceful.source).toBe("preview-file");
      expect(graceful.title).toBe("Custom Preview Title");
      expect(graceful.description).toBe("Custom Preview Desc");
      expect(graceful.thumbnail?.path).toBe("preview/cover.png");
      expect(graceful.snapshots).toEqual([]);
      expect(graceful.degradedReason).toBe("SNAPSHOTS_INVALID");

      await expect(
        readBundleCardPreview(fixture.root, {
          resolveCid: fixture.resolveCid,
          mode: "strict",
        }),
      ).rejects.toSatisfy(
        (err: unknown) =>
          err instanceof ContentBundleError && err.code === "MANIFEST_INVALID",
      );
    });
  },
);
