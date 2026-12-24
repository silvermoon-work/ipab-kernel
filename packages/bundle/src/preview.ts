import { unixfsReader, type UnixfsNode } from "./unixfs.js";
import { CID } from "multiformats/cid";
import { resolveBundleLimits } from "./bundle.js";
import { ContentBundleError } from "./errors.js";
import { parseBundleManifest, parseBundleType, safePath } from "./parsing.js";
import {
  ALLOWED_SNAPSHOT_MIME_TYPES,
  ALLOWED_THUMBNAIL_MIME_TYPES,
  DEFAULT_MAX_PREVIEW_SNAPSHOTS,
  DEFAULT_MAX_SNAPSHOT_RASTER_BYTES,
  DEFAULT_MAX_SNAPSHOT_SVG_BYTES,
  MAX_PREVIEW_SNAPSHOTS,
  MAX_SNAPSHOT_RASTER_BYTES,
  MAX_SNAPSHOT_SVG_BYTES,
  PREVIEW_MANIFEST_DEFAULT_BYTES,
  PREVIEW_MANIFEST_MAX_BYTES,
  PREVIEW_MANIFEST_VERSION,
  PREVIEW_THUMBNAIL_DEFAULT_BYTES,
  PREVIEW_THUMBNAIL_MAX_BYTES,
  SNAPSHOT_ID_PATTERN,
  detectSafeThumbnailMime,
  detectSnapshotMimeTypeFromPath,
  extensionThumbnailMime,
  isValidSnapshotId,
  matchesThumbnailMagic,
  normalizeBundlePreview,
  normalizeBundlePreviewSnapshots,
  parseBundlePreview,
  parseBundlePreviewStructure,
  parseBundlePreviewStructureWithSnapshots,
  toCardPreviewSnapshots,
  validateBundleSnapshotPath,
  validateBundleThumbnailPath,
  validateSnapshotBytes,
} from "./preview-model.js";
import { encodeSchema } from "./schema.js";
import type {
  BundleCardPreview,
  BundleCardPreviewBatchItem,
  BundleLimits,
  BundleManifest,
  BundleSnapshotData,
  BundleThumbnailData,
  CardPreviewDegradedReason,
  ReadBundleCardPreviewOptions,
  ReadBundleCardPreviewsOptions,
  ReadBundleSnapshotOptions,
  ReadBundleThumbnailOptions,
} from "./types.js";

export {
  ALLOWED_SNAPSHOT_MIME_TYPES,
  ALLOWED_THUMBNAIL_MIME_TYPES,
  DEFAULT_MAX_PREVIEW_SNAPSHOTS,
  DEFAULT_MAX_SNAPSHOT_RASTER_BYTES,
  DEFAULT_MAX_SNAPSHOT_SVG_BYTES,
  MAX_PREVIEW_SNAPSHOTS,
  MAX_SNAPSHOT_RASTER_BYTES,
  MAX_SNAPSHOT_SVG_BYTES,
  PREVIEW_MANIFEST_DEFAULT_BYTES,
  PREVIEW_MANIFEST_MAX_BYTES,
  PREVIEW_MANIFEST_VERSION,
  PREVIEW_THUMBNAIL_DEFAULT_BYTES,
  PREVIEW_THUMBNAIL_MAX_BYTES,
  SNAPSHOT_ID_PATTERN,
  detectSafeThumbnailMime,
  detectSnapshotMimeTypeFromPath,
  isValidSnapshotId,
  normalizeBundlePreview,
  normalizeBundlePreviewSnapshots,
  parseBundlePreview,
  validateBundleSnapshotPath,
  validateBundleThumbnailPath,
  validateSnapshotBytes,
};

const DEFAULT_BATCH_CONCURRENCY = 8;
const MAX_BATCH_CONCURRENCY = 32;

function resolveReadMode(mode: unknown): "graceful" | "strict" {
  if (mode === undefined) return "graceful";
  if (mode === "graceful" || mode === "strict") return mode;
  throw new ContentBundleError(
    "OPTIONS_INVALID",
    'Preview read mode must be "graceful" or "strict".',
  );
}

function isCapacityError(cause: unknown): boolean {
  return (
    (cause instanceof ContentBundleError && cause.code === "LIMIT_EXCEEDED") ||
    (cause instanceof Error && /capacity exceeded/u.test(cause.message))
  );
}

function isPathNotFoundError(cause: unknown): boolean {
  if (!cause || typeof cause !== "object") return false;
  const candidate = cause as { name?: unknown; code?: unknown };
  return (
    candidate.code === "ERR_NOT_FOUND" || candidate.name === "NotFoundError"
  );
}

function wrapError(
  cause: unknown,
  path: string,
  signal?: AbortSignal,
): ContentBundleError {
  if (signal?.aborted)
    return new ContentBundleError(
      "ABORTED",
      "Bundle preview operation cancelled.",
      path,
      "",
      [],
      { cause: signal.reason ?? cause },
    );
  if (cause instanceof ContentBundleError)
    return new ContentBundleError(
      cause.code,
      cause.message,
      cause.path || path,
      cause.pointer,
      cause.referenceChain,
      { cause },
    );
  return new ContentBundleError(
    isCapacityError(cause) ? "LIMIT_EXCEEDED" : "CONTENT_UNAVAILABLE",
    "Cannot read or verify bundle content.",
    path,
    "",
    [],
    { cause },
  );
}

async function collectFileBytes(
  node: UnixfsNode,
  maximum: number,
  path: string,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  if (signal?.aborted)
    throw new ContentBundleError(
      "ABORTED",
      "Bundle preview operation cancelled.",
      path,
      "",
      [],
      { cause: signal.reason },
    );
  if (node.type === "directory")
    throw new ContentBundleError(
      "REFERENCE_INVALID",
      "Expected a regular file.",
      path,
    );
  if (node.size > BigInt(maximum))
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      "File exceeds its byte limit.",
      path,
    );
  const parts: Uint8Array[] = [];
  let length = 0;
  for await (const part of node.content()) {
    if (signal?.aborted)
      throw new ContentBundleError(
        "ABORTED",
        "Bundle preview operation cancelled.",
        path,
        "",
        [],
        { cause: signal.reason },
      );
    length += part.byteLength;
    if (length > maximum)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "File exceeds its byte limit.",
        path,
      );
    parts.push(part);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return bytes;
}

type OptionalFileOutcome =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | {
      readonly ok: false;
      readonly kind: "missing" | "too-large" | "unavailable";
      readonly error: ContentBundleError;
    };

function createShallowReader(
  rootCid: CID,
  options: {
    resolveCid(
      cid: CID,
      options: { signal?: AbortSignal },
    ): Promise<Uint8Array>;
    signal?: AbortSignal;
    limits?: Partial<BundleLimits>;
  },
) {
  const limits = resolveBundleLimits(options.limits);
  if (typeof options.resolveCid !== "function")
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "A CID block resolver is required.",
    );
  const decoded = CID.decode(Uint8Array.from(rootCid.bytes));
  if (decoded.code !== 0x70)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Bundle root must be a UnixFS directory CID.",
    );
  const cid = decoded.toV1();
  const canonicalCid = cid.toString();
  const unixfs = unixfsReader(options, limits, options.signal, {
    cacheBlocks: true,
  });
  let parsed = 0;
  let work = 0;
  const charge = () => {
    if (options.signal?.aborted)
      throw new ContentBundleError(
        "ABORTED",
        "Bundle preview operation cancelled.",
        "",
        "",
        [],
        { cause: options.signal.reason },
      );
    if (++work > limits.nodes)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "Schema/data work budget exceeded.",
      );
  };
  const readNode = (path: string) =>
    unixfs.read(path ? `${canonicalCid}/${path}` : canonicalCid);

  const readRequiredBytes = async (
    path: string,
    maximum: number,
  ): Promise<Uint8Array> => {
    safePath(path);
    charge();
    const bytes = await collectFileBytes(
      await readNode(path),
      maximum,
      path,
      options.signal,
    );
    parsed += bytes.byteLength;
    if (parsed > limits.parsingBytes)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "Parsing byte budget exceeded.",
        path,
      );
    return bytes;
  };

  const readOptionalBytes = async (
    path: string,
    maximum: number,
  ): Promise<OptionalFileOutcome> => {
    charge();
    try {
      const node = await readNode(path);
      if (node.type === "directory")
        return {
          ok: false,
          kind: "missing",
          error: new ContentBundleError(
            "REFERENCE_INVALID",
            "Declared preview resource is not a regular file.",
            path,
          ),
        };
      const bytes = await collectFileBytes(node, maximum, path, options.signal);
      parsed += bytes.byteLength;
      if (parsed > limits.parsingBytes)
        return {
          ok: false,
          kind: "too-large",
          error: new ContentBundleError(
            "LIMIT_EXCEEDED",
            "Parsing byte budget exceeded.",
            path,
          ),
        };
      return { ok: true, bytes };
    } catch (cause) {
      if (
        options.signal?.aborted ||
        (cause instanceof ContentBundleError && cause.code === "ABORTED")
      )
        throw wrapError(cause, path, options.signal);
      if (isCapacityError(cause))
        return {
          ok: false,
          kind: "too-large",
          error: new ContentBundleError(
            "LIMIT_EXCEEDED",
            "Preview resource exceeds its byte limit.",
            path,
            "",
            [],
            { cause },
          ),
        };
      if (
        isPathNotFoundError(cause) ||
        (cause instanceof ContentBundleError &&
          cause.code === "REFERENCE_INVALID")
      )
        return {
          ok: false,
          kind: "missing",
          error: new ContentBundleError(
            "REFERENCE_INVALID",
            "Declared preview resource does not exist.",
            path,
            "",
            [],
            { cause },
          ),
        };
      return {
        ok: false,
        kind: "unavailable",
        error: new ContentBundleError(
          "CONTENT_UNAVAILABLE",
          "Cannot read declared preview resource.",
          path,
          "",
          [],
          { cause },
        ),
      };
    }
  };

  const readManifest = async (): Promise<BundleManifest> => {
    charge();
    const rootNode = await readNode("");
    if (rootNode.type !== "directory")
      throw new ContentBundleError(
        "CONTENT_INVALID",
        "Bundle root must be a UnixFS directory CID.",
      );
    const manifestBytes = await readRequiredBytes(
      ".bundle.yaml",
      limits.manifestBytes,
    );
    return parseBundleManifest(manifestBytes, limits.manifestBytes, charge);
  };

  return {
    cid,
    canonicalCid,
    limits,
    charge,
    readManifest,
    readRequiredBytes,
    readOptionalBytes,
  };
}

export async function readBundleCardPreview(
  rootCid: CID,
  options: ReadBundleCardPreviewOptions,
): Promise<BundleCardPreview> {
  const mode = resolveReadMode(options.mode);
  const ctx = createShallowReader(rootCid, options);
  try {
    const manifest = await ctx.readManifest();
    let schema;
    try {
      const typeBytes = await ctx.readRequiredBytes(
        manifest.type,
        ctx.limits.manifestBytes,
      );
      schema = await encodeSchema(
        parseBundleType(typeBytes, ctx.limits.manifestBytes, ctx.charge),
        {
          nodes: ctx.limits.nodes,
          depth: ctx.limits.validationDepth,
          jsonDepth: ctx.limits.jsonDepth,
          schemaBytes: ctx.limits.schemaBytes,
          charge: ctx.charge,
        },
      );
    } catch (cause) {
      throw wrapError(cause, manifest.type, options.signal);
    }

    const baseResult = (
      degradedReason: CardPreviewDegradedReason | null,
    ): BundleCardPreview =>
      Object.freeze({
        cid: ctx.canonicalCid,
        schemaCid: schema.cid.toString(),
        contentType: schema.type.contentType,
        title: manifest.title,
        description: manifest.description,
        layout: "compact",
        thumbnail: null,
        snapshots: Object.freeze([]),
        source: "manifest-fallback",
        degradedReason,
      });

    if (manifest.preview === undefined) {
      return baseResult(null);
    }

    const previewPath = manifest.preview;
    const previewFile = await ctx.readOptionalBytes(
      previewPath,
      ctx.limits.previewManifestBytes,
    );
    if (!previewFile.ok) {
      if (mode === "strict") throw previewFile.error;
      const reason: CardPreviewDegradedReason =
        previewFile.kind === "missing"
          ? "PREVIEW_MANIFEST_MISSING"
          : previewFile.kind === "too-large"
            ? "PREVIEW_MANIFEST_TOO_LARGE"
            : "PREVIEW_UNAVAILABLE";
      return baseResult(reason);
    }

    let parsedPreview;
    let snapshotsError: ContentBundleError | null = null;
    try {
      const parsed = parseBundlePreviewStructureWithSnapshots(
        previewFile.bytes,
        ctx.limits.previewManifestBytes,
        ctx.charge,
        previewPath,
        {
          maxSnapshots: ctx.limits.previewMaxSnapshots,
          manifest,
          tolerateInvalidSnapshots: mode === "graceful",
        },
      );
      parsedPreview = parsed.preview;
      snapshotsError = parsed.snapshotsError;
    } catch (cause) {
      if (
        options.signal?.aborted ||
        (cause instanceof ContentBundleError && cause.code === "ABORTED")
      )
        throw wrapError(cause, previewPath, options.signal);
      if (mode === "strict")
        throw wrapError(cause, previewPath, options.signal);
      return baseResult("PREVIEW_MANIFEST_INVALID");
    }

    const title = parsedPreview.title ?? manifest.title;
    const description = parsedPreview.description ?? manifest.description;
    const snapshots =
      snapshotsError === null
        ? toCardPreviewSnapshots(parsedPreview.snapshots)
        : Object.freeze([]);
    const snapshotsDegradedReason: CardPreviewDegradedReason | null =
      snapshotsError === null ? null : "SNAPSHOTS_INVALID";

    if (parsedPreview.thumbnail === undefined) {
      return Object.freeze({
        cid: ctx.canonicalCid,
        schemaCid: schema.cid.toString(),
        contentType: schema.type.contentType,
        title,
        description,
        layout: parsedPreview.layout ?? "compact",
        thumbnail: null,
        snapshots,
        source: "preview-file",
        degradedReason: snapshotsDegradedReason,
      });
    }

    const degradeThumbnail = (
      reason: CardPreviewDegradedReason,
      error: ContentBundleError,
    ): BundleCardPreview => {
      if (mode === "strict") throw error;
      return Object.freeze({
        cid: ctx.canonicalCid,
        schemaCid: schema.cid.toString(),
        contentType: schema.type.contentType,
        title,
        description,
        layout: "compact",
        thumbnail: null,
        snapshots,
        source: "preview-file",
        degradedReason: reason,
      });
    };

    const rawThumb = parsedPreview.thumbnail;
    let thumbPath: string;
    try {
      thumbPath = validateBundleThumbnailPath(rawThumb.path, manifest);
    } catch (cause) {
      return degradeThumbnail(
        "THUMBNAIL_PATH_INVALID",
        wrapError(cause, rawThumb.path, options.signal),
      );
    }

    const thumbFile = await ctx.readOptionalBytes(
      thumbPath,
      ctx.limits.previewThumbnailBytes,
    );
    if (!thumbFile.ok) {
      const reason: CardPreviewDegradedReason =
        thumbFile.kind === "missing"
          ? "THUMBNAIL_MISSING"
          : thumbFile.kind === "too-large"
            ? "THUMBNAIL_TOO_LARGE"
            : "THUMBNAIL_UNAVAILABLE";
      return degradeThumbnail(reason, thumbFile.error);
    }

    if (thumbFile.bytes.byteLength === 0) {
      return degradeThumbnail(
        "THUMBNAIL_EMPTY",
        new ContentBundleError(
          "CONTENT_INVALID",
          "Thumbnail file cannot be empty.",
          thumbPath,
        ),
      );
    }

    const expectedMime = extensionThumbnailMime(thumbPath);
    if (expectedMime === null) {
      return degradeThumbnail(
        "THUMBNAIL_MIME_UNSUPPORTED",
        new ContentBundleError(
          "CONTENT_INVALID",
          "Unsupported thumbnail MIME type.",
          thumbPath,
        ),
      );
    }

    if (!matchesThumbnailMagic(thumbFile.bytes, expectedMime)) {
      return degradeThumbnail(
        "THUMBNAIL_MAGIC_MISMATCH",
        new ContentBundleError(
          "CONTENT_INVALID",
          "Thumbnail file header does not match its declared static raster image type.",
          thumbPath,
        ),
      );
    }

    return Object.freeze({
      cid: ctx.canonicalCid,
      schemaCid: schema.cid.toString(),
      contentType: schema.type.contentType,
      title,
      description,
      layout: parsedPreview.layout ?? "large",
      thumbnail: Object.freeze({
        path: thumbPath,
        mimeType: expectedMime,
        bytes: thumbFile.bytes.byteLength,
        alt: rawThumb.alt,
        width: rawThumb.width,
        height: rawThumb.height,
      }),
      snapshots,
      source: "preview-file",
      degradedReason: snapshotsDegradedReason,
    });
  } catch (cause) {
    throw wrapError(cause, ctx.canonicalCid, options.signal);
  }
}

export async function readBundleCardPreviews(
  rootCids: readonly CID[],
  options: ReadBundleCardPreviewsOptions,
): Promise<readonly BundleCardPreviewBatchItem[]> {
  resolveBundleLimits(options.limits);
  if (typeof options.resolveCid !== "function")
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "A CID block resolver is required.",
    );
  resolveReadMode(options.mode);
  const concurrency = options.concurrency ?? DEFAULT_BATCH_CONCURRENCY;
  if (
    !Number.isSafeInteger(concurrency) ||
    concurrency < 1 ||
    concurrency > MAX_BATCH_CONCURRENCY
  )
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `Batch concurrency must be an integer between 1 and ${String(MAX_BATCH_CONCURRENCY)}.`,
    );

  if (rootCids.length === 0) return Object.freeze([]);

  const uniqueEntries: Array<{ readonly key: string; readonly cid: CID }> = [];
  const seenKeys = new Set<string>();
  const inputKeys: string[] = [];

  for (const rootCid of rootCids) {
    const decoded = CID.decode(Uint8Array.from(rootCid.bytes));
    const canonical = decoded.toV1();
    const key = canonical.toString();
    inputKeys.push(key);
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      uniqueEntries.push({ key, cid: canonical });
    }
  }

  const resultsByKey = new Map<string, BundleCardPreviewBatchItem>();
  let nextIndex = 0;

  const worker = async (): Promise<void> => {
    while (nextIndex < uniqueEntries.length) {
      const current = uniqueEntries[nextIndex++]!;
      try {
        const preview = await readBundleCardPreview(current.cid, options);
        resultsByKey.set(
          current.key,
          Object.freeze({
            ok: true,
            cid: current.key,
            preview,
          }),
        );
      } catch (cause) {
        const error = wrapError(cause, current.key, options.signal);
        resultsByKey.set(
          current.key,
          Object.freeze({
            ok: false,
            cid: current.key,
            error,
          }),
        );
      }
    }
  };

  const workerCount = Math.min(concurrency, uniqueEntries.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  return Object.freeze(inputKeys.map((key) => resultsByKey.get(key)!));
}

export async function readBundleThumbnail(
  rootCid: CID,
  options: ReadBundleThumbnailOptions,
): Promise<BundleThumbnailData> {
  const ctx = createShallowReader(rootCid, options);
  try {
    const manifest = await ctx.readManifest();
    if (manifest.preview === undefined)
      throw new ContentBundleError(
        "REFERENCE_INVALID",
        "Bundle does not declare a preview manifest.",
        ".bundle.yaml",
      );

    const previewPath = manifest.preview;
    const previewFile = await ctx.readOptionalBytes(
      previewPath,
      ctx.limits.previewManifestBytes,
    );
    if (!previewFile.ok) throw previewFile.error;

    const { preview: parsedPreview } = parseBundlePreviewStructureWithSnapshots(
      previewFile.bytes,
      ctx.limits.previewManifestBytes,
      ctx.charge,
      previewPath,
      {
        maxSnapshots: ctx.limits.previewMaxSnapshots,
        manifest,
        tolerateInvalidSnapshots: true,
      },
    );
    if (parsedPreview.thumbnail === undefined)
      throw new ContentBundleError(
        "REFERENCE_INVALID",
        "Preview manifest does not declare a thumbnail.",
        previewPath,
      );

    const thumbPath = validateBundleThumbnailPath(
      parsedPreview.thumbnail.path,
      manifest,
    );
    const thumbFile = await ctx.readOptionalBytes(
      thumbPath,
      ctx.limits.previewThumbnailBytes,
    );
    if (!thumbFile.ok) throw thumbFile.error;

    const mimeType = detectSafeThumbnailMime(thumbFile.bytes, thumbPath);
    return Object.freeze({
      bytes: thumbFile.bytes,
      mimeType,
      path: thumbPath,
      alt: parsedPreview.thumbnail.alt,
      width: parsedPreview.thumbnail.width,
      height: parsedPreview.thumbnail.height,
    });
  } catch (cause) {
    throw wrapError(cause, ctx.canonicalCid, options.signal);
  }
}

export async function readBundleSnapshot(
  rootCid: CID,
  snapshotId: string,
  options: ReadBundleSnapshotOptions,
): Promise<BundleSnapshotData> {
  if (typeof snapshotId !== "string")
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "Snapshot id must be a string.",
    );
  const ctx = createShallowReader(rootCid, options);
  try {
    const manifest = await ctx.readManifest();
    if (manifest.preview === undefined)
      throw new ContentBundleError(
        "SNAPSHOT_NOT_FOUND",
        `Bundle does not declare a preview manifest containing snapshot "${snapshotId}".`,
        ".bundle.yaml",
      );

    const previewPath = manifest.preview;
    const previewFile = await ctx.readOptionalBytes(
      previewPath,
      ctx.limits.previewManifestBytes,
    );
    if (!previewFile.ok) throw previewFile.error;

    const parsedPreview = parseBundlePreviewStructure(
      previewFile.bytes,
      ctx.limits.previewManifestBytes,
      ctx.charge,
      previewPath,
      { maxSnapshots: ctx.limits.previewMaxSnapshots, manifest },
    );

    const target = parsedPreview.snapshots?.find(
      (item) => item.id === snapshotId,
    );
    if (target === undefined)
      throw new ContentBundleError(
        "SNAPSHOT_NOT_FOUND",
        `Snapshot "${snapshotId}" was not found in preview manifest.`,
        previewPath,
      );

    const snapPath = validateBundleSnapshotPath(target.path, manifest);
    const expectedMime = detectSnapshotMimeTypeFromPath(snapPath);
    if (expectedMime === null)
      throw new ContentBundleError(
        "CONTENT_INVALID",
        "Unsupported snapshot MIME type.",
        snapPath,
      );

    const maxBytes =
      expectedMime === "image/svg+xml"
        ? ctx.limits.previewSnapshotSvgBytes
        : ctx.limits.previewSnapshotRasterBytes;
    const snapFile = await ctx.readOptionalBytes(snapPath, maxBytes);
    if (!snapFile.ok) throw snapFile.error;

    const mimeType = validateSnapshotBytes(snapFile.bytes, snapPath, {
      maxRasterBytes: ctx.limits.previewSnapshotRasterBytes,
      maxSvgBytes: ctx.limits.previewSnapshotSvgBytes,
    });

    return Object.freeze({
      cid: ctx.canonicalCid,
      id: target.id,
      path: snapPath,
      title: target.title ?? null,
      alt:
        target.alt !== undefined && target.alt.length > 0
          ? target.alt
          : (target.title ?? target.id),
      width: target.width ?? null,
      height: target.height ?? null,
      mimeType,
      bytes: snapFile.bytes,
    });
  } catch (cause) {
    throw wrapError(cause, ctx.canonicalCid, options.signal);
  }
}
