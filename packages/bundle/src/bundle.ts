import { composeSignals, unixfsReader, type UnixfsNode } from "./unixfs.js";
import { CID } from "multiformats/cid";
import { ContentBundleError } from "./errors.js";
import {
  entryValidation,
  parseBundleManifest,
  parseBundleType,
  parseData,
  safePath,
} from "./parsing.js";
import {
  DEFAULT_MAX_PREVIEW_SNAPSHOTS,
  DEFAULT_MAX_SNAPSHOT_RASTER_BYTES,
  DEFAULT_MAX_SNAPSHOT_SVG_BYTES,
  MAX_PREVIEW_SNAPSHOTS,
  MAX_SNAPSHOT_RASTER_BYTES,
  MAX_SNAPSHOT_SVG_BYTES,
  PREVIEW_MANIFEST_DEFAULT_BYTES,
  PREVIEW_MANIFEST_MAX_BYTES,
  PREVIEW_THUMBNAIL_DEFAULT_BYTES,
  PREVIEW_THUMBNAIL_MAX_BYTES,
  detectSafeThumbnailMime,
  detectSnapshotMimeTypeFromPath,
  parseBundlePreviewStructure,
  validateBundleSnapshotPath,
  validateBundleThumbnailPath,
  validateSnapshotBytes,
} from "./preview-model.js";
import {
  decodeSchema,
  encodeSchema,
  schemaBlockBytes,
  validateValue,
} from "./schema.js";
import type {
  BundleLimits,
  BundlePreviewMetadata,
  ContentBundle,
  FullOpenBundleOptions,
  OpenBundleOptions,
  SchemaBlock,
  ShallowContentBundle,
  ShallowOpenBundleOptions,
} from "./types.js";

export const bundleLimits: Readonly<BundleLimits> = Object.freeze({
  bytes: Infinity,
  blocks: Infinity,
  blockBytes: 2 * 1024 * 1024,
  parsingBytes: 64 * 1024 * 1024,
  files: Infinity,
  depth: 64,
  jsonDepth: 64,
  validationDepth: 64,
  manifestBytes: 64 * 1024 * 1024,
  schemaBytes: schemaBlockBytes,
  documentBytes: 8 * 1024 * 1024,
  previewManifestBytes: PREVIEW_MANIFEST_DEFAULT_BYTES,
  previewThumbnailBytes: PREVIEW_THUMBNAIL_DEFAULT_BYTES,
  previewMaxSnapshots: DEFAULT_MAX_PREVIEW_SNAPSHOTS,
  previewSnapshotRasterBytes: DEFAULT_MAX_SNAPSHOT_RASTER_BYTES,
  previewSnapshotSvgBytes: DEFAULT_MAX_SNAPSHOT_SVG_BYTES,
  nodes: 100_000,
});
export function resolveBundleLimits(
  overrides: Partial<BundleLimits> = {},
): BundleLimits {
  const limits = { ...bundleLimits, ...overrides };
  for (const [key, value] of Object.entries(limits))
    if (
      !Object.hasOwn(bundleLimits, key) ||
      (!(value === Infinity && ["bytes", "blocks", "files"].includes(key)) &&
        (!Number.isSafeInteger(value) || value <= 0))
    )
      throw new ContentBundleError(
        "OPTIONS_INVALID",
        "Limits must be known positive safe integers.",
      );
  if (limits.previewManifestBytes > PREVIEW_MANIFEST_MAX_BYTES)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `previewManifestBytes cannot exceed ${String(PREVIEW_MANIFEST_MAX_BYTES)} bytes.`,
    );
  if (limits.previewThumbnailBytes > PREVIEW_THUMBNAIL_MAX_BYTES)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `previewThumbnailBytes cannot exceed ${String(PREVIEW_THUMBNAIL_MAX_BYTES)} bytes.`,
    );
  if (limits.previewMaxSnapshots > MAX_PREVIEW_SNAPSHOTS)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `previewMaxSnapshots cannot exceed ${String(MAX_PREVIEW_SNAPSHOTS)}.`,
    );
  if (limits.previewSnapshotRasterBytes > MAX_SNAPSHOT_RASTER_BYTES)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `previewSnapshotRasterBytes cannot exceed ${String(MAX_SNAPSHOT_RASTER_BYTES)} bytes.`,
    );
  if (limits.previewSnapshotSvgBytes > MAX_SNAPSHOT_SVG_BYTES)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      `previewSnapshotSvgBytes cannot exceed ${String(MAX_SNAPSHOT_SVG_BYTES)} bytes.`,
    );
  return limits;
}
function contextual(
  cause: unknown,
  path: string,
  pointer = "",
  chain: readonly string[] = [],
  signal?: AbortSignal,
): ContentBundleError {
  if (cause instanceof ContentBundleError)
    return new ContentBundleError(
      signal?.aborted ? "ABORTED" : cause.code,
      cause.message,
      cause.path || path,
      cause.pointer || pointer,
      [...chain, ...cause.referenceChain],
      { cause },
    );
  const capacity =
    cause instanceof Error && /capacity exceeded/u.test(cause.message);
  return new ContentBundleError(
    signal?.aborted
      ? "ABORTED"
      : capacity
        ? "LIMIT_EXCEEDED"
        : "CONTENT_UNAVAILABLE",
    "Cannot read or verify bundle content.",
    path,
    pointer,
    chain,
    { cause },
  );
}
async function collect(node: UnixfsNode, maximum: number): Promise<Uint8Array> {
  if (node.type === "directory")
    throw new ContentBundleError("CONTENT_INVALID", "Expected a regular file.");
  if (node.size > BigInt(maximum))
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      "File exceeds its parsing byte limit.",
    );
  const parts: Uint8Array[] = [];
  let length = 0;
  for await (const part of node.content()) {
    length += part.byteLength;
    if (length > maximum)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "File exceeds its parsing byte limit.",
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
function reader(
  root: CID,
  files: ReadonlySet<string> | undefined,
  source: OpenBundleOptions,
  limits: BundleLimits,
): ContentBundle["readFile"] {
  return async (path, request = {}) => {
    safePath(path);
    if (files && !files.has(path))
      throw new ContentBundleError(
        "CONTENT_UNAVAILABLE",
        "Bundle file does not exist.",
        path,
      );
    const lifetime = new AbortController();
    const { signal, dispose } = composeSignals(request.signal, lifetime.signal);
    let node: UnixfsNode;
    try {
      node = await unixfsReader(source, limits, signal).read(
        `${root.toString()}/${path}`,
      );
      if (node.type !== "raw" && node.type !== "file")
        throw new ContentBundleError(
          "CONTENT_INVALID",
          "Expected a file.",
          path,
        );
    } catch (cause) {
      dispose();
      throw contextual(cause, path, "", [], signal);
    }
    const iterator = node.content()[Symbol.asyncIterator]();
    let finished = false;
    const release = async () => {
      if (!finished) {
        finished = true;
        lifetime.abort();
        dispose();
        await iterator.return();
      }
    };
    return new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          try {
            signal.throwIfAborted();
            const part = await iterator.next();
            if (part.done) {
              await release();
              controller.close();
            } else controller.enqueue(Uint8Array.from(part.value));
          } catch (cause) {
            const error = contextual(cause, path, "", [], signal);
            try {
              await release();
            } finally {
              controller.error(error);
            }
          }
        },
        cancel: release,
      },
      { highWaterMark: 0 },
    );
  };
}

async function operation(
  rootCid: CID,
  options: OpenBundleOptions,
  expected?: SchemaBlock,
): Promise<ContentBundle | ShallowContentBundle> {
  const limits = resolveBundleLimits(options.limits);
  if (typeof options.resolveCid !== "function")
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "A CID block resolver is required.",
    );
  const cid = CID.decode(Uint8Array.from(rootCid.bytes));
  if (cid.version !== 1 || cid.code !== 0x70 || cid.multihash.code !== 0x12)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Bundle root must be a CIDv1 DAG-PB SHA-256 UnixFS directory CID.",
    );
  const unixfs = unixfsReader(options, limits, options.signal);
  const files = new Set<string>();
  const directories = new Set<string>();
  let parsed = 0,
    work = 0;
  const charge = () => {
    if (options.signal?.aborted)
      throw new ContentBundleError(
        "ABORTED",
        "Bundle validation cancelled.",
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
  const join = (base: string, path: string) =>
    base ? `${base}/${safePath(path)}` : safePath(path);
  const read = (path: string) =>
    unixfs.read(path ? `${cid.toString()}/${path}` : cid.toString());
  const shallow = options.shallow === true;
  const bytesAt = async (path: string, maximum: number) => {
    safePath(path);
    if (!shallow && !files.has(path))
      throw new ContentBundleError(
        "CONTENT_UNAVAILABLE",
        "Bundle file does not exist.",
        path,
      );
    charge();
    const bytes = await collect(await read(path), maximum);
    if (shallow) files.add(path);
    parsed += bytes.byteLength;
    if (parsed > limits.parsingBytes)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "Parsing byte budget exceeded.",
        path,
      );
    return bytes;
  };
  const index = async (path: string, depth: number): Promise<void> => {
    options.signal?.throwIfAborted();
    if (depth > limits.depth)
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "Tree depth exceeded.",
        path,
      );
    const node = await read(path);
    if (node.type === "directory") {
      if (directories.has(path))
        throw new ContentBundleError(
          "PATH_INVALID",
          "Duplicate directory.",
          path,
        );
      directories.add(path);
      const seenLower = new Set<string>();
      for await (const child of node.entries()) {
        if (child.name.includes("/"))
          throw new ContentBundleError(
            "PATH_INVALID",
            "Unsafe directory name.",
            path,
          );
        const childPath = join(path, child.name);
        const lower = child.name.toLowerCase();
        if (seenLower.has(lower))
          throw new ContentBundleError(
            "PATH_INVALID",
            "Case-insensitive sibling path collision.",
            childPath,
          );
        seenLower.add(lower);
        await index(childPath, depth + 1);
      }
    } else {
      if (!path || files.has(path))
        throw new ContentBundleError(
          "PATH_INVALID",
          "Invalid or duplicate file.",
          path,
        );
      if (files.size >= limits.files)
        throw new ContentBundleError(
          "LIMIT_EXCEEDED",
          "File count exceeded.",
          path,
        );
      files.add(path);
    }
  };
  try {
    if (shallow) {
      charge();
      const rootNode = await read("");
      if (rootNode.type !== "directory")
        throw new ContentBundleError(
          "CONTENT_INVALID",
          "Bundle root must be a UnixFS directory CID.",
        );
    } else {
      await unixfs.verify(cid);
      await index("", 0);
    }
    const manifest = parseBundleManifest(
      await bytesAt(".bundle.yaml", limits.manifestBytes),
      limits.manifestBytes,
      charge,
    );
    let schema: SchemaBlock;
    try {
      schema = await encodeSchema(
        parseBundleType(
          await bytesAt(manifest.type, limits.manifestBytes),
          limits.manifestBytes,
          charge,
        ),
        {
          nodes: limits.nodes,
          depth: limits.validationDepth,
          jsonDepth: limits.jsonDepth,
          schemaBytes: limits.schemaBytes,
          charge,
        },
      );
    } catch (cause) {
      throw contextual(cause, manifest.type, "", [], options.signal);
    }
    if (expected && !schema.cid.equals(expected.cid))
      throw new ContentBundleError(
        "SCHEMA_INVALID",
        "Schema CID differs from the explicit validator.",
      );
    const path = manifest.entry;
    const validation = entryValidation(schema.type);
    let entryBytes: Uint8Array | undefined;
    try {
      if (validation.status !== "unsupported") {
        entryBytes = await bytesAt(path, limits.documentBytes);
        const value = parseData(
          entryBytes,
          schema.type.contentType.toLowerCase(),
          limits.nodes,
          limits.jsonDepth,
          charge,
        );
        if (schema.type.schema !== undefined)
          validateValue(schema, value, {
            charge,
            depth: limits.validationDepth,
          });
      } else {
        const node = await read(path);
        if (node.type !== "raw" && node.type !== "file")
          throw new ContentBundleError(
            "CONTENT_INVALID",
            "Expected a regular file.",
            path,
          );
      }
    } catch (cause) {
      throw contextual(cause, path, "", [], options.signal);
    }
    let preview: BundlePreviewMetadata | null = null;
    if (!shallow && manifest.preview !== undefined) {
      const previewPath = manifest.preview;
      if (!files.has(previewPath))
        throw new ContentBundleError(
          "REFERENCE_INVALID",
          "Declared preview manifest file does not exist.",
          previewPath,
        );
      let parsedPreview: BundlePreviewMetadata;
      try {
        const previewBytes = await bytesAt(
          previewPath,
          limits.previewManifestBytes,
        );
        parsedPreview = parseBundlePreviewStructure(
          previewBytes,
          limits.previewManifestBytes,
          charge,
          previewPath,
          { maxSnapshots: limits.previewMaxSnapshots, manifest },
        );
      } catch (cause) {
        throw contextual(cause, previewPath, "", [], options.signal);
      }
      if (parsedPreview.thumbnail !== undefined) {
        const thumbPath = validateBundleThumbnailPath(
          parsedPreview.thumbnail.path,
          manifest,
        );
        if (!files.has(thumbPath))
          throw new ContentBundleError(
            "REFERENCE_INVALID",
            "Declared preview thumbnail file does not exist.",
            thumbPath,
          );
        try {
          let thumbBytes: Uint8Array;
          if (thumbPath === path && entryBytes !== undefined) {
            if (entryBytes.byteLength > limits.previewThumbnailBytes)
              throw new ContentBundleError(
                "LIMIT_EXCEEDED",
                "Thumbnail exceeds its byte limit.",
                thumbPath,
              );
            thumbBytes = entryBytes;
          } else {
            thumbBytes = await bytesAt(thumbPath, limits.previewThumbnailBytes);
          }
          detectSafeThumbnailMime(thumbBytes, thumbPath);
        } catch (cause) {
          throw contextual(cause, thumbPath, "", [], options.signal);
        }
      }
      if (parsedPreview.snapshots !== undefined) {
        for (const snap of parsedPreview.snapshots) {
          const snapPath = validateBundleSnapshotPath(snap.path, manifest);
          if (!files.has(snapPath))
            throw new ContentBundleError(
              "REFERENCE_INVALID",
              "Declared preview snapshot file does not exist.",
              snapPath,
            );
          try {
            const expectedMime = detectSnapshotMimeTypeFromPath(snapPath);
            const maxSnapBytes =
              expectedMime === "image/svg+xml"
                ? limits.previewSnapshotSvgBytes
                : limits.previewSnapshotRasterBytes;
            let snapBytes: Uint8Array;
            if (snapPath === path && entryBytes !== undefined) {
              if (entryBytes.byteLength > maxSnapBytes)
                throw new ContentBundleError(
                  "LIMIT_EXCEEDED",
                  "Snapshot exceeds its byte limit.",
                  snapPath,
                );
              snapBytes = entryBytes;
            } else {
              snapBytes = await bytesAt(snapPath, maxSnapBytes);
            }
            validateSnapshotBytes(snapBytes, snapPath, {
              maxRasterBytes: limits.previewSnapshotRasterBytes,
              maxSvgBytes: limits.previewSnapshotSvgBytes,
            });
          } catch (cause) {
            throw contextual(cause, snapPath, "", [], options.signal);
          }
        }
      }
      preview = parsedPreview;
    }
    if (shallow) {
      return Object.freeze({
        kind: "content",
        shallow: true,
        get cid() {
          return CID.decode(Uint8Array.from(cid.bytes));
        },
        manifest,
        schemaKey: schema.cid.toString(),
        schema,
        validation,
        loadedFiles: Object.freeze([...files].sort()),
        readFile: reader(cid, undefined, options, limits),
      });
    }
    return Object.freeze({
      kind: "content",
      shallow: false,
      get cid() {
        return CID.decode(Uint8Array.from(cid.bytes));
      },
      manifest,
      preview,
      schemaKey: schema.cid.toString(),
      schema,
      validation,
      files: Object.freeze([...files].sort()),
      readFile: reader(cid, files, options, limits),
    });
  } catch (cause) {
    throw contextual(cause, cid.toString(), "", [], options.signal);
  }
}
export async function openBundle(
  root: CID,
  options: ShallowOpenBundleOptions,
): Promise<ShallowContentBundle>;
export async function openBundle(
  root: CID,
  options: FullOpenBundleOptions,
): Promise<ContentBundle>;
export async function openBundle(
  root: CID,
  options: OpenBundleOptions,
): Promise<ContentBundle | ShallowContentBundle>;
export async function openBundle(
  root: CID,
  options: OpenBundleOptions,
): Promise<ContentBundle | ShallowContentBundle> {
  return operation(root, options);
}
export async function openSchema(
  root: CID,
  options: OpenBundleOptions,
): Promise<SchemaBlock> {
  const limits = resolveBundleLimits(options.limits);
  if (typeof options.resolveCid !== "function")
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "A CID block resolver is required.",
    );
  if (root.version !== 1 || root.code !== 0x71 || root.multihash.code !== 0x12)
    throw new ContentBundleError(
      "SCHEMA_INVALID",
      "Schema must be a CIDv1 DAG-CBOR SHA-256 block.",
    );
  let work = 0;
  try {
    options.signal?.throwIfAborted();
    const bytes = await options.resolveCid(
      root,
      options.signal ? { signal: options.signal } : {},
    );
    if (
      bytes.length >
      Math.min(limits.blockBytes, limits.bytes, limits.parsingBytes)
    )
      throw new ContentBundleError(
        "LIMIT_EXCEEDED",
        "Schema read byte budget exceeded.",
      );
    return await decodeSchema(root, bytes, {
      nodes: limits.nodes,
      depth: limits.validationDepth,
      jsonDepth: limits.jsonDepth,
      schemaBytes: limits.schemaBytes,
      charge() {
        options.signal?.throwIfAborted();
        if (++work > limits.nodes)
          throw new ContentBundleError(
            "LIMIT_EXCEEDED",
            "Schema work budget exceeded.",
          );
      },
    });
  } catch (cause) {
    throw contextual(cause, root.toString(), "", [], options.signal);
  }
}
export async function validateContentBundle(
  root: CID,
  schema: SchemaBlock,
  options: ShallowOpenBundleOptions,
): Promise<ShallowContentBundle>;
export async function validateContentBundle(
  root: CID,
  schema: SchemaBlock,
  options: FullOpenBundleOptions,
): Promise<ContentBundle>;
export async function validateContentBundle(
  root: CID,
  schema: SchemaBlock,
  options: OpenBundleOptions,
): Promise<ContentBundle | ShallowContentBundle>;
export async function validateContentBundle(
  root: CID,
  schema: SchemaBlock,
  options: OpenBundleOptions,
): Promise<ContentBundle | ShallowContentBundle> {
  return operation(root, options, schema);
}
