import { ContentBundleError } from "./errors.js";
import { parseData, record, safePath } from "./parsing.js";
import { validateSafeStaticSvg } from "./svg-validator.js";
import type {
  BundleCardLayout,
  BundleCardPreviewSnapshot,
  BundleManifest,
  BundlePreviewMetadata,
  BundlePreviewSnapshot,
  BundlePreviewThumbnail,
  SafeSnapshotMimeType,
  SafeThumbnailMimeType,
} from "./types.js";

export const PREVIEW_MANIFEST_DEFAULT_BYTES = 32_768;
export const PREVIEW_MANIFEST_MAX_BYTES = 131_072;
export const PREVIEW_THUMBNAIL_DEFAULT_BYTES = 524_288;
export const PREVIEW_THUMBNAIL_MAX_BYTES = 2 * 1024 * 1024;
export const DEFAULT_MAX_PREVIEW_SNAPSHOTS = 64;
export const MAX_PREVIEW_SNAPSHOTS = 128;
export const DEFAULT_MAX_SNAPSHOT_RASTER_BYTES = 1_048_576;
export const MAX_SNAPSHOT_RASTER_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_SNAPSHOT_SVG_BYTES = 524_288;
export const MAX_SNAPSHOT_SVG_BYTES = 2 * 1024 * 1024;

export const SNAPSHOT_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;

const MAX_TITLE_LENGTH = 200;
const MAX_DESCRIPTION_LENGTH = 1000;
const MAX_ALT_LENGTH = 256;
const MAX_THUMBNAIL_DIMENSION = 16_384;

const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

export const ALLOWED_THUMBNAIL_MIME_TYPES: readonly SafeThumbnailMimeType[] =
  Object.freeze(["image/png", "image/jpeg", "image/webp", "image/avif"]);

export const ALLOWED_SNAPSHOT_MIME_TYPES: readonly SafeSnapshotMimeType[] =
  Object.freeze([
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/avif",
    "image/svg+xml",
  ]);

export const PREVIEW_MANIFEST_VERSION = 0 as const;

const PREVIEW_ALLOWED_KEYS = new Set([
  "version",
  "title",
  "description",
  "layout",
  "thumbnail",
  "snapshots",
]);
const THUMBNAIL_ALLOWED_KEYS = new Set(["path", "alt", "width", "height"]);
const SNAPSHOT_ALLOWED_KEYS = new Set([
  "id",
  "path",
  "title",
  "alt",
  "width",
  "height",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!record(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function assertValidString(
  value: unknown,
  field: string,
  maxLength: number,
  allowEmpty: boolean,
  path: string,
): string {
  if (typeof value !== "string")
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Preview field "${field}" must be a string.`,
      path,
    );
  if (LONE_SURROGATE.test(value))
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Preview field "${field}" contains an invalid Unicode surrogate.`,
      path,
    );
  if (!allowEmpty && !value.trim())
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Preview field "${field}" cannot be blank.`,
      path,
    );
  if (value.length > maxLength)
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Preview field "${field}" exceeds maximum length of ${String(maxLength)} characters.`,
      path,
    );
  return value;
}

function assertDimension(value: unknown, field: string, path: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > MAX_THUMBNAIL_DIMENSION
  )
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Preview thumbnail "${field}" must be an integer between 1 and ${String(MAX_THUMBNAIL_DIMENSION)}.`,
      path,
    );
  return value;
}

export function validateBundleThumbnailPath(
  path: string,
  manifest?: Pick<BundleManifest, "type" | "preview">,
): string {
  if (typeof path !== "string" || !path.trim())
    throw new ContentBundleError(
      "PATH_INVALID",
      "Unsafe bundle-relative path.",
      typeof path === "string" ? path : "",
    );
  const normalized = safePath(path);
  if (normalized.split("/").some((segment) => segment.startsWith(".")))
    throw new ContentBundleError(
      "PATH_INVALID",
      "Thumbnail path cannot contain hidden or control path segments.",
      path,
    );
  if (manifest) {
    const lower = normalized.toLowerCase();
    const forbidden = [
      manifest.type.toLowerCase(),
      ...(manifest.preview !== undefined
        ? [manifest.preview.toLowerCase()]
        : []),
    ];
    for (const other of forbidden) {
      if (
        lower === other ||
        lower.startsWith(`${other}/`) ||
        other.startsWith(`${lower}/`)
      )
        throw new ContentBundleError(
          "PATH_INVALID",
          "Thumbnail path conflicts with bundle type or preview manifest path.",
          path,
        );
    }
  }
  return normalized;
}

export function extensionThumbnailMime(
  path: string,
): SafeThumbnailMimeType | null {
  const fileName = path.slice(path.lastIndexOf("/") + 1);
  const dot = fileName.lastIndexOf(".");
  if (dot <= 0 || dot === fileName.length - 1) return null;
  switch (fileName.slice(dot).toLowerCase()) {
    case ".png":
      return "image/png";
    case ".jpg":
    case ".jpeg":
      return "image/jpeg";
    case ".webp":
      return "image/webp";
    case ".avif":
      return "image/avif";
    default:
      return null;
  }
}

function readAscii4(bytes: Uint8Array, offset: number): string {
  return String.fromCharCode(
    bytes[offset]!,
    bytes[offset + 1]!,
    bytes[offset + 2]!,
    bytes[offset + 3]!,
  );
}

function isStaticAvif(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 16) return false;
  if (readAscii4(bytes, 4) !== "ftyp") return false;
  const rawSize =
    ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>>
    0;
  const boxEnd = rawSize === 0 ? bytes.byteLength : rawSize;
  if (boxEnd < 16 || boxEnd > bytes.byteLength || (boxEnd - 16) % 4 !== 0)
    return false;
  const majorBrand = readAscii4(bytes, 8);
  let hasAvif = majorBrand === "avif";
  if (majorBrand === "avis") return false;
  for (let offset = 16; offset < boxEnd; offset += 4) {
    const brand = readAscii4(bytes, offset);
    if (brand === "avis") return false;
    if (brand === "avif") hasAvif = true;
  }
  return hasAvif;
}

export function matchesThumbnailMagic(
  bytes: Uint8Array,
  expectedMime: SafeThumbnailMimeType,
): boolean {
  switch (expectedMime) {
    case "image/png":
      return (
        bytes.byteLength >= 8 &&
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4e &&
        bytes[3] === 0x47 &&
        bytes[4] === 0x0d &&
        bytes[5] === 0x0a &&
        bytes[6] === 0x1a &&
        bytes[7] === 0x0a
      );
    case "image/jpeg":
      return (
        bytes.byteLength >= 4 &&
        bytes[0] === 0xff &&
        bytes[1] === 0xd8 &&
        bytes[2] === 0xff
      );
    case "image/webp":
      return (
        bytes.byteLength >= 12 &&
        readAscii4(bytes, 0) === "RIFF" &&
        readAscii4(bytes, 8) === "WEBP"
      );
    case "image/avif":
      return isStaticAvif(bytes);
  }
}

export function detectSafeThumbnailMime(
  bytes: Uint8Array,
  path: string,
): SafeThumbnailMimeType {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Thumbnail file cannot be empty.",
      path,
    );
  const expectedMime = extensionThumbnailMime(path);
  if (expectedMime === null)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Unsupported thumbnail MIME type.",
      path,
    );
  if (!matchesThumbnailMagic(bytes, expectedMime))
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Thumbnail file header does not match its declared static raster image type.",
      path,
    );
  return expectedMime;
}

export function isValidSnapshotId(value: unknown): value is string {
  return typeof value === "string" && SNAPSHOT_ID_PATTERN.test(value);
}

export function detectSnapshotMimeTypeFromPath(
  path: string,
): SafeSnapshotMimeType | null {
  const fileName = path.slice(path.lastIndexOf("/") + 1);
  const dot = fileName.lastIndexOf(".");
  if (dot <= 0 || dot === fileName.length - 1) return null;
  const ext = fileName.slice(dot).toLowerCase();
  if (ext === ".svg") return "image/svg+xml";
  return extensionThumbnailMime(path);
}

export function validateBundleSnapshotPath(
  path: string,
  manifest?: Pick<BundleManifest, "type" | "preview">,
): string {
  if (typeof path !== "string" || !path.trim())
    throw new ContentBundleError(
      "PATH_INVALID",
      "Unsafe bundle-relative snapshot path.",
      typeof path === "string" ? path : "",
    );
  const normalized = safePath(path);
  if (normalized.split("/").some((segment) => segment.startsWith(".")))
    throw new ContentBundleError(
      "PATH_INVALID",
      "Snapshot path cannot contain hidden or control path segments.",
      path,
    );
  if (manifest) {
    const lower = normalized.toLowerCase();
    const forbidden = [
      manifest.type.toLowerCase(),
      ...(manifest.preview !== undefined
        ? [manifest.preview.toLowerCase()]
        : []),
    ];
    for (const other of forbidden) {
      if (
        lower === other ||
        lower.startsWith(`${other}/`) ||
        other.startsWith(`${lower}/`)
      )
        throw new ContentBundleError(
          "PATH_INVALID",
          "Snapshot path conflicts with bundle type or preview manifest path.",
          path,
        );
    }
  }
  return normalized;
}

export function validateSnapshotBytes(
  bytes: Uint8Array,
  path: string,
  limits?: {
    readonly maxRasterBytes?: number;
    readonly maxSvgBytes?: number;
  },
): SafeSnapshotMimeType {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Snapshot file cannot be empty.",
      path,
    );
  const expectedMime = detectSnapshotMimeTypeFromPath(path);
  if (expectedMime === null)
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Unsupported snapshot MIME type.",
      path,
    );
  const maxBytes =
    expectedMime === "image/svg+xml"
      ? (limits?.maxSvgBytes ?? DEFAULT_MAX_SNAPSHOT_SVG_BYTES)
      : (limits?.maxRasterBytes ?? DEFAULT_MAX_SNAPSHOT_RASTER_BYTES);
  if (bytes.byteLength > maxBytes)
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      `Snapshot file exceeds its byte limit of ${String(maxBytes)} bytes.`,
      path,
    );
  if (expectedMime === "image/svg+xml") {
    const svgResult = validateSafeStaticSvg(bytes);
    if (!svgResult.ok)
      throw new ContentBundleError(
        "CONTENT_INVALID",
        `${svgResult.code}: ${svgResult.message}`,
        path,
      );
    return expectedMime;
  }
  if (!matchesThumbnailMagic(bytes, expectedMime))
    throw new ContentBundleError(
      "CONTENT_INVALID",
      "Snapshot file header does not match its declared static raster image type.",
      path,
    );
  return expectedMime;
}

export function normalizeBundlePreviewSnapshots(
  value: unknown,
  path = "",
  maxSnapshots = DEFAULT_MAX_PREVIEW_SNAPSHOTS,
  manifest?: Pick<BundleManifest, "type" | "preview">,
): readonly BundlePreviewSnapshot[] {
  if (!Array.isArray(value))
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      'Preview field "snapshots" must be an array.',
      path,
    );
  if (value.length > maxSnapshots)
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      `Preview field "snapshots" exceeds maximum length of ${String(maxSnapshots)} items.`,
      path,
    );

  const seenIds = new Set<string>();
  const normalized: BundlePreviewSnapshot[] = [];

  for (let i = 0; i < value.length; i++) {
    const raw: unknown = value[i];
    const itemField = `snapshots[${String(i)}]`;
    if (!isPlainObject(raw))
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Preview "${itemField}" must be an object.`,
        path,
      );
    for (const key of Object.keys(raw)) {
      if (!SNAPSHOT_ALLOWED_KEYS.has(key))
        throw new ContentBundleError(
          "MANIFEST_INVALID",
          `Unknown preview snapshot field "${key}" in ${itemField}.`,
          path,
        );
    }
    if (!Object.hasOwn(raw, "id") || !isValidSnapshotId(raw.id))
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Preview "${itemField}.id" must match ${SNAPSHOT_ID_PATTERN.source}.`,
        path,
      );
    if (seenIds.has(raw.id))
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Duplicate preview snapshot id "${raw.id}".`,
        path,
      );
    seenIds.add(raw.id);

    if (!Object.hasOwn(raw, "path") || typeof raw.path !== "string")
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Preview "${itemField}" requires a string "path".`,
        path,
      );
    const snapPath = validateBundleSnapshotPath(raw.path, manifest);
    if (detectSnapshotMimeTypeFromPath(snapPath) === null)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Unsupported snapshot file extension in "${itemField}.path".`,
        snapPath,
      );

    let title: string | undefined;
    if (Object.hasOwn(raw, "title")) {
      title = assertValidString(
        raw.title,
        `${itemField}.title`,
        MAX_TITLE_LENGTH,
        false,
        path,
      );
    }

    let alt: string | undefined;
    if (Object.hasOwn(raw, "alt")) {
      alt = assertValidString(
        raw.alt,
        `${itemField}.alt`,
        MAX_ALT_LENGTH,
        true,
        path,
      );
    }

    const hasWidth = Object.hasOwn(raw, "width");
    const hasHeight = Object.hasOwn(raw, "height");
    if (hasWidth !== hasHeight)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Preview "${itemField}" "width" and "height" must either both be provided or both be omitted.`,
        path,
      );
    const width = hasWidth
      ? assertDimension(raw.width, `${itemField}.width`, path)
      : undefined;
    const height = hasHeight
      ? assertDimension(raw.height, `${itemField}.height`, path)
      : undefined;

    normalized.push(
      Object.freeze({
        id: raw.id,
        path: snapPath,
        ...(title === undefined ? {} : { title }),
        ...(alt === undefined ? {} : { alt }),
        ...(width === undefined ? {} : { width }),
        ...(height === undefined ? {} : { height }),
      }),
    );
  }

  return Object.freeze(normalized);
}

export function toCardPreviewSnapshots(
  snapshots: readonly BundlePreviewSnapshot[] | undefined,
): readonly BundleCardPreviewSnapshot[] {
  if (!snapshots || snapshots.length === 0) return Object.freeze([]);
  return Object.freeze(
    snapshots.map((item) => {
      const mimeType = detectSnapshotMimeTypeFromPath(item.path);
      if (mimeType === null)
        throw new ContentBundleError(
          "MANIFEST_INVALID",
          `Unsupported snapshot file extension in "${item.path}".`,
          item.path,
        );
      return Object.freeze({
        id: item.id,
        path: item.path,
        title: item.title ?? null,
        alt:
          item.alt !== undefined && item.alt.length > 0
            ? item.alt
            : (item.title ?? item.id),
        width: item.width ?? null,
        height: item.height ?? null,
        mimeType,
      });
    }),
  );
}

export interface NormalizeBundlePreviewOptions {
  readonly maxSnapshots?: number;
  readonly manifest?: Pick<BundleManifest, "type" | "preview">;
}

export interface ParsedPreviewStructureResult {
  readonly preview: BundlePreviewMetadata;
  readonly snapshotsError: ContentBundleError | null;
}

function normalizeBundlePreviewCore(
  value: unknown,
  path: string,
  options: NormalizeBundlePreviewOptions & {
    readonly tolerateInvalidSnapshots?: boolean;
  } = {},
): ParsedPreviewStructureResult {
  if (!isPlainObject(value))
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      "Preview manifest must be a YAML object.",
      path,
    );
  for (const key of Object.keys(value)) {
    if (!PREVIEW_ALLOWED_KEYS.has(key))
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Unknown preview manifest field "${key}".`,
        path,
      );
  }

  let version: 0 | undefined;
  if (Object.hasOwn(value, "version")) {
    if (value.version !== PREVIEW_MANIFEST_VERSION)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        `Unsupported preview manifest version; expected ${String(PREVIEW_MANIFEST_VERSION)}.`,
        path,
      );
    version = PREVIEW_MANIFEST_VERSION;
  }

  let title: string | undefined;
  if (Object.hasOwn(value, "title")) {
    title = assertValidString(
      value.title,
      "title",
      MAX_TITLE_LENGTH,
      false,
      path,
    );
  }

  let description: string | undefined;
  if (Object.hasOwn(value, "description")) {
    description = assertValidString(
      value.description,
      "description",
      MAX_DESCRIPTION_LENGTH,
      true,
      path,
    );
  }

  let layout: BundleCardLayout | undefined;
  if (Object.hasOwn(value, "layout")) {
    if (value.layout !== "compact" && value.layout !== "large")
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        'Preview field "layout" must be "compact" or "large".',
        path,
      );
    layout = value.layout;
  }

  let thumbnail: BundlePreviewThumbnail | undefined;
  if (Object.hasOwn(value, "thumbnail")) {
    const rawThumb = value.thumbnail;
    if (!isPlainObject(rawThumb))
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        'Preview field "thumbnail" must be an object.',
        path,
      );
    for (const key of Object.keys(rawThumb)) {
      if (!THUMBNAIL_ALLOWED_KEYS.has(key))
        throw new ContentBundleError(
          "MANIFEST_INVALID",
          `Unknown preview thumbnail field "${key}".`,
          path,
        );
    }
    if (!Object.hasOwn(rawThumb, "path") || typeof rawThumb.path !== "string")
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        'Preview thumbnail requires a string "path".',
        path,
      );
    const alt = Object.hasOwn(rawThumb, "alt")
      ? assertValidString(
          rawThumb.alt,
          "thumbnail.alt",
          MAX_ALT_LENGTH,
          true,
          path,
        )
      : "";
    const hasWidth = Object.hasOwn(rawThumb, "width");
    const hasHeight = Object.hasOwn(rawThumb, "height");
    if (hasWidth !== hasHeight)
      throw new ContentBundleError(
        "MANIFEST_INVALID",
        'Preview thumbnail "width" and "height" must either both be provided or both be omitted.',
        path,
      );
    const width = hasWidth
      ? assertDimension(rawThumb.width, "width", path)
      : null;
    const height = hasHeight
      ? assertDimension(rawThumb.height, "height", path)
      : null;
    thumbnail = Object.freeze({
      path: rawThumb.path,
      alt,
      width,
      height,
    });
  }

  let snapshots: readonly BundlePreviewSnapshot[] | undefined;
  let snapshotsError: ContentBundleError | null = null;
  if (Object.hasOwn(value, "snapshots")) {
    try {
      snapshots = normalizeBundlePreviewSnapshots(
        value.snapshots,
        path,
        options.maxSnapshots ?? DEFAULT_MAX_PREVIEW_SNAPSHOTS,
        options.manifest,
      );
    } catch (cause) {
      if (!options.tolerateInvalidSnapshots) throw cause;
      snapshotsError =
        cause instanceof ContentBundleError
          ? cause
          : new ContentBundleError(
              "MANIFEST_INVALID",
              `Invalid preview snapshots: ${cause instanceof Error ? cause.message : "invalid data"}`,
              path,
              "",
              [],
              { cause },
            );
    }
  }

  const preview: BundlePreviewMetadata = Object.freeze({
    ...(version === undefined ? {} : { version }),
    ...(title === undefined ? {} : { title }),
    ...(description === undefined ? {} : { description }),
    ...(layout === undefined ? {} : { layout }),
    ...(thumbnail === undefined ? {} : { thumbnail }),
    ...(snapshots === undefined ? {} : { snapshots }),
  });

  return { preview, snapshotsError };
}

/**
 * Validates preview YAML structure without enforcing thumbnail path safety yet,
 * so graceful readers can preserve valid title/description when only thumbnail.path is invalid.
 */
export function normalizeBundlePreviewStructure(
  value: unknown,
  path = "",
  options?: NormalizeBundlePreviewOptions,
): BundlePreviewMetadata {
  return normalizeBundlePreviewCore(value, path, options).preview;
}

export function normalizeBundlePreview(
  value: unknown,
  options?: NormalizeBundlePreviewOptions,
): BundlePreviewMetadata {
  const structured = normalizeBundlePreviewStructure(value, "", options);
  if (structured.thumbnail !== undefined) {
    validateBundleThumbnailPath(structured.thumbnail.path, options?.manifest);
  }
  return structured;
}

export function parseBundlePreviewStructureWithSnapshots(
  bytes: Uint8Array,
  maximum = PREVIEW_MANIFEST_DEFAULT_BYTES,
  charge: () => void = () => {},
  path = "",
  options?: NormalizeBundlePreviewOptions & {
    readonly tolerateInvalidSnapshots?: boolean;
  },
): ParsedPreviewStructureResult {
  if (!Number.isSafeInteger(maximum) || maximum <= 0)
    throw new ContentBundleError(
      "OPTIONS_INVALID",
      "Preview manifest byte limit must be a positive safe integer.",
      path,
    );
  if (bytes.byteLength > maximum)
    throw new ContentBundleError(
      "LIMIT_EXCEEDED",
      "Preview manifest exceeds its parsing byte limit.",
      path,
    );
  try {
    const value = parseData(bytes, "application/yaml", 100_000, 64, charge);
    return normalizeBundlePreviewCore(value, path, options);
  } catch (cause) {
    if (
      cause instanceof ContentBundleError &&
      [
        "LIMIT_EXCEEDED",
        "ABORTED",
        "MANIFEST_INVALID",
        "PATH_INVALID",
      ].includes(cause.code)
    )
      throw cause;
    throw new ContentBundleError(
      "MANIFEST_INVALID",
      `Invalid preview manifest: ${cause instanceof Error ? cause.message : "invalid data"}`,
      path,
      "",
      [],
      { cause },
    );
  }
}

export function parseBundlePreviewStructure(
  bytes: Uint8Array,
  maximum = PREVIEW_MANIFEST_DEFAULT_BYTES,
  charge: () => void = () => {},
  path = "",
  options?: NormalizeBundlePreviewOptions,
): BundlePreviewMetadata {
  return parseBundlePreviewStructureWithSnapshots(
    bytes,
    maximum,
    charge,
    path,
    options,
  ).preview;
}

export function parseBundlePreview(
  bytes: Uint8Array,
  maximum = PREVIEW_MANIFEST_DEFAULT_BYTES,
  charge: () => void = () => {},
  options?: NormalizeBundlePreviewOptions,
): BundlePreviewMetadata {
  const structured = parseBundlePreviewStructure(
    bytes,
    maximum,
    charge,
    "",
    options,
  );
  if (structured.thumbnail !== undefined) {
    validateBundleThumbnailPath(structured.thumbnail.path, options?.manifest);
  }
  return structured;
}
