// eslint-disable-next-line no-control-regex
const FORBIDDEN_SAFE_PATH_CHARS = /[\\:*?"<>|\u0000-\u001f\u007f]/u;
const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/**
 * Validates raw cross-platform relative paths, not URI components.
 * Callers encode these paths separately at URI boundaries.
 */
export function isSafeRelativePath(path: string, limit = 1024): boolean {
  if (
    !path ||
    path.length > limit ||
    FORBIDDEN_SAFE_PATH_CHARS.test(path) ||
    LONE_SURROGATE.test(path)
  )
    return false;
  return !path
    .split("/")
    .some(
      (part) => !part || part === "." || part === ".." || /[. ]$/u.test(part),
    );
}
