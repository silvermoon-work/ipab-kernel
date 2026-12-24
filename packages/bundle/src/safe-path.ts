// eslint-disable-next-line no-control-regex
const FORBIDDEN_SAFE_PATH_CHARS = /[\\:%*?"<>|#\u0000-\u001f\u007f]/u;
const LONE_SURROGATE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

/**
 * Unified cross-platform relative path validation shared across Bundle paths
 * and Swarm State paths: enforces Windows-illegal character rejection, URI
 * separator/fragment rejection, control/lone-surrogate rejection, and bounded
 * length.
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
