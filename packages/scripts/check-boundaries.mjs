import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parse as parseToml } from "smol-toml";
import ts from "typescript";

const FORBIDDEN_NPM_PACKAGES = new Set(["@ipab/app-protocol", "@ipab/bundle"]);
const FORBIDDEN_NPM_PREFIX = "@ipab/bundle-";

const FORBIDDEN_CARGO_PACKAGES = new Set(["ipab-app-protocol", "ipab-bundle"]);
const FORBIDDEN_CARGO_PREFIX = "ipab-bundle-";

const NPM_DEP_SECTIONS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
];

const JS_TS_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

const IGNORED_DIRS = new Set(["node_modules", "dist", "coverage", "target"]);

export function isForbiddenNpmPackage(name) {
  if (typeof name !== "string") return false;
  const trimmed = name.trim();
  if (FORBIDDEN_NPM_PACKAGES.has(trimmed)) return true;
  if (trimmed.startsWith(FORBIDDEN_NPM_PREFIX)) return true;
  for (const pkg of FORBIDDEN_NPM_PACKAGES) {
    if (trimmed.startsWith(`${pkg}/`)) return true;
  }
  if (trimmed.startsWith(FORBIDDEN_NPM_PREFIX) && trimmed.includes("/")) {
    return true;
  }
  return false;
}

export function isForbiddenCargoPackage(name) {
  if (typeof name !== "string") return false;
  const normalized = name.trim().toLowerCase().replaceAll("_", "-");
  return (
    FORBIDDEN_CARGO_PACKAGES.has(normalized) ||
    normalized.startsWith(FORBIDDEN_CARGO_PREFIX)
  );
}

function normalizeForCompare(p) {
  return path.resolve(p).replaceAll("\\", "/").toLowerCase();
}

function isInsideOrEqual(targetPath, dirPath) {
  const target = normalizeForCompare(targetPath);
  const dir = normalizeForCompare(dirPath);
  return target === dir || target.startsWith(`${dir}/`);
}

function getForbiddenDirectories(repoRoot) {
  const packagesDir = path.join(repoRoot, "packages");
  const forbidden = [
    path.join(packagesDir, "app-protocol"),
    path.join(packagesDir, "bundle"),
    path.join(packagesDir, "node_modules"),
    path.join(packagesDir, "package.json"),
  ];
  if (existsSync(packagesDir)) {
    for (const entry of readdirSync(packagesDir, { withFileTypes: true })) {
      if (entry.name.startsWith("bundle-")) {
        forbidden.push(path.join(packagesDir, entry.name));
      }
    }
  }
  return forbidden;
}

function isForbiddenLocalPath(resolvedPath, repoRoot, forbiddenDirs) {
  const rel = path
    .relative(repoRoot, resolvedPath)
    .replaceAll("\\", "/")
    .toLowerCase();
  if (
    rel === "packages/package.json" ||
    rel === "packages/package-lock.json" ||
    rel === "packages/app-protocol" ||
    rel.startsWith("packages/app-protocol/") ||
    rel === "packages/bundle" ||
    rel.startsWith("packages/bundle/") ||
    /^packages\/bundle-[^/]+(\/|$)/.test(rel) ||
    rel === "packages/node_modules" ||
    rel.startsWith("packages/node_modules/")
  ) {
    return true;
  }
  return forbiddenDirs.some((dir) => isInsideOrEqual(resolvedPath, dir));
}

function parseNpmAliasTarget(spec) {
  if (typeof spec !== "string") return null;
  if (!spec.startsWith("npm:")) return null;
  const rest = spec.slice(4).trim();
  if (rest.startsWith("@")) {
    const slashIdx = rest.indexOf("/");
    if (slashIdx === -1) return rest;
    const atIdx = rest.indexOf("@", slashIdx + 1);
    return atIdx === -1 ? rest : rest.slice(0, atIdx);
  }
  const atIdx = rest.indexOf("@");
  return atIdx === -1 ? rest : rest.slice(0, atIdx);
}

const TS_SOURCE_EXT_FALLBACKS = new Map([
  [".js", [".ts", ".tsx", ".d.ts"]],
  [".jsx", [".tsx", ".ts"]],
  [".mjs", [".mts", ".d.mts"]],
  [".cjs", [".cts", ".d.cts"]],
]);

const EXTENSION_RESOLUTION_ORDER = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
];

function parseLocalNpmSpec(spec, fromDir) {
  if (typeof spec !== "string") return null;
  const trimmed = spec.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("file://")) {
    try {
      return path.resolve(fileURLToPath(trimmed));
    } catch {
      return null;
    }
  }
  if (trimmed.startsWith("file:")) {
    return path.resolve(fromDir, trimmed.slice(5));
  }
  if (trimmed.startsWith("link:")) {
    return path.resolve(fromDir, trimmed.slice(5));
  }
  if (
    trimmed === "." ||
    trimmed === ".." ||
    trimmed.startsWith("./") ||
    trimmed.startsWith("../") ||
    trimmed.startsWith(".\\") ||
    trimmed.startsWith("..\\") ||
    trimmed.startsWith("/") ||
    /^[a-zA-Z]:[/\\]/.test(trimmed)
  ) {
    return path.resolve(fromDir, trimmed);
  }
  return null;
}

function stripSpecifierQueryAndHash(specifier) {
  const queryIdx = specifier.indexOf("?");
  const hashIdx = specifier.indexOf("#");
  let end = specifier.length;
  if (queryIdx !== -1 && queryIdx < end) end = queryIdx;
  if (hashIdx !== -1 && hashIdx < end) end = hashIdx;
  return specifier.slice(0, end);
}

function parseLocalModuleSpecifier(specifier, sourceDir) {
  if (typeof specifier !== "string") return null;
  const clean = stripSpecifierQueryAndHash(specifier.trim());
  if (!clean) return null;
  if (clean.startsWith("file://")) {
    try {
      return path.resolve(fileURLToPath(clean));
    } catch {
      return null;
    }
  }
  if (clean.startsWith(".") || clean.startsWith("/")) {
    return path.resolve(sourceDir, clean);
  }
  return null;
}

function isExistingFile(filePath) {
  try {
    return existsSync(filePath) && statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isExistingDirectory(dirPath) {
  try {
    return existsSync(dirPath) && statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function collectPackageExportStrings(exportsField, out) {
  if (typeof exportsField === "string") {
    out.push(exportsField);
    return;
  }
  if (Array.isArray(exportsField)) {
    for (const item of exportsField) {
      collectPackageExportStrings(item, out);
    }
    return;
  }
  if (exportsField && typeof exportsField === "object") {
    for (const value of Object.values(exportsField)) {
      collectPackageExportStrings(value, out);
    }
  }
}

function resolveSingleFileTarget(candidatePath) {
  if (isExistingFile(candidatePath)) return candidatePath;
  const ext = path.extname(candidatePath).toLowerCase();
  const fallbacks = TS_SOURCE_EXT_FALLBACKS.get(ext);
  if (fallbacks) {
    const stem = candidatePath.slice(0, -ext.length);
    for (const altExt of fallbacks) {
      const candidate = `${stem}${altExt}`;
      if (isExistingFile(candidate)) return candidate;
    }
  }
  for (const candidateExt of EXTENSION_RESOLUTION_ORDER) {
    const candidate = `${candidatePath}${candidateExt}`;
    if (isExistingFile(candidate)) return candidate;
  }
  return null;
}

function resolveLocalModuleTargets(resolvedTarget) {
  const directFile = resolveSingleFileTarget(resolvedTarget);
  if (directFile) return [directFile];

  if (!isExistingDirectory(resolvedTarget)) return [];

  const targets = [];
  const seen = new Set();
  const addTarget = (targetPath) => {
    const key = normalizeForCompare(targetPath);
    if (!seen.has(key)) {
      seen.add(key);
      targets.push(targetPath);
    }
  };

  const pkgJsonPath = path.join(resolvedTarget, "package.json");
  if (isExistingFile(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8"));
      const entrySpecs = [];
      if (typeof pkg.main === "string") entrySpecs.push(pkg.main);
      if (typeof pkg.module === "string") entrySpecs.push(pkg.module);
      if (pkg.exports !== undefined) {
        collectPackageExportStrings(pkg.exports, entrySpecs);
      }
      for (const entrySpec of entrySpecs) {
        const clean = stripSpecifierQueryAndHash(entrySpec.trim());
        if (!clean || clean.includes("*")) continue;
        const resolvedEntry = path.resolve(resolvedTarget, clean);
        const resolvedFile = resolveSingleFileTarget(resolvedEntry);
        addTarget(resolvedFile ?? resolvedEntry);
      }
    } catch {
      // Malformed package.json is handled separately by manifest checks.
    }
  }

  for (const candidateExt of EXTENSION_RESOLUTION_ORDER) {
    const indexFile = path.join(resolvedTarget, `index${candidateExt}`);
    if (isExistingFile(indexFile)) {
      addTarget(indexFile);
      break;
    }
  }

  return targets;
}

function collectFilesRecursive(dir, predicate, results = []) {
  if (!existsSync(dir)) return results;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(full, predicate, results);
    } else if (entry.isFile() && predicate(full, entry.name)) {
      results.push(full);
    }
  }
  return results;
}

function collectDepTable(table, section, isWorkspaceDeps, out) {
  if (!table || typeof table !== "object" || Array.isArray(table)) return;
  for (const [key, value] of Object.entries(table)) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      out.push({
        key,
        section,
        isWorkspaceDeps,
        packageName: typeof value.package === "string" ? value.package : null,
        path: typeof value.path === "string" ? value.path : null,
        workspace: value.workspace === true,
      });
    } else {
      out.push({
        key,
        section,
        isWorkspaceDeps,
        packageName: null,
        path: null,
        workspace: false,
      });
    }
  }
}

function parseCargoManifest(tomlText, relManifest, violations) {
  let doc;
  try {
    doc = parseToml(tomlText);
  } catch (err) {
    violations.push(
      `[cargo] ${relManifest}: invalid TOML (${err instanceof Error ? err.message : String(err)})`,
    );
    return { packageName: null, buildScript: null, deps: [] };
  }

  const deps = [];
  for (const section of [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
  ]) {
    collectDepTable(doc[section], section, false, deps);
  }
  if (doc.workspace && typeof doc.workspace === "object") {
    collectDepTable(
      doc.workspace.dependencies,
      "workspace.dependencies",
      true,
      deps,
    );
  }
  if (doc.target && typeof doc.target === "object") {
    for (const [targetKey, targetTable] of Object.entries(doc.target)) {
      if (!targetTable || typeof targetTable !== "object") continue;
      for (const section of [
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
      ]) {
        collectDepTable(
          targetTable[section],
          `target.${targetKey}.${section}`,
          false,
          deps,
        );
      }
    }
  }
  if (doc.patch && typeof doc.patch === "object") {
    for (const [patchSource, patchTable] of Object.entries(doc.patch)) {
      collectDepTable(patchTable, `patch.${patchSource}`, false, deps);
    }
  }

  const packageName =
    doc.package && typeof doc.package.name === "string"
      ? doc.package.name
      : null;
  const buildScript =
    doc.package && typeof doc.package.build === "string"
      ? doc.package.build
      : doc.package && doc.package.build === false
        ? false
        : null;

  return { packageName, buildScript, deps };
}

function decodeRustStringEscapes(raw) {
  return raw
    .replaceAll('\\"', '"')
    .replaceAll("\\\\", "\\")
    .replaceAll("\\n", "\n")
    .replaceAll("\\r", "\r")
    .replaceAll("\\t", "\t");
}

function matchRustRawString(source, start) {
  let idx = start;
  if (source[idx] === "b" || source[idx] === "c") {
    idx += 1;
  }
  if (source[idx] !== "r") return null;
  idx += 1;
  let hashes = 0;
  while (source[idx] === "#") {
    hashes += 1;
    idx += 1;
  }
  if (source[idx] !== '"') return null;
  const contentStart = idx + 1;
  const closing = `"${"#".repeat(hashes)}`;
  const closeIdx = source.indexOf(closing, contentStart);
  if (closeIdx === -1) return null;
  return {
    value: source.slice(contentStart, closeIdx),
    end: closeIdx + closing.length,
  };
}

function stripRustComments(source) {
  let out = "";
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];

    // Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
    if (ch === "r" || ((ch === "b" || ch === "c") && next === "r")) {
      const prev = i > 0 ? source[i - 1] : "";
      if (!/[A-Za-z0-9_]/.test(prev)) {
        const raw = matchRustRawString(source, i);
        if (raw) {
          out += source.slice(i, raw.end);
          i = raw.end;
          continue;
        }
      }
    }

    // Regular string literals: "...", b"...", c"..."
    if (
      ch === '"' ||
      ((ch === "b" || ch === "c") &&
        next === '"' &&
        !(i > 0 && /[A-Za-z0-9_]/.test(source[i - 1])))
    ) {
      const quoteStart = ch === '"' ? i : i + 1;
      let j = quoteStart + 1;
      while (j < source.length) {
        if (source[j] === "\\") {
          j += 2;
          continue;
        }
        if (source[j] === '"') {
          j += 1;
          break;
        }
        j += 1;
      }
      out += source.slice(i, j);
      i = j;
      continue;
    }

    // Line comments
    if (ch === "/" && next === "/") {
      let j = i + 2;
      while (j < source.length && source[j] !== "\n") {
        j += 1;
      }
      out += " ";
      i = j;
      continue;
    }

    // Nested block comments
    if (ch === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < source.length && depth > 0) {
        if (source[j] === "/" && source[j + 1] === "*") {
          depth += 1;
          j += 2;
        } else if (source[j] === "*" && source[j + 1] === "/") {
          depth -= 1;
          j += 2;
        } else {
          j += 1;
        }
      }
      out += " ";
      i = j;
      continue;
    }

    out += ch;
    i += 1;
  }
  return out;
}

function extractRustStringLiterals(code) {
  const literals = [];
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    const next = code[i + 1];

    if (ch === "r" || ((ch === "b" || ch === "c") && next === "r")) {
      const prev = i > 0 ? code[i - 1] : "";
      if (!/[A-Za-z0-9_]/.test(prev)) {
        const raw = matchRustRawString(code, i);
        if (raw) {
          literals.push(raw.value);
          i = raw.end;
          continue;
        }
      }
    }

    if (
      ch === '"' ||
      ((ch === "b" || ch === "c") &&
        next === '"' &&
        !(i > 0 && /[A-Za-z0-9_]/.test(code[i - 1])))
    ) {
      const quoteStart = ch === '"' ? i : i + 1;
      let j = quoteStart + 1;
      while (j < code.length) {
        if (code[j] === "\\") {
          j += 2;
          continue;
        }
        if (code[j] === '"') {
          break;
        }
        j += 1;
      }
      literals.push(decodeRustStringEscapes(code.slice(quoteStart + 1, j)));
      i = j + 1;
      continue;
    }

    i += 1;
  }
  return literals;
}

function readBalancedGroup(code, openIdx) {
  const openCh = code[openIdx];
  const closeCh =
    openCh === "(" ? ")" : openCh === "[" ? "]" : openCh === "{" ? "}" : null;
  if (!closeCh) return null;
  let depth = 1;
  let i = openIdx + 1;
  while (i < code.length && depth > 0) {
    const ch = code[i];
    const next = code[i + 1];
    if (ch === "r" || ((ch === "b" || ch === "c") && next === "r")) {
      const prev = i > 0 ? code[i - 1] : "";
      if (!/[A-Za-z0-9_]/.test(prev)) {
        const raw = matchRustRawString(code, i);
        if (raw) {
          i = raw.end;
          continue;
        }
      }
    }
    if (ch === '"') {
      i += 1;
      while (i < code.length) {
        if (code[i] === "\\") {
          i += 2;
          continue;
        }
        if (code[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) depth -= 1;
    i += 1;
  }
  if (depth !== 0) return null;
  return { inner: code.slice(openIdx + 1, i - 1), end: i };
}

function candidateResolvesToForbidden(
  candidate,
  fileDir,
  crateDir,
  repoRoot,
  forbiddenDirs,
) {
  const trimmed = candidate.trim();
  if (!trimmed) return false;
  const bases = [fileDir, crateDir, repoRoot];
  const variants = [trimmed];
  if (trimmed.startsWith("/") || trimmed.startsWith("\\")) {
    variants.push(trimmed.replace(/^[/\\]+/, ""));
  }
  for (const variant of variants) {
    for (const base of bases) {
      const resolved = path.resolve(base, variant);
      if (isForbiddenLocalPath(resolved, repoRoot, forbiddenDirs)) {
        return true;
      }
    }
  }
  return false;
}

function checkRustSourceFile(
  rsFilePath,
  crateDir,
  isBuildScript,
  repoRoot,
  forbiddenDirs,
  violations,
) {
  const relFile = path.relative(repoRoot, rsFilePath).replaceAll("\\", "/");
  const fileDir = path.dirname(rsFilePath);
  const stripped = stripRustComments(readFileSync(rsFilePath, "utf8"));

  // 1. Check compile-time file-inclusion macros: include_str!, include_bytes!, include!
  const macroRegex = /\b(include_str|include_bytes|include)\s*!\s*([([{])/g;
  let match;
  while ((match = macroRegex.exec(stripped)) !== null) {
    const macroName = match[1];
    const openIdx = match.index + match[0].length - 1;
    const group = readBalancedGroup(stripped, openIdx);
    if (!group) continue;
    const literals = extractRustStringLiterals(group.inner);
    const candidates = [...literals];
    const nonEnvLiterals = literals.filter(
      (lit) => lit !== "CARGO_MANIFEST_DIR" && lit !== "CARGO_MANIFEST_PATH",
    );
    if (nonEnvLiterals.length > 1) {
      candidates.push(nonEnvLiterals.join(""));
    }
    for (const cand of candidates) {
      if (
        candidateResolvesToForbidden(
          cand,
          fileDir,
          crateDir,
          repoRoot,
          forbiddenDirs,
        )
      ) {
        violations.push(
          `[rust-build] ${relFile}: ${macroName}! references forbidden path "${cand}"`,
        );
        break;
      }
    }
  }

  // 2. Check #[path = "..."] attributes
  const pathAttrRegex = /#\s*\[\s*path\s*=\s*/g;
  while ((match = pathAttrRegex.exec(stripped)) !== null) {
    const restStart = match.index + match[0].length;
    const closeBracket = stripped.indexOf("]", restStart);
    if (closeBracket === -1) continue;
    const literals = extractRustStringLiterals(
      stripped.slice(restStart, closeBracket),
    );
    for (const cand of literals) {
      if (
        candidateResolvesToForbidden(
          cand,
          fileDir,
          crateDir,
          repoRoot,
          forbiddenDirs,
        )
      ) {
        violations.push(
          `[rust-build] ${relFile}: #[path = ...] references forbidden path "${cand}"`,
        );
        break;
      }
    }
  }

  // 3. For build scripts (build.rs or custom package.build), also check rerun-if-changed and path literals
  if (isBuildScript) {
    const allLiterals = extractRustStringLiterals(stripped);
    for (const lit of allLiterals) {
      const rerunMatch = lit.match(/^cargo::?rerun-if-changed=(.+)$/);
      if (rerunMatch) {
        const watchedPath = rerunMatch[1].trim();
        if (
          candidateResolvesToForbidden(
            watchedPath,
            fileDir,
            crateDir,
            repoRoot,
            forbiddenDirs,
          )
        ) {
          violations.push(
            `[rust-build] ${relFile}: cargo:rerun-if-changed references forbidden path "${watchedPath}"`,
          );
        }
        continue;
      }

      if (
        (lit.includes("/") || lit.includes("\\") || lit.includes("..")) &&
        candidateResolvesToForbidden(
          lit,
          fileDir,
          crateDir,
          repoRoot,
          forbiddenDirs,
        )
      ) {
        violations.push(
          `[rust-build] ${relFile}: build script references forbidden path "${lit}"`,
        );
      }
    }
  }
}

function checkRustCrateSources(
  crateDir,
  customBuildScript,
  repoRoot,
  forbiddenDirs,
  visitedRustFiles,
  violations,
) {
  const buildScriptCandidates = new Set();
  if (typeof customBuildScript === "string") {
    buildScriptCandidates.add(
      normalizeForCompare(path.resolve(crateDir, customBuildScript)),
    );
  } else if (customBuildScript !== false) {
    buildScriptCandidates.add(
      normalizeForCompare(path.join(crateDir, "build.rs")),
    );
  }

  const rsFiles = collectFilesRecursive(crateDir, (_full, name) =>
    name.endsWith(".rs"),
  );
  if (typeof customBuildScript === "string") {
    const customFull = path.resolve(crateDir, customBuildScript);
    if (existsSync(customFull)) {
      if (isForbiddenLocalPath(customFull, repoRoot, forbiddenDirs)) {
        violations.push(
          `[rust-build] ${path.relative(repoRoot, crateDir).replaceAll("\\", "/")}/Cargo.toml: package.build "${customBuildScript}" points into forbidden path`,
        );
      } else if (!rsFiles.includes(customFull)) {
        rsFiles.push(customFull);
      }
    }
  }

  for (const rsFile of rsFiles) {
    const canonical = normalizeForCompare(rsFile);
    if (visitedRustFiles.has(canonical)) continue;
    visitedRustFiles.add(canonical);
    const isBuildScript = buildScriptCandidates.has(canonical);
    checkRustSourceFile(
      rsFile,
      crateDir,
      isBuildScript,
      repoRoot,
      forbiddenDirs,
      violations,
    );
  }
}

function checkCargoManifestRecursive(
  manifestPath,
  repoRoot,
  forbiddenDirs,
  workspaceForbiddenKeys,
  visited,
  visitedRustFiles,
  violations,
  chain,
) {
  const canonical = normalizeForCompare(manifestPath);
  if (visited.has(canonical) || !existsSync(manifestPath)) return;
  visited.add(canonical);

  const relManifest = path
    .relative(repoRoot, manifestPath)
    .replaceAll("\\", "/");
  const content = readFileSync(manifestPath, "utf8");
  const {
    packageName: pkgName,
    buildScript,
    deps,
  } = parseCargoManifest(content, relManifest, violations);
  if (pkgName && isForbiddenCargoPackage(pkgName)) {
    violations.push(
      `[cargo] ${relManifest}: forbidden crate name "${pkgName}" reachable via ${chain.join(" -> ")}`,
    );
  }

  const manifestDir = path.dirname(manifestPath);
  if (pkgName !== null) {
    checkRustCrateSources(
      manifestDir,
      buildScript,
      repoRoot,
      forbiddenDirs,
      visitedRustFiles,
      violations,
    );
  }

  for (const dep of deps) {
    const effectiveName = dep.packageName ?? dep.key;
    if (
      isForbiddenCargoPackage(dep.key) ||
      isForbiddenCargoPackage(effectiveName)
    ) {
      violations.push(
        `[cargo] ${relManifest} [${dep.section}]: forbidden dependency "${dep.key}" (package="${effectiveName}")`,
      );
      continue;
    }
    if (dep.workspace && workspaceForbiddenKeys.has(dep.key)) {
      violations.push(
        `[cargo] ${relManifest} [${dep.section}]: inherits forbidden workspace dependency "${dep.key}"`,
      );
      continue;
    }
    if (dep.path) {
      const resolvedDir = path.resolve(manifestDir, dep.path);
      if (isForbiddenLocalPath(resolvedDir, repoRoot, forbiddenDirs)) {
        violations.push(
          `[cargo] ${relManifest} [${dep.section}]: dependency "${dep.key}" points into forbidden path "${dep.path}"`,
        );
        continue;
      }
      const childCargo = path.join(resolvedDir, "Cargo.toml");
      if (existsSync(childCargo)) {
        checkCargoManifestRecursive(
          childCargo,
          repoRoot,
          forbiddenDirs,
          workspaceForbiddenKeys,
          visited,
          visitedRustFiles,
          violations,
          [...chain, `${relManifest}(${dep.key})`],
        );
      }
    }
  }
}

function checkNpmManifestRecursive(
  manifestPath,
  repoRoot,
  forbiddenDirs,
  visited,
  visitedSources,
  violations,
  chain,
) {
  const canonical = normalizeForCompare(manifestPath);
  if (visited.has(canonical) || !existsSync(manifestPath)) return;
  visited.add(canonical);

  const relManifest = path
    .relative(repoRoot, manifestPath)
    .replaceAll("\\", "/");
  let pkg;
  try {
    pkg = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (err) {
    violations.push(
      `[npm] ${relManifest}: invalid JSON (${err instanceof Error ? err.message : String(err)})`,
    );
    return;
  }

  if (typeof pkg.name === "string" && isForbiddenNpmPackage(pkg.name)) {
    violations.push(
      `[npm] ${relManifest}: forbidden package "${pkg.name}" reachable via ${chain.join(" -> ")}`,
    );
  }

  const manifestDir = path.dirname(manifestPath);

  for (const section of NPM_DEP_SECTIONS) {
    const table = pkg[section];
    if (!table || typeof table !== "object") continue;
    for (const [depName, spec] of Object.entries(table)) {
      if (isForbiddenNpmPackage(depName)) {
        violations.push(
          `[npm] ${relManifest} [${section}]: forbidden dependency "${depName}"`,
        );
        continue;
      }
      const aliasTarget = parseNpmAliasTarget(spec);
      if (aliasTarget && isForbiddenNpmPackage(aliasTarget)) {
        violations.push(
          `[npm] ${relManifest} [${section}]: aliased dependency "${depName}" -> "${spec}" targets forbidden package "${aliasTarget}"`,
        );
        continue;
      }
      const localPath = parseLocalNpmSpec(spec, manifestDir);
      if (localPath) {
        if (isForbiddenLocalPath(localPath, repoRoot, forbiddenDirs)) {
          violations.push(
            `[npm] ${relManifest} [${section}]: local dependency "${depName}" -> "${spec}" resolves to forbidden path`,
          );
          continue;
        }
        const nextChain = [...chain, `${relManifest}(${depName})`];
        const childManifest =
          existsSync(localPath) && statSync(localPath).isDirectory()
            ? path.join(localPath, "package.json")
            : localPath;
        if (
          existsSync(childManifest) &&
          childManifest.endsWith("package.json")
        ) {
          checkNpmManifestRecursive(
            childManifest,
            repoRoot,
            forbiddenDirs,
            visited,
            visitedSources,
            violations,
            nextChain,
          );
        }
        for (const entryFile of resolveLocalModuleTargets(localPath)) {
          if (isForbiddenLocalPath(entryFile, repoRoot, forbiddenDirs)) {
            violations.push(
              `[npm] ${relManifest} [${section}]: local dependency "${depName}" -> "${spec}" entrypoint resolves to forbidden path`,
            );
            continue;
          }
          if (JS_TS_EXTENSIONS.has(path.extname(entryFile).toLowerCase())) {
            const relEntry = path
              .relative(repoRoot, entryFile)
              .replaceAll("\\", "/");
            checkSourceFileRecursive(
              entryFile,
              repoRoot,
              forbiddenDirs,
              visitedSources,
              violations,
              [...nextChain, relEntry],
            );
          }
        }
      }
    }
  }

  if (pkg.scripts && typeof pkg.scripts === "object") {
    for (const [scriptName, scriptCmd] of Object.entries(pkg.scripts)) {
      if (typeof scriptCmd !== "string") continue;
      if (
        scriptCmd.includes("@ipab/app-protocol") ||
        scriptCmd.includes("@ipab/bundle") ||
        /(?:^|[\s"'/\\])app-protocol(?:$|[\s"'/\\])/.test(scriptCmd)
      ) {
        violations.push(
          `[npm] ${relManifest} [scripts.${scriptName}]: references forbidden package or path`,
        );
      }
    }
  }
}

function extractModuleSpecifiers(filePath, sourceText) {
  const ext = path.extname(filePath).toLowerCase();
  const scriptKind =
    ext === ".tsx"
      ? ts.ScriptKind.TSX
      : ext === ".jsx"
        ? ts.ScriptKind.JSX
        : ext === ".js" || ext === ".mjs" || ext === ".cjs"
          ? ts.ScriptKind.JS
          : ts.ScriptKind.TS;

  const sourceFile = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );

  const specifiers = [];

  function visit(node) {
    if (
      ts.isImportDeclaration(node) &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      specifiers.push(node.moduleSpecifier.text);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteralLike(node.moduleSpecifier)
    ) {
      specifiers.push(node.moduleSpecifier.text);
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      ts.isExternalModuleReference(node.moduleReference) &&
      ts.isStringLiteralLike(node.moduleReference.expression)
    ) {
      specifiers.push(node.moduleReference.expression.text);
    } else if (
      ts.isImportTypeNode(node) &&
      ts.isLiteralTypeNode(node.argument) &&
      ts.isStringLiteralLike(node.argument.literal)
    ) {
      specifiers.push(node.argument.literal.text);
    } else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
      const firstArg = node.arguments[0];
      if (ts.isStringLiteralLike(firstArg)) {
        const expr = node.expression;
        const isDynamicImport = expr.kind === ts.SyntaxKind.ImportKeyword;
        const isRequire = ts.isIdentifier(expr) && expr.text === "require";
        const isRequireResolve =
          ts.isPropertyAccessExpression(expr) &&
          ts.isIdentifier(expr.expression) &&
          expr.expression.text === "require" &&
          expr.name.text === "resolve";
        if (isDynamicImport || isRequire || isRequireResolve) {
          specifiers.push(firstArg.text);
        }
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
  return specifiers;
}

function checkTsConfigFile(tsconfigPath, repoRoot, forbiddenDirs, violations) {
  const relFile = path.relative(repoRoot, tsconfigPath).replaceAll("\\", "/");
  const configDir = path.dirname(tsconfigPath);
  const parsed = ts.readConfigFile(tsconfigPath, (p) =>
    readFileSync(p, "utf8"),
  );
  if (parsed.error || !parsed.config || typeof parsed.config !== "object") {
    return;
  }
  const cfg = parsed.config;
  const candidatePaths = [];

  if (typeof cfg.extends === "string") candidatePaths.push(cfg.extends);
  if (Array.isArray(cfg.extends)) {
    for (const item of cfg.extends) {
      if (typeof item === "string") candidatePaths.push(item);
    }
  }
  if (Array.isArray(cfg.references)) {
    for (const ref of cfg.references) {
      if (ref && typeof ref.path === "string") candidatePaths.push(ref.path);
    }
  }
  if (Array.isArray(cfg.include)) {
    for (const inc of cfg.include) {
      if (typeof inc === "string") candidatePaths.push(inc);
    }
  }
  if (Array.isArray(cfg.files)) {
    for (const f of cfg.files) {
      if (typeof f === "string") candidatePaths.push(f);
    }
  }
  if (cfg.compilerOptions && typeof cfg.compilerOptions === "object") {
    const pathsMap = cfg.compilerOptions.paths;
    if (pathsMap && typeof pathsMap === "object") {
      for (const [alias, targets] of Object.entries(pathsMap)) {
        if (isForbiddenNpmPackage(alias.replace(/\/\*$/, ""))) {
          violations.push(
            `[tsconfig] ${relFile}: forbidden path alias "${alias}"`,
          );
        }
        if (Array.isArray(targets)) {
          for (const t of targets) {
            if (typeof t === "string") candidatePaths.push(t);
          }
        }
      }
    }
  }

  for (const candidate of candidatePaths) {
    if (isForbiddenNpmPackage(candidate)) {
      violations.push(
        `[tsconfig] ${relFile}: forbidden package reference "${candidate}"`,
      );
      continue;
    }
    const clean = candidate.replace(/\/\*.*$/, "");
    if (
      clean.startsWith(".") ||
      clean.startsWith("/") ||
      clean.startsWith("..")
    ) {
      const resolved = path.resolve(configDir, clean);
      if (isForbiddenLocalPath(resolved, repoRoot, forbiddenDirs)) {
        violations.push(
          `[tsconfig] ${relFile}: path "${candidate}" resolves into forbidden directory`,
        );
      }
    }
  }
}

function checkSourceFileRecursive(
  sourcePath,
  repoRoot,
  forbiddenDirs,
  visitedSources,
  violations,
  chain,
) {
  const canonical = normalizeForCompare(sourcePath);
  if (visitedSources.has(canonical) || !isExistingFile(sourcePath)) return;
  visitedSources.add(canonical);

  const relSource = path.relative(repoRoot, sourcePath).replaceAll("\\", "/");
  const content = readFileSync(sourcePath, "utf8");
  const specifiers = extractModuleSpecifiers(sourcePath, content);
  const sourceDir = path.dirname(sourcePath);
  const viaSuffix =
    chain.length > 1 ? ` (reachable via ${chain.join(" -> ")})` : "";

  for (const specifier of specifiers) {
    if (isForbiddenNpmPackage(specifier)) {
      violations.push(
        `[source] ${relSource}: forbidden import/require "${specifier}"${viaSuffix}`,
      );
      continue;
    }
    const resolvedTarget = parseLocalModuleSpecifier(specifier, sourceDir);
    if (!resolvedTarget) continue;

    if (isForbiddenLocalPath(resolvedTarget, repoRoot, forbiddenDirs)) {
      violations.push(
        `[source] ${relSource}: relative import "${specifier}" resolves into forbidden path${viaSuffix}`,
      );
      continue;
    }

    const targetFiles = resolveLocalModuleTargets(resolvedTarget);
    for (const targetFile of targetFiles) {
      if (isForbiddenLocalPath(targetFile, repoRoot, forbiddenDirs)) {
        violations.push(
          `[source] ${relSource}: relative import "${specifier}" resolves into forbidden path${viaSuffix}`,
        );
        continue;
      }
      if (JS_TS_EXTENSIONS.has(path.extname(targetFile).toLowerCase())) {
        const relTarget = path
          .relative(repoRoot, targetFile)
          .replaceAll("\\", "/");
        checkSourceFileRecursive(
          targetFile,
          repoRoot,
          forbiddenDirs,
          visitedSources,
          violations,
          [...chain, relTarget],
        );
      }
    }
  }
}

export function checkBoundaries(repoRoot) {
  const resolvedRoot = path.resolve(repoRoot);
  const forbiddenDirs = getForbiddenDirectories(resolvedRoot);
  const violations = [];
  const visitedSources = new Set();

  // 1. Guard outer root package.json workspaces and dependencies
  const outerRootManifest = path.join(resolvedRoot, "package.json");
  if (existsSync(outerRootManifest)) {
    try {
      const outerPkg = JSON.parse(readFileSync(outerRootManifest, "utf8"));
      if (Array.isArray(outerPkg.workspaces)) {
        for (const ws of outerPkg.workspaces) {
          if (typeof ws !== "string") continue;
          const normWs = ws.replaceAll("\\", "/").replace(/\/+$/, "");
          if (
            normWs === "packages" ||
            normWs === "packages/*" ||
            normWs === "packages/app-protocol" ||
            normWs === "packages/bundle" ||
            /^packages\/bundle-/.test(normWs)
          ) {
            violations.push(
              `[outer-root] package.json workspaces must not include "${ws}"`,
            );
          }
        }
      }
    } catch (err) {
      violations.push(
        `[outer-root] package.json: invalid JSON (${err instanceof Error ? err.message : String(err)})`,
      );
    }
    checkNpmManifestRecursive(
      outerRootManifest,
      resolvedRoot,
      forbiddenDirs,
      new Set(),
      visitedSources,
      violations,
      ["package.json"],
    );
  }

  // 2. Guard Rust / Cargo manifests and build inputs (root Cargo.toml, crates/**, conformance/**)
  const workspaceForbiddenKeys = new Set();
  const rootCargoPath = path.join(resolvedRoot, "Cargo.toml");
  if (existsSync(rootCargoPath)) {
    const rootCargoText = readFileSync(rootCargoPath, "utf8");
    const rootParsed = parseCargoManifest(rootCargoText, "Cargo.toml", []);
    for (const dep of rootParsed.deps) {
      if (!dep.isWorkspaceDeps) continue;
      const effective = dep.packageName ?? dep.key;
      if (
        isForbiddenCargoPackage(dep.key) ||
        isForbiddenCargoPackage(effective) ||
        (dep.path &&
          isForbiddenLocalPath(
            path.resolve(resolvedRoot, dep.path),
            resolvedRoot,
            forbiddenDirs,
          ))
      ) {
        workspaceForbiddenKeys.add(dep.key);
      }
    }
  }

  const cargoManifests = [];
  if (existsSync(rootCargoPath)) cargoManifests.push(rootCargoPath);
  for (const dirName of ["crates", "conformance"]) {
    collectFilesRecursive(
      path.join(resolvedRoot, dirName),
      (_full, name) => name === "Cargo.toml",
      cargoManifests,
    );
  }

  const cargoVisited = new Set();
  const visitedRustFiles = new Set();
  for (const manifest of cargoManifests) {
    checkCargoManifestRecursive(
      manifest,
      resolvedRoot,
      forbiddenDirs,
      workspaceForbiddenKeys,
      cargoVisited,
      visitedRustFiles,
      violations,
      [path.relative(resolvedRoot, manifest).replaceAll("\\", "/")],
    );
  }

  // 3. Guard packages/kernel-client (and packages/kernel) manifests, tsconfigs, and source imports
  const guardedNpmPackages = ["packages/kernel-client", "packages/kernel"];
  const npmVisited = new Set();

  for (const relPkgDir of guardedNpmPackages) {
    const pkgDir = path.join(resolvedRoot, relPkgDir);
    if (!existsSync(pkgDir)) continue;

    const pkgJson = path.join(pkgDir, "package.json");
    if (existsSync(pkgJson)) {
      checkNpmManifestRecursive(
        pkgJson,
        resolvedRoot,
        forbiddenDirs,
        npmVisited,
        visitedSources,
        violations,
        [path.relative(resolvedRoot, pkgJson).replaceAll("\\", "/")],
      );
    }

    const tsconfigs = collectFilesRecursive(pkgDir, (_full, name) =>
      /^tsconfig(\..+)?\.json$/i.test(name),
    );
    for (const tsconfigPath of tsconfigs) {
      checkTsConfigFile(tsconfigPath, resolvedRoot, forbiddenDirs, violations);
    }

    const sourceFiles = collectFilesRecursive(pkgDir, (full) =>
      JS_TS_EXTENSIONS.has(path.extname(full).toLowerCase()),
    );
    for (const sourcePath of sourceFiles) {
      const relSource = path
        .relative(resolvedRoot, sourcePath)
        .replaceAll("\\", "/");
      checkSourceFileRecursive(
        sourcePath,
        resolvedRoot,
        forbiddenDirs,
        visitedSources,
        violations,
        [relSource],
      );
    }
  }

  return {
    ok: violations.length === 0,
    violations,
  };
}

function main() {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const defaultRepoRoot = path.resolve(scriptDir, "..", "..");
  const repoRoot = process.argv[2]
    ? path.resolve(process.argv[2])
    : defaultRepoRoot;

  const result = checkBoundaries(repoRoot);
  if (!result.ok) {
    console.error("Boundary check FAILED:");
    for (const v of result.violations) {
      console.error(`  - ${v}`);
    }
    process.exitCode = 1;
    return;
  }
  console.log(`Boundary check passed for ${repoRoot}.`);
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main();
}
