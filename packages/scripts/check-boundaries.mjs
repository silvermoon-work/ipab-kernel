import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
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

function parseLocalNpmSpec(spec, fromDir) {
  if (typeof spec !== "string") return null;
  if (spec.startsWith("file:")) {
    return path.resolve(fromDir, spec.slice(5));
  }
  if (spec.startsWith("link:")) {
    return path.resolve(fromDir, spec.slice(5));
  }
  return null;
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

function stripTomlComment(line) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inDouble && ch === "\\") {
      escaped = true;
      continue;
    }
    if (!inSingle && ch === '"') {
      inDouble = !inDouble;
      continue;
    }
    if (!inDouble && ch === "'") {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle && !inDouble && ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function unquoteTomlString(raw) {
  const s = raw.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return s.slice(1, -1).replaceAll('\\"', '"').replaceAll("\\\\", "\\");
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1);
  }
  return s;
}

function parseInlineTableFields(rawValue) {
  const trimmed = rawValue.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  const inner = trimmed.slice(1, -1);
  const fields = {};
  const regex =
    /([A-Za-z0-9_-]+)\s*=\s*("(?:\\.|[^"\\])*"|'[^']*'|true|false|[A-Za-z0-9_.-]+)/g;
  let match;
  while ((match = regex.exec(inner)) !== null) {
    const key = match[1];
    const val = match[2];
    if (val === "true") fields[key] = true;
    else if (val === "false") fields[key] = false;
    else fields[key] = unquoteTomlString(val);
  }
  return fields;
}

function isCargoDepSection(sectionName) {
  if (
    sectionName === "dependencies" ||
    sectionName === "dev-dependencies" ||
    sectionName === "build-dependencies" ||
    sectionName === "workspace.dependencies"
  ) {
    return {
      isDep: true,
      subKey: null,
      isWorkspaceDeps: sectionName === "workspace.dependencies",
    };
  }
  const directSub = sectionName.match(
    /^(dependencies|dev-dependencies|build-dependencies|workspace\.dependencies)\.([^.]+)$/,
  );
  if (directSub) {
    return {
      isDep: true,
      subKey: unquoteTomlString(directSub[2]),
      isWorkspaceDeps: directSub[1] === "workspace.dependencies",
    };
  }
  const targetMatch = sectionName.match(
    /^target\..+\.(dependencies|dev-dependencies|build-dependencies)(?:\.([^.]+))?$/,
  );
  if (targetMatch) {
    return {
      isDep: true,
      subKey: targetMatch[2] ? unquoteTomlString(targetMatch[2]) : null,
      isWorkspaceDeps: false,
    };
  }
  return { isDep: false, subKey: null, isWorkspaceDeps: false };
}

function parseCargoDependencies(tomlText) {
  const entries = [];
  const subTables = new Map();
  let currentSection = "";
  const lines = tomlText.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;

    if (line.startsWith("[") && line.endsWith("]") && !line.startsWith("[[")) {
      currentSection = line.slice(1, -1).trim();
      const info = isCargoDepSection(currentSection);
      if (info.isDep && info.subKey) {
        if (!subTables.has(currentSection)) {
          subTables.set(currentSection, {
            key: info.subKey,
            section: currentSection,
            isWorkspaceDeps: info.isWorkspaceDeps,
            packageName: null,
            path: null,
            workspace: false,
          });
        }
      }
      continue;
    }

    const eqIdx = line.indexOf("=");
    if (eqIdx === -1) continue;
    const key = unquoteTomlString(line.slice(0, eqIdx));
    const value = line.slice(eqIdx + 1).trim();

    const info = isCargoDepSection(currentSection);
    if (!info.isDep) continue;

    if (info.subKey) {
      const entry = subTables.get(currentSection);
      if (!entry) continue;
      if (key === "package") entry.packageName = unquoteTomlString(value);
      if (key === "path") entry.path = unquoteTomlString(value);
      if (key === "workspace") entry.workspace = value === "true";
    } else {
      const inline = parseInlineTableFields(value);
      entries.push({
        key,
        section: currentSection,
        isWorkspaceDeps: info.isWorkspaceDeps,
        packageName:
          inline && typeof inline.package === "string" ? inline.package : null,
        path: inline && typeof inline.path === "string" ? inline.path : null,
        workspace: Boolean(inline && inline.workspace === true),
      });
    }
  }

  for (const entry of subTables.values()) {
    entries.push(entry);
  }
  return entries;
}

function parseCargoPackageName(tomlText) {
  let inPackage = false;
  for (const rawLine of tomlText.split(/\r?\n/)) {
    const line = stripTomlComment(rawLine).trim();
    if (!line) continue;
    if (line.startsWith("[") && line.endsWith("]")) {
      inPackage = line.slice(1, -1).trim() === "package";
      continue;
    }
    if (inPackage) {
      const match = line.match(/^name\s*=\s*(.+)$/);
      if (match) {
        return unquoteTomlString(match[1]);
      }
    }
  }
  return null;
}

function checkCargoManifestRecursive(
  manifestPath,
  repoRoot,
  forbiddenDirs,
  workspaceForbiddenKeys,
  visited,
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
  const pkgName = parseCargoPackageName(content);
  if (pkgName && isForbiddenCargoPackage(pkgName)) {
    violations.push(
      `[cargo] ${relManifest}: forbidden crate name "${pkgName}" reachable via ${chain.join(" -> ")}`,
    );
  }

  const deps = parseCargoDependencies(content);
  const manifestDir = path.dirname(manifestPath);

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
            violations,
            [...chain, `${relManifest}(${depName})`],
          );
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

export function checkBoundaries(repoRoot) {
  const resolvedRoot = path.resolve(repoRoot);
  const forbiddenDirs = getForbiddenDirectories(resolvedRoot);
  const violations = [];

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
      violations,
      ["package.json"],
    );
  }

  // 2. Guard Rust / Cargo manifests (root Cargo.toml, crates/**, conformance/**)
  const workspaceForbiddenKeys = new Set();
  const rootCargoPath = path.join(resolvedRoot, "Cargo.toml");
  if (existsSync(rootCargoPath)) {
    const rootCargoText = readFileSync(rootCargoPath, "utf8");
    for (const dep of parseCargoDependencies(rootCargoText)) {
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
  for (const manifest of cargoManifests) {
    checkCargoManifestRecursive(
      manifest,
      resolvedRoot,
      forbiddenDirs,
      workspaceForbiddenKeys,
      cargoVisited,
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
      const content = readFileSync(sourcePath, "utf8");
      const specifiers = extractModuleSpecifiers(sourcePath, content);
      const sourceDir = path.dirname(sourcePath);

      for (const specifier of specifiers) {
        if (isForbiddenNpmPackage(specifier)) {
          violations.push(
            `[source] ${relSource}: forbidden import/require "${specifier}"`,
          );
          continue;
        }
        if (specifier.startsWith(".") || specifier.startsWith("/")) {
          const resolvedTarget = path.resolve(sourceDir, specifier);
          if (
            isForbiddenLocalPath(resolvedTarget, resolvedRoot, forbiddenDirs)
          ) {
            violations.push(
              `[source] ${relSource}: relative import "${specifier}" resolves into forbidden path`,
            );
          }
        }
      }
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
