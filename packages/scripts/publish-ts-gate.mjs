import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const PACKAGE_TAG_MAP = Object.freeze([
  Object.freeze({
    prefix: "app-protocol-v",
    packageDir: "packages/app-protocol",
    packageName: "@ipab/app-protocol",
  }),
  Object.freeze({
    prefix: "bundle-v",
    packageDir: "packages/bundle",
    packageName: "@ipab/bundle",
  }),
  Object.freeze({
    prefix: "bundle-builder-v",
    packageDir: "packages/bundle-builder",
    packageName: "@ipab/bundle-builder",
  }),
]);

export const REQUIRED_CI_WORKFLOW = "ts-ci.yml";
export const REQUIRED_CI_JOB_NAME = "TS Workspace Check";

const STABLE_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const RC_SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)-rc\.(0|[1-9]\d*)$/;

export function resolveReleaseTag(tag) {
  if (typeof tag !== "string" || tag.length === 0) {
    throw new Error("Release tag must be a non-empty string.");
  }
  const matches = PACKAGE_TAG_MAP.filter((entry) =>
    tag.startsWith(entry.prefix),
  );
  if (matches.length !== 1) {
    throw new Error(
      `Release tag "${tag}" does not uniquely match a registered TS package prefix (${PACKAGE_TAG_MAP.map((e) => e.prefix).join(", ")}).`,
    );
  }
  const target = matches[0];
  const version = tag.slice(target.prefix.length);

  if (STABLE_SEMVER_RE.test(version)) {
    return {
      tag,
      packageDir: target.packageDir,
      packageName: target.packageName,
      version,
      distTag: "latest",
      isRc: false,
      baseVersion: version,
      rcNumber: null,
    };
  }

  const rcMatch = version.match(RC_SEMVER_RE);
  if (rcMatch) {
    return {
      tag,
      packageDir: target.packageDir,
      packageName: target.packageName,
      version,
      distTag: "rc",
      isRc: true,
      baseVersion: `${rcMatch[1]}.${rcMatch[2]}.${rcMatch[3]}`,
      rcNumber: Number(rcMatch[4]),
    };
  }

  throw new Error(
    `Version "${version}" from tag "${tag}" is not a valid canonical release version (expected x.y.z or x.y.z-rc.n).`,
  );
}

export function validateManifest(pkg, release) {
  if (!pkg || typeof pkg !== "object") {
    throw new Error("Package manifest is not a valid JSON object.");
  }
  if (pkg.private === true) {
    throw new Error(
      `Package "${pkg.name}" is marked private and cannot be published.`,
    );
  }
  if (pkg.name !== release.packageName) {
    throw new Error(
      `Manifest name "${pkg.name}" does not match expected "${release.packageName}".`,
    );
  }
  if (pkg.version !== release.version) {
    throw new Error(
      `Manifest version "${pkg.version}" does not match tag version "${release.version}".`,
    );
  }
  for (const field of [
    "dependencies",
    "peerDependencies",
    "optionalDependencies",
  ]) {
    const deps = pkg[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [depName, spec] of Object.entries(deps)) {
      if (
        typeof spec === "string" &&
        (spec.startsWith("workspace:") ||
          spec.startsWith("file:") ||
          spec.startsWith("link:"))
      ) {
        throw new Error(
          `Manifest ${field}["${depName}"] uses non-publishable specifier "${spec}".`,
        );
      }
    }
  }
}

export function validateRegistryVersions(existingVersions, release) {
  const versionSet = new Set(existingVersions);
  if (versionSet.has(release.version)) {
    throw new Error(
      `Version "${release.version}" of ${release.packageName} already exists on npm.`,
    );
  }
  if (release.isRc) {
    for (let i = 0; i < release.rcNumber; i += 1) {
      const priorRc = `${release.baseVersion}-rc.${i}`;
      if (!versionSet.has(priorRc)) {
        throw new Error(
          `RC sequence gap for ${release.packageName}@${release.version}: required prior version "${priorRc}" is not published on npm.`,
        );
      }
    }
  }
}

export async function fetchRegistryVersions(
  packageName,
  { fetchImpl = fetch, registryUrl = "https://registry.npmjs.org" } = {},
) {
  const encoded = encodeURIComponent(packageName).replaceAll("%40", "@");
  const url = `${registryUrl.replace(/\/+$/, "")}/${encoded}`;
  let response;
  try {
    response = await fetchImpl(url, {
      headers: { Accept: "application/vnd.npm.install-v1+json" },
    });
  } catch (err) {
    throw new Error(
      `Failed to query npm registry for ${packageName}: ${err instanceof Error ? err.message : String(err)}`,
      { cause: err },
    );
  }

  if (response.status === 404) {
    return [];
  }
  if (!response.ok) {
    throw new Error(
      `npm registry returned HTTP ${response.status} for ${packageName}; refusing to assume version absence.`,
    );
  }
  const data = await response.json();
  if (
    !data ||
    typeof data !== "object" ||
    !data.versions ||
    typeof data.versions !== "object"
  ) {
    throw new Error(
      `npm registry response for ${packageName} is missing a valid versions map.`,
    );
  }
  return Object.keys(data.versions);
}

export async function verifyTsCiRun({
  repository,
  commitSha,
  githubToken,
  fetchImpl = fetch,
  apiBaseUrl = "https://api.github.com",
}) {
  if (!repository || !repository.includes("/")) {
    throw new Error(`Invalid GitHub repository "${repository}".`);
  }
  if (!commitSha || !/^[0-9a-f]{40}$/i.test(commitSha)) {
    throw new Error(`Invalid commit SHA "${commitSha}".`);
  }
  const headers = {
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }

  const runsUrl = `${apiBaseUrl.replace(/\/+$/, "")}/repos/${repository}/actions/workflows/${REQUIRED_CI_WORKFLOW}/runs?event=push&branch=main&head_sha=${commitSha}&per_page=100`;
  const runsResp = await fetchImpl(runsUrl, { headers });
  if (!runsResp.ok) {
    throw new Error(
      `GitHub API returned HTTP ${runsResp.status} while querying ${REQUIRED_CI_WORKFLOW} runs for ${commitSha}.`,
    );
  }
  const runsBody = await runsResp.json();
  const runs = Array.isArray(runsBody?.workflow_runs)
    ? runsBody.workflow_runs
    : [];

  const successfulRuns = runs.filter(
    (run) =>
      run.head_sha === commitSha &&
      run.event === "push" &&
      run.head_branch === "main" &&
      run.status === "completed" &&
      run.conclusion === "success",
  );

  if (successfulRuns.length === 0) {
    throw new Error(
      `No completed successful main-push ${REQUIRED_CI_WORKFLOW} run found for exact commit ${commitSha}.`,
    );
  }

  for (const run of successfulRuns) {
    const jobsUrl = `${apiBaseUrl.replace(/\/+$/, "")}/repos/${repository}/actions/runs/${run.id}/jobs?per_page=100`;
    const jobsResp = await fetchImpl(jobsUrl, { headers });
    if (!jobsResp.ok) {
      throw new Error(
        `GitHub API returned HTTP ${jobsResp.status} while querying jobs for run ${run.id}.`,
      );
    }
    const jobsBody = await jobsResp.json();
    const jobs = Array.isArray(jobsBody?.jobs) ? jobsBody.jobs : [];
    const requiredJob = jobs.find(
      (job) =>
        job.name === REQUIRED_CI_JOB_NAME &&
        job.status === "completed" &&
        job.conclusion === "success",
    );
    if (requiredJob) {
      return {
        runId: run.id,
        runUrl: run.html_url ?? null,
        jobName: requiredJob.name,
      };
    }
  }

  throw new Error(
    `Successful ${REQUIRED_CI_WORKFLOW} runs for ${commitSha} did not contain a completed successful "${REQUIRED_CI_JOB_NAME}" job.`,
  );
}

export function verifyMainAncestry(
  repoRoot,
  commitSha,
  mainRef = "origin/main",
) {
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", commitSha, mainRef], {
      cwd: repoRoot,
      stdio: "pipe",
    });
  } catch (err) {
    throw new Error(
      `Commit ${commitSha} is not an ancestor of ${mainRef}; only commits on main may be published.`,
      { cause: err },
    );
  }
}

export function collectInternalRuntimeDependencies(pkg) {
  const internalNames = new Set(PACKAGE_TAG_MAP.map((e) => e.packageName));
  const internalDeps = [];
  for (const field of ["dependencies", "peerDependencies"]) {
    const deps = pkg?.[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [depName, spec] of Object.entries(deps)) {
      if (internalNames.has(depName)) {
        internalDeps.push({ field, name: depName, spec });
      }
    }
  }
  return internalDeps;
}

export async function verifyInternalDependenciesOnRegistry(
  pkg,
  { fetchImpl = fetch, registryUrl = "https://registry.npmjs.org" } = {},
) {
  const internalDeps = collectInternalRuntimeDependencies(pkg);
  for (const dep of internalDeps) {
    if (
      typeof dep.spec !== "string" ||
      (!STABLE_SEMVER_RE.test(dep.spec) && !RC_SEMVER_RE.test(dep.spec))
    ) {
      throw new Error(
        `Internal ${dep.field}["${dep.name}"] must pin an exact canonical version (x.y.z or x.y.z-rc.n), got "${String(dep.spec)}".`,
      );
    }
    const published = await fetchRegistryVersions(dep.name, {
      fetchImpl,
      registryUrl,
    });
    if (!published.includes(dep.spec)) {
      throw new Error(
        `Internal ${dep.field} "${dep.name}@${dep.spec}" is not yet published on npm; publish ${dep.name}@${dep.spec} first.`,
      );
    }
  }
}

export async function runPublishGate({
  repoRoot,
  tag,
  commitSha,
  repository,
  githubToken,
  mainRef = "origin/main",
  fetchImpl = fetch,
  verifyAncestry = verifyMainAncestry,
}) {
  const release = resolveReleaseTag(tag);
  const manifestPath = path.join(repoRoot, release.packageDir, "package.json");
  const pkg = JSON.parse(readFileSync(manifestPath, "utf8"));
  validateManifest(pkg, release);

  verifyAncestry(repoRoot, commitSha, mainRef);

  const ciEvidence = await verifyTsCiRun({
    repository,
    commitSha,
    githubToken,
    fetchImpl,
  });

  const existingVersions = await fetchRegistryVersions(release.packageName, {
    fetchImpl,
  });
  validateRegistryVersions(existingVersions, release);

  await verifyInternalDependenciesOnRegistry(pkg, { fetchImpl });

  return {
    ...release,
    commitSha,
    ciRunId: ciEvidence.runId,
    ciRunUrl: ciEvidence.runUrl,
  };
}

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--tag") opts.tag = argv[++i];
    else if (arg === "--sha") opts.commitSha = argv[++i];
    else if (arg === "--repo") opts.repository = argv[++i];
    else if (arg === "--main-ref") opts.mainRef = argv[++i];
    else if (arg === "--repo-root") opts.repoRoot = argv[++i];
  }
  return opts;
}

async function main() {
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const defaultRepoRoot = path.resolve(scriptDir, "..", "..");
  const args = parseCliArgs(process.argv.slice(2));

  const repoRoot = args.repoRoot
    ? path.resolve(args.repoRoot)
    : defaultRepoRoot;
  const tag = args.tag ?? process.env.RELEASE_TAG ?? "";
  const commitSha = args.commitSha ?? process.env.RELEASE_SHA ?? "";
  const repository = args.repository ?? process.env.GITHUB_REPOSITORY ?? "";
  const mainRef = args.mainRef ?? "origin/main";
  const githubToken = process.env.GITHUB_TOKEN ?? "";

  const result = await runPublishGate({
    repoRoot,
    tag,
    commitSha,
    repository,
    githubToken,
    mainRef,
  });

  const githubOutput = process.env.GITHUB_OUTPUT;
  if (githubOutput) {
    const lines = [
      `tag=${result.tag}`,
      `package_dir=${result.packageDir}`,
      `package_name=${result.packageName}`,
      `version=${result.version}`,
      `dist_tag=${result.distTag}`,
      `commit_sha=${result.commitSha}`,
      `ci_run_id=${result.ciRunId}`,
    ];
    appendFileSync(githubOutput, `${lines.join("\n")}\n`, "utf8");
  }

  console.log(JSON.stringify(result, null, 2));
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  main().catch((err) => {
    console.error(
      `TS publish gate FAILED: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exitCode = 1;
  });
}
