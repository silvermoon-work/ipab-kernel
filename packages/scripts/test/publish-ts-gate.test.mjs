import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import {
  collectInternalRuntimeDependencies,
  fetchRegistryVersions,
  REQUIRED_CI_JOB_NAME,
  resolveReleaseTag,
  validateManifest,
  validateRegistryVersions,
  verifyInternalDependenciesOnRegistry,
  verifyTsCiRun,
} from "../publish-ts-gate.mjs";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..", "..", "..");
const publishWorkflowPath = path.join(
  repoRoot,
  ".github",
  "workflows",
  "publish-npm.yaml",
);
const legacyTsPublishWorkflowPath = path.join(
  repoRoot,
  ".github",
  "workflows",
  "publish-ts.yaml",
);

const SAMPLE_SHA = "1529125abcdef0123456789abcdef0123456789a";

describe("resolveReleaseTag", () => {
  it("maps stable app-protocol-vX.Y.Z to latest", () => {
    const res = resolveReleaseTag("app-protocol-v0.3.0");
    assert.equal(res.packageName, "@ipab/app-protocol");
    assert.equal(res.packageDir, "packages/app-protocol");
    assert.equal(res.version, "0.3.0");
    assert.equal(res.distTag, "latest");
    assert.equal(res.isRc, false);
  });

  it("maps app-protocol-vX.Y.Z-rc.N to rc", () => {
    const res = resolveReleaseTag("app-protocol-v0.3.0-rc.1");
    assert.equal(res.version, "0.3.0-rc.1");
    assert.equal(res.distTag, "rc");
    assert.equal(res.isRc, true);
    assert.equal(res.baseVersion, "0.3.0");
    assert.equal(res.rcNumber, 1);
  });

  it("maps bundle-v and bundle-builder-v tags uniquely without prefix collision", () => {
    const bundleRc = resolveReleaseTag("bundle-v0.3.0-rc.0");
    assert.equal(bundleRc.packageName, "@ipab/bundle");
    assert.equal(bundleRc.packageDir, "packages/bundle");
    assert.equal(bundleRc.version, "0.3.0-rc.0");
    assert.equal(bundleRc.distTag, "rc");

    const builderRc = resolveReleaseTag("bundle-builder-v0.3.0-rc.0");
    assert.equal(builderRc.packageName, "@ipab/bundle-builder");
    assert.equal(builderRc.packageDir, "packages/bundle-builder");
    assert.equal(builderRc.version, "0.3.0-rc.0");
    assert.equal(builderRc.distTag, "rc");

    const builderStable = resolveReleaseTag("bundle-builder-v0.3.0");
    assert.equal(builderStable.distTag, "latest");
    assert.equal(builderStable.isRc, false);
  });

  it("rejects unknown prefixes and non-canonical semver", () => {
    assert.throws(() => resolveReleaseTag("v0.3.0"));
    assert.throws(() => resolveReleaseTag("kernel-v0.3.0"));
    assert.throws(() => resolveReleaseTag("app-protocol-v0.3.0-alpha.0"));
    assert.throws(() => resolveReleaseTag("app-protocol-v0.3.0-rc.01"));
    assert.throws(() => resolveReleaseTag("app-protocol-v01.3.0"));
  });
});

describe("validateManifest", () => {
  it("accepts matching non-private manifest", () => {
    const rel = resolveReleaseTag("app-protocol-v0.3.0-rc.0");
    validateManifest(
      { name: "@ipab/app-protocol", version: "0.3.0-rc.0" },
      rel,
    );
  });

  it("rejects private, mismatched version, or workspace protocol deps", () => {
    const rel = resolveReleaseTag("app-protocol-v0.3.0-rc.0");
    assert.throws(() =>
      validateManifest(
        { name: "@ipab/app-protocol", version: "0.3.0-rc.0", private: true },
        rel,
      ),
    );
    assert.throws(() =>
      validateManifest({ name: "@ipab/app-protocol", version: "0.3.1" }, rel),
    );
    assert.throws(() =>
      validateManifest(
        {
          name: "@ipab/app-protocol",
          version: "0.3.0-rc.0",
          dependencies: { "@ipab/foo": "workspace:*" },
        },
        rel,
      ),
    );
  });
});

describe("validateRegistryVersions", () => {
  it("rejects existing versions", () => {
    const rel = resolveReleaseTag("app-protocol-v0.3.0-rc.0");
    assert.throws(() => validateRegistryVersions(["0.3.0-rc.0"], rel));
  });

  it("enforces continuous sequential RC numbering from rc.0", () => {
    const rc1 = resolveReleaseTag("app-protocol-v0.3.0-rc.1");
    validateRegistryVersions(["0.3.0-rc.0"], rc1);

    const rc2 = resolveReleaseTag("app-protocol-v0.3.0-rc.2");
    assert.throws(() => validateRegistryVersions(["0.3.0-rc.0"], rc2));
    assert.throws(() => validateRegistryVersions([], rc1));
  });

  it("allows rc.0 when package is unpublished (empty versions)", () => {
    const rc0 = resolveReleaseTag("app-protocol-v0.3.0-rc.0");
    validateRegistryVersions([], rc0);
  });
});

describe("fetchRegistryVersions", () => {
  it("fails closed on HTTP 500 instead of assuming absence", async () => {
    await assert.rejects(() =>
      fetchRegistryVersions("@ipab/app-protocol", {
        fetchImpl: async () => ({ ok: false, status: 500 }),
      }),
    );
  });

  it("returns empty array on HTTP 404", async () => {
    const versions = await fetchRegistryVersions("@ipab/app-protocol", {
      fetchImpl: async () => ({ ok: false, status: 404 }),
    });
    assert.deepEqual(versions, []);
  });
});

describe("verifyTsCiRun", () => {
  it("passes when exact-SHA main-push ts-ci.yml run and required job succeeded", async () => {
    const calls = [];
    const fetchImpl = async (url) => {
      calls.push(url);
      if (url.includes("/runs?")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            workflow_runs: [
              {
                id: 9001,
                head_sha: SAMPLE_SHA,
                event: "push",
                head_branch: "main",
                status: "completed",
                conclusion: "success",
                html_url:
                  "https://github.com/silvermoon-work/ipab-kernel/actions/runs/9001",
              },
            ],
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          jobs: [
            {
              name: REQUIRED_CI_JOB_NAME,
              status: "completed",
              conclusion: "success",
            },
          ],
        }),
      };
    };

    const res = await verifyTsCiRun({
      repository: "silvermoon-work/ipab-kernel",
      commitSha: SAMPLE_SHA,
      githubToken: "test-token",
      fetchImpl,
    });
    assert.equal(res.runId, 9001);
    assert.equal(calls.length, 2);
  });

  it("fails closed when required job did not succeed", async () => {
    const fetchImpl = async (url) => {
      if (url.includes("/runs?")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            workflow_runs: [
              {
                id: 9002,
                head_sha: SAMPLE_SHA,
                event: "push",
                head_branch: "main",
                status: "completed",
                conclusion: "success",
              },
            ],
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          jobs: [
            {
              name: REQUIRED_CI_JOB_NAME,
              status: "completed",
              conclusion: "failure",
            },
          ],
        }),
      };
    };

    await assert.rejects(() =>
      verifyTsCiRun({
        repository: "silvermoon-work/ipab-kernel",
        commitSha: SAMPLE_SHA,
        githubToken: "test-token",
        fetchImpl,
      }),
    );
  });
});

describe("verifyInternalDependenciesOnRegistry", () => {
  it("detects internal @ipab/* runtime/peer dependencies", () => {
    const deps = collectInternalRuntimeDependencies({
      dependencies: {
        "@ipab/bundle": "0.3.0-rc.0",
        multiformats: "14.0.5",
      },
    });
    assert.deepEqual(deps, [
      { field: "dependencies", name: "@ipab/bundle", spec: "0.3.0-rc.0" },
    ]);
  });

  it("passes when internal dependency version is published on npm", async () => {
    await verifyInternalDependenciesOnRegistry(
      { dependencies: { "@ipab/bundle": "0.3.0-rc.0" } },
      {
        fetchImpl: async () => ({
          ok: true,
          status: 200,
          json: async () => ({ versions: { "0.3.0-rc.0": {} } }),
        }),
      },
    );
  });

  it("fails closed when internal dependency version is missing or registry errors", async () => {
    await assert.rejects(
      () =>
        verifyInternalDependenciesOnRegistry(
          { dependencies: { "@ipab/bundle": "0.3.0-rc.0" } },
          {
            fetchImpl: async () => ({
              ok: true,
              status: 200,
              json: async () => ({ versions: { "0.1.0-rc.9": {} } }),
            }),
          },
        ),
      /not yet published on npm/,
    );

    await assert.rejects(
      () =>
        verifyInternalDependenciesOnRegistry(
          { dependencies: { "@ipab/bundle": "^0.3.0-rc.0" } },
          { fetchImpl: async () => ({ ok: true, status: 200 }) },
        ),
      /must pin an exact canonical version/,
    );

    await assert.rejects(
      () =>
        verifyInternalDependenciesOnRegistry(
          { dependencies: { "@ipab/bundle": "0.3.0-rc.0" } },
          { fetchImpl: async () => ({ ok: false, status: 503 }) },
        ),
      /HTTP 503/,
    );
  });
});

describe("publish-npm.yaml TS release workflow invariants", () => {
  const workflowText = readFileSync(publishWorkflowPath, "utf8").replaceAll(
    "\r\n",
    "\n",
  );
  const publishJobStart = workflowText.indexOf("\n  ts-publish:\n");
  const publishJobText =
    publishJobStart === -1 ? "" : workflowText.slice(publishJobStart);

  it("removes legacy publish-ts.yaml in favor of unified publish-npm.yaml", () => {
    assert.equal(
      existsSync(legacyTsPublishWorkflowPath),
      false,
      "legacy .github/workflows/publish-ts.yaml must not exist",
    );
  });

  it("configures tokenless setup-node in ts-publish job without registry-url auth placeholder", () => {
    assert.ok(publishJobText.length > 0, "ts-publish job must exist");
    assert.ok(
      publishJobText.includes("uses: actions/setup-node@v4"),
      "ts-publish job must use actions/setup-node@v4",
    );
    assert.equal(
      /^\s*registry-url\s*:/m.test(publishJobText),
      false,
      "ts-publish job setup-node must not set registry-url (which exports NODE_AUTH_TOKEN placeholder)",
    );
    assert.ok(
      publishJobText.includes("--registry https://registry.npmjs.org"),
      "npm publish must pass --registry https://registry.npmjs.org explicitly",
    );
  });

  it("retains stored-token rejection and OIDC Trusted Publishing settings", () => {
    assert.ok(publishJobText.includes("Reject stored npm tokens"));
    assert.ok(publishJobText.includes("NODE_AUTH_TOKEN"));
    assert.ok(publishJobText.includes("NPM_TOKEN"));
    assert.ok(publishJobText.includes("id-token: write"));
    assert.ok(publishJobText.includes("environment: npm"));
    assert.ok(publishJobText.includes("--provenance"));
  });

  it("keeps workflow_dispatch strictly dry-run-only (cannot enter ts-publish job)", () => {
    assert.ok(workflowText.includes("workflow_dispatch:"));
    assert.ok(
      publishJobText.includes(
        "if: ${{ github.event_name == 'push' && (startsWith(github.ref, 'refs/tags/app-protocol-v') || startsWith(github.ref, 'refs/tags/bundle-v') || startsWith(github.ref, 'refs/tags/bundle-builder-v')) }}",
      ),
      "ts-publish job must only run on TS tag push, never on workflow_dispatch",
    );
  });

  it("registers bundle-v* and bundle-builder-v* tag triggers alongside app-protocol-v*", () => {
    assert.ok(workflowText.includes('- "app-protocol-v*"'));
    assert.ok(workflowText.includes('- "bundle-v*"'));
    assert.ok(workflowText.includes('- "bundle-builder-v*"'));
  });
});
