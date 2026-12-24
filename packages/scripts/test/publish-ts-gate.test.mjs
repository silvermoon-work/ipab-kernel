import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  fetchRegistryVersions,
  REQUIRED_CI_JOB_NAME,
  resolveReleaseTag,
  validateManifest,
  validateRegistryVersions,
  verifyTsCiRun,
} from "../publish-ts-gate.mjs";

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
