import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  computeExpectedPackedFiles,
  validateConsumerNodeModules,
  validateInstalledManifest,
  validatePackedFiles,
} from "../package-smoke.mjs";

const SAMPLE_SRC = ["index.ts", "frames.ts"];

describe("validatePackedFiles", () => {
  it("accepts the exact expected file and sourcemap set", () => {
    const expected = [...computeExpectedPackedFiles(SAMPLE_SRC)];
    assert.doesNotThrow(() => validatePackedFiles(expected, SAMPLE_SRC));
  });

  it("rejects a missing .d.ts.map or .js.map file", () => {
    const files = [...computeExpectedPackedFiles(SAMPLE_SRC)].filter(
      (f) => f !== "dist/index.d.ts.map",
    );
    assert.throws(
      () => validatePackedFiles(files, SAMPLE_SRC),
      /Missing packed files\/maps: dist\/index\.d\.ts\.map/,
    );
  });

  it("rejects unexpected packed files such as test files or tsconfig", () => {
    const files = [
      ...computeExpectedPackedFiles(SAMPLE_SRC),
      "test/protocol.test.ts",
    ];
    assert.throws(
      () => validatePackedFiles(files, SAMPLE_SRC),
      /Unexpected packed files: test\/protocol\.test\.ts/,
    );
  });
});

describe("validateInstalledManifest", () => {
  it("accepts zero-dependency ESM manifest", () => {
    assert.doesNotThrow(() =>
      validateInstalledManifest(
        {
          name: "@ipab/app-protocol",
          version: "0.3.0-rc.0",
          type: "module",
        },
        "@ipab/app-protocol",
        "0.3.0-rc.0",
      ),
    );
  });

  it("rejects runtime, peer, or optional dependency leakage", () => {
    assert.throws(
      () =>
        validateInstalledManifest(
          {
            name: "@ipab/app-protocol",
            version: "0.3.0-rc.0",
            type: "module",
            dependencies: { lodash: "^4.17.21" },
          },
          "@ipab/app-protocol",
          "0.3.0-rc.0",
        ),
      /Dependency leakage/,
    );
  });

  it("allows declared runtime dependencies when expectZeroDeps is false while still rejecting workspace/file leakage", () => {
    assert.doesNotThrow(() =>
      validateInstalledManifest(
        {
          name: "@ipab/bundle-builder",
          version: "0.3.0-rc.0",
          type: "module",
          dependencies: { "@ipab/bundle": "0.3.0-rc.0" },
        },
        "@ipab/bundle-builder",
        "0.3.0-rc.0",
        { expectZeroDeps: false },
      ),
    );
    assert.throws(
      () =>
        validateInstalledManifest(
          {
            name: "@ipab/bundle-builder",
            version: "0.3.0-rc.0",
            type: "module",
            dependencies: { "@ipab/bundle": "file:../bundle" },
          },
          "@ipab/bundle-builder",
          "0.3.0-rc.0",
          { expectZeroDeps: false },
        ),
      /Workspace protocol leakage/,
    );
  });

  it("rejects workspace: protocol leakage", () => {
    assert.throws(
      () =>
        validateInstalledManifest(
          {
            name: "@ipab/app-protocol",
            version: "0.3.0-rc.0",
            type: "module",
            devDependencies: { "@ipab/internal": "workspace:*" },
          },
          "@ipab/app-protocol",
          "0.3.0-rc.0",
        ),
      /Workspace protocol leakage/,
    );
  });
});

describe("validateConsumerNodeModules", () => {
  it("accepts isolated node_modules containing only @ipab/app-protocol", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "ipab-smoke-nm-"));
    try {
      mkdirSync(path.join(tmp, "@ipab", "app-protocol"), { recursive: true });
      assert.doesNotThrow(() =>
        validateConsumerNodeModules(tmp, "@ipab/app-protocol"),
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("rejects unexpected transitive packages in consumer node_modules", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "ipab-smoke-nm-"));
    try {
      mkdirSync(path.join(tmp, "@ipab", "app-protocol"), { recursive: true });
      mkdirSync(path.join(tmp, "unexpected-dep"), { recursive: true });
      assert.throws(
        () => validateConsumerNodeModules(tmp, "@ipab/app-protocol"),
        /Unexpected transitive dependencies/,
      );
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
