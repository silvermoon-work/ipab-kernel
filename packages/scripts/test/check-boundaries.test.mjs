import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { checkBoundaries } from "../check-boundaries.mjs";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, "..", "..", "..");

function createCleanFixture() {
  const dir = mkdtempSync(path.join(os.tmpdir(), "ipab-boundary-fixture-"));
  mkdirSync(path.join(dir, "crates", "ipab-kernel"), { recursive: true });
  mkdirSync(path.join(dir, "packages", "kernel-client", "src"), {
    recursive: true,
  });
  mkdirSync(path.join(dir, "packages", "app-protocol", "src"), {
    recursive: true,
  });

  writeFileSync(
    path.join(dir, "Cargo.toml"),
    `[workspace]\nmembers = ["crates/ipab-kernel"]\n`,
  );
  writeFileSync(
    path.join(dir, "crates", "ipab-kernel", "Cargo.toml"),
    `[package]\nname = "ipab-kernel"\nversion = "0.1.0"\n`,
  );
  writeFileSync(
    path.join(dir, "package.json"),
    JSON.stringify(
      {
        name: "ipab-kernel-root",
        private: true,
        workspaces: ["packages/kernel", "packages/kernel-client"],
      },
      null,
      2,
    ),
  );
  writeFileSync(
    path.join(dir, "packages", "kernel-client", "package.json"),
    JSON.stringify(
      {
        name: "@ipab/kernel-client",
        version: "0.3.1-rc.0",
        type: "module",
      },
      null,
      2,
    ),
  );
  writeFileSync(
    path.join(dir, "packages", "kernel-client", "src", "index.ts"),
    `// Doc mention: @ipab/app-protocol and @ipab/bundle are intentionally separate.\nexport const OK = true;\n`,
  );
  writeFileSync(
    path.join(dir, "packages", "app-protocol", "package.json"),
    JSON.stringify({ name: "@ipab/app-protocol", version: "0.3.0-rc.0" }),
  );
  return dir;
}

describe("checkBoundaries", () => {
  it("passes on the real ipab-kernel repository", () => {
    const result = checkBoundaries(repoRoot);
    assert.equal(result.ok, true, result.violations.join("\n"));
  });

  it("allows doc and comment mentions without false positives", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "README.md"),
        "See @ipab/app-protocol and @ipab/bundle-core for higher layers.\n",
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, true, result.violations.join("\n"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects npm: alias dependency in kernel-client", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "package.json"),
        JSON.stringify({
          name: "@ipab/kernel-client",
          dependencies: {
            "proto-alias": "npm:@ipab/app-protocol@^0.3.0",
          },
        }),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) => v.includes("aliased dependency")),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects indirect transitive file: dependency from kernel-client to @ipab/bundle-*", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "packages", "helper"), { recursive: true });
      writeFileSync(
        path.join(dir, "packages", "helper", "package.json"),
        JSON.stringify({
          name: "local-helper",
          dependencies: {
            "@ipab/bundle-format": "^0.1.0",
          },
        }),
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "package.json"),
        JSON.stringify({
          name: "@ipab/kernel-client",
          dependencies: {
            "local-helper": "file:../helper",
          },
        }),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) => v.includes("@ipab/bundle-format")),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects relative import from kernel-client into app-protocol", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "src", "index.ts"),
        `import { MAX_FRAME_BYTES } from "../../app-protocol/src/index.js";\nexport const X = MAX_FRAME_BYTES;\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(result.violations.some((v) => v.includes("relative import")));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects Cargo package rename alias and workspace inheritance in crates/*", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "Cargo.toml"),
        `[workspace]\nmembers = ["crates/ipab-kernel"]\n[workspace.dependencies]\nbundle_alias = { package = "ipab-bundle", version = "0.1.0" }\n`,
      );
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "Cargo.toml"),
        `[package]\nname = "ipab-kernel"\nversion = "0.1.0"\n[dependencies]\nbundle_alias = { workspace = true }\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(result.violations.some((v) => v.includes("ipab-bundle")));
      assert.ok(
        result.violations.some((v) =>
          v.includes("inherits forbidden workspace dependency"),
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects outer root package.json absorbing inner workspace", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "package.json"),
        JSON.stringify({
          name: "ipab-kernel-root",
          private: true,
          workspaces: [
            "packages/kernel",
            "packages/kernel-client",
            "packages/app-protocol",
          ],
        }),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) =>
          v.includes("workspaces must not include"),
        ),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects Cargo dotted-key dependency alias (alias.package = ...)", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "Cargo.toml"),
        [
          "[package]",
          'name = "ipab-kernel"',
          'version = "0.1.0"',
          "[dependencies]",
          'alias.package = "ipab-bundle-core"',
          'alias.version = "0.1.0"',
          "",
        ].join("\n"),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some(
          (v) => v.includes("alias") && v.includes("ipab-bundle-core"),
        ),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects Rust build.rs include_str! of packages/app-protocol/package.json", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "build.rs"),
        `fn main() {\n    let _meta = include_str!("../../packages/app-protocol/package.json");\n}\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) => v.includes("include_str!")),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects Rust src include_str!(concat!(env!(CARGO_MANIFEST_DIR), ...)) and rerun-if-changed", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "crates", "ipab-kernel", "src"), {
        recursive: true,
      });
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "src", "lib.rs"),
        `pub const META: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/app-protocol/package.json"));\n`,
      );
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "build.rs"),
        `fn main() {\n    println!("cargo:rerun-if-changed=../../packages/app-protocol/package.json");\n}\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) => v.includes("include_str!")),
        result.violations.join("\n"),
      );
      assert.ok(
        result.violations.some((v) => v.includes("cargo:rerun-if-changed")),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not false-positive on Rust comments mentioning packages/app-protocol", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "crates", "ipab-kernel", "src"), {
        recursive: true,
      });
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "build.rs"),
        `// ABI compatible with ../../packages/app-protocol/package.json\n/* include_str!("../../packages/app-protocol/package.json") */\nfn main() {}\n`,
      );
      writeFileSync(
        path.join(dir, "crates", "ipab-kernel", "src", "lib.rs"),
        `/// Wire format mirrors ../../packages/app-protocol/src/frames.ts\npub fn ok() -> bool { true }\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, true, result.violations.join("\n"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects bare npm directory dependency spec pointing to app-protocol", () => {
    const dir = createCleanFixture();
    try {
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "package.json"),
        JSON.stringify({
          name: "@ipab/kernel-client",
          devDependencies: {
            protocol: "../app-protocol",
          },
        }),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some(
          (v) =>
            v.includes("local dependency") && v.includes("../app-protocol"),
        ),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects transitive bare npm directory spec via local helper package", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "packages", "helper"), { recursive: true });
      writeFileSync(
        path.join(dir, "packages", "helper", "package.json"),
        JSON.stringify({
          name: "local-helper",
          dependencies: {
            protocol: "../app-protocol",
          },
        }),
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "package.json"),
        JSON.stringify({
          name: "@ipab/kernel-client",
          devDependencies: {
            "local-helper": "../helper",
          },
        }),
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some((v) => v.includes("../app-protocol")),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects transitive relative import/re-export through shared helper into app-protocol", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "packages", "kernel-client", "test"), {
        recursive: true,
      });
      mkdirSync(path.join(dir, "shared"), { recursive: true });
      writeFileSync(
        path.join(dir, "shared", "protocol.mjs"),
        `export { default } from "../packages/app-protocol/package.json" with { type: "json" };\n`,
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "test", "leak.test.mjs"),
        `import protocolPkg from "../../../shared/protocol.mjs";\nexport const NAME = protocolPkg.name;\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some(
          (v) =>
            v.includes("shared/protocol.mjs") &&
            v.includes("reachable via") &&
            v.includes("packages/kernel-client/test/leak.test.mjs"),
        ),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles cyclic local imports without looping and still catches reachable violations", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "packages", "kernel-client", "test"), {
        recursive: true,
      });
      mkdirSync(path.join(dir, "shared"), { recursive: true });
      writeFileSync(
        path.join(dir, "shared", "a.mjs"),
        `import { B } from "./b.mjs";\nexport const A = B;\n`,
      );
      writeFileSync(
        path.join(dir, "shared", "b.mjs"),
        `import { A } from "./a.mjs";\nexport { default as pkg } from "../packages/app-protocol/package.json" with { type: "json" };\nexport const B = A;\n`,
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "test", "cycle.test.mjs"),
        `import { A } from "../../../shared/a.mjs";\nexport const VALUE = A;\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, false);
      assert.ok(
        result.violations.some(
          (v) =>
            v.includes("shared/b.mjs") &&
            v.includes("shared/a.mjs") &&
            v.includes("packages/kernel-client/test/cycle.test.mjs"),
        ),
        result.violations.join("\n"),
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("allows benign local helper imports (including cycles) and benign bare directory deps", () => {
    const dir = createCleanFixture();
    try {
      mkdirSync(path.join(dir, "packages", "kernel-client", "test"), {
        recursive: true,
      });
      mkdirSync(path.join(dir, "shared"), { recursive: true });
      mkdirSync(path.join(dir, "packages", "allowed-helper"), {
        recursive: true,
      });
      writeFileSync(
        path.join(dir, "packages", "allowed-helper", "package.json"),
        JSON.stringify({
          name: "allowed-helper",
          version: "1.0.0",
          main: "./index.mjs",
        }),
      );
      writeFileSync(
        path.join(dir, "packages", "allowed-helper", "index.mjs"),
        `export const HELPER_OK = true;\n`,
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "package.json"),
        JSON.stringify({
          name: "@ipab/kernel-client",
          type: "module",
          devDependencies: {
            "allowed-helper": "../allowed-helper",
          },
        }),
      );
      writeFileSync(
        path.join(dir, "shared", "allowed.mjs"),
        `import { UTIL } from "./allowed-util.mjs";\nexport const ALLOWED = UTIL;\n`,
      );
      writeFileSync(
        path.join(dir, "shared", "allowed-util.mjs"),
        `import { ALLOWED } from "./allowed.mjs";\nexport const UTIL = true;\nexport const REF = ALLOWED;\n`,
      );
      writeFileSync(
        path.join(dir, "packages", "kernel-client", "test", "ok.test.mjs"),
        `import { ALLOWED } from "../../../shared/allowed.mjs";\nexport const OK = ALLOWED;\n`,
      );
      const result = checkBoundaries(dir);
      assert.equal(result.ok, true, result.violations.join("\n"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
