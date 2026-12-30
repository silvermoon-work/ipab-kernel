import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import * as v2 from "../dist/v2.js";

const file = new URL("../../../spec/golden-vectors/kernel-abi-2.0.json", import.meta.url);
const bytes = readFileSync(file);
const suite = JSON.parse(bytes.toString("utf8"));

test("shared ABI v2 vectors", () => {
  assert.deepEqual(Object.keys(suite).sort(), ["abiVersion", "vectors"]);
  assert.equal(suite.abiVersion, "2.0.0");
  const ids = new Set();
  const kinds = new Map();
  const errors = new Set();
  const decisions = new Set();
  const mismatches = [];
  for (const { id, kind, input, expected, ...extra } of suite.vectors) {
    assert.deepEqual(extra, {});
    assert.ok(typeof id === "string" && id.length > 0 && !ids.has(id));
    ids.add(id);
    kinds.set(kind, (kinds.get(kind) ?? 0) + 1);
    const actual = evaluate(kind, input);
    if (!isDeepStrictEqual(actual, expected)) {
      mismatches.push(`${id}: actual ${JSON.stringify(actual)}; expected ${JSON.stringify(expected)}`);
    }
    if (kind === "failure" && actual.ok) errors.add(actual.value.error.code);
    if (kind === "decision" && !actual.ok) decisions.add(actual.code);
  }
  assert.equal(mismatches.length, 0, mismatches.join("\n"));
  const counts = Object.fromEntries(kinds);
  assert.deepEqual(counts, { decision: 27, event: 5, failure: 53, filter: 13, request: 188, route: 61, success: 117 });
  for (const code of Object.keys(v2.newErrors)) {
    assert.ok(errors.has(code) && decisions.has(code), code);
  }
  const digest = createHash("sha256").update(bytes).digest("hex");
  assert.equal(digest, "513eb9e6698a4b5b09d807f06d4f715874b155df4e11c7fb9c83a31df8c2295b");
  console.log(`kernel-abi-2.0.json: ${ids.size} vectors ${JSON.stringify(counts)} sha256=${digest}`);
});

function evaluate(kind, input) {
  const { method, target, operation, status, event, bodyText, bodyBytes, state } = input;
  const body = bodyBytes ? Uint8Array.from(bodyBytes) : bodyText;
  switch (kind) {
    case "route": return v2.route(method, target);
    case "request": return v2.request(method, target, body);
    case "success": return v2.success(operation, body);
    case "failure": return v2.failure(status, body);
    case "event": return v2.event(event, body);
    case "filter": {
      const request = v2.request("GET", target);
      if (!request.ok) return request;
      assert.equal(request.operation, "events");
      const data = v2.event(event, body);
      return data.ok ? { ok: true, deliver: v2.delivers(request.params, event, data.value) } : data;
    }
    case "decision": {
      const request = v2.request("POST", target, body);
      assert.ok(request.ok, "decision needs a legal request");
      return decide(request, state);
    }
    default: assert.fail(`unknown vector kind ${kind}`);
  }
}

test("content.list enforces the maximum response page size", () => {
  const { expected: { value: page } } = suite.vectors.find(({ id }) => id === "content.list-success-continuation");
  const entries = Array.from({ length: 1025 }, (_, i) => ({
    ...page.entries[0], name: String(i).padStart(4, "0"),
  }));
  const success = (entries) => v2.success("content.list", JSON.stringify({ ...page, entries, next: null }));
  assert.equal(success(entries.slice(0, 1024)).ok, true);
  assert.equal(success(entries).reason, "invalidEnvelope");
});

const reject = (status, code, detail = null) => ({ ok: false, status, code, detail });
const domainError = (code) => reject(v2.newErrors[code], code);

function decide({ operation, params }, state) {
  const allow = { ok: true };
  if (operation === "gc.run") {
    if (!state.enabled) return domainError("gc.disabled");
    if (state.running) return domainError("gc.busy");
    return state.physicalSuccess ? allow : reject(500, "storage.failure");
  }
  if (operation !== "root.inspect" && state.waiting >= v2.MAX_ROOT_WAITERS) return domainError("root.busy");
  if (operation === "root.create") {
    if (state.liveRoots >= v2.MAX_ROOTS) return domainError("root.limit");
    switch (state.initial) {
      case "valid": return allow;
      case "missingStart": return reject(404, "content.notFound");
      case "missingDescendant": return reject(409, "content.incomplete", { kind: "missing", cids: state.missing });
      case "notDirectory": return reject(422, "content.wrongKind");
      case "invalidLayout": return reject(422, "content.invalidGraph");
      case "invalidDigest": return reject(422, "content.digestMismatch");
      default: assert.fail(`unknown initial pre-state ${state.initial}`);
    }
  }
  const { root, now } = state;
  if (root === null || (root.deadline !== null && now >= root.deadline)) return domainError("root.notFound");
  if (operation === "root.inspect") return allow;
  switch (operation) {
    case "root.renew": return root.deadline === null ? domainError("root.immutable")
      : { ok: true, deadline: Math.max(root.deadline, now + params.ttlMs) };
    case "root.delete": return params.rootId === "main" ? domainError("root.immutable") : allow;
    case "content.commit":
      if (params.expectedHead !== null && params.expectedHead !== root.headCid) {
        return reject(409, "content.headConflict", { kind: "head", actual: root.headCid });
      }
      for (const [index, { path, expect }] of params.changes.entries()) {
        const actual = state.paths[path] ?? null;
        if ((expect.kind === "absent" && actual !== null) || (expect.kind === "equal" && actual !== expect.cid)) {
          return reject(409, "content.pathConflict", { kind: "path", index, actual });
        }
      }
      assert.equal(typeof state.nextHead, "string");
      return { ok: true, emit: state.nextHead !== root.headCid };
    default: assert.fail(`unsupported decision operation ${operation}`);
  }
}
