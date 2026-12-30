import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as v2 from "../dist/v2.js";

const file = new URL("../../../spec/golden-vectors/kernel-abi-2.0.json", import.meta.url);
const suite = JSON.parse(readFileSync(file, "utf8"));

test("shared ABI v2 vectors", () => {
  assert.deepEqual(Object.keys(suite).sort(), ["abiVersion", "vectors"]);
  assert.equal(suite.abiVersion, "2.0.0");
  const ids = new Set();
  const kinds = new Set();
  const errors = new Set();
  const decisions = new Set();
  for (const { id, kind, input, expected, ...extra } of suite.vectors) {
    assert.deepEqual(extra, {});
    assert.ok(typeof id === "string" && id.length > 0 && !ids.has(id));
    ids.add(id);
    kinds.add(kind);
    const actual = evaluate(kind, input);
    assert.deepEqual(actual, expected, id);
    if (kind === "failure" && actual.ok) errors.add(actual.value.error.code);
    if (kind === "decision" && !actual.ok) decisions.add(actual.code);
  }
  assert.deepEqual([...kinds].sort(), ["decision", "event", "failure", "filter", "request", "route", "success"]);
  for (const code of Object.keys(v2.newErrors)) {
    assert.ok(errors.has(code) && decisions.has(code), code);
  }
  console.log(`kernel-abi-2.0.json: ${ids.size} vectors`);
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
  const { root, now } = state;
  const live = root !== null && (root.deadline === null || now < root.deadline);
  if (operation === "root.create") {
    if (live) return domainError("root.exists");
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
  if (!live) return domainError("root.notFound");
  if (operation === "root.inspect") return allow;
  if (params.instanceId !== root.instanceId) return domainError("root.instanceConflict");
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
