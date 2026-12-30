import assert from "node:assert/strict";
import { KernelApiError, KernelClient } from "../dist/index.js";

const [endpoint, mode] = process.argv.slice(2);
const client = new KernelClient({ endpoint });
const options = { signal: AbortSignal.timeout(15_000) };
if (mode === "busy") {
  await assert.rejects(client.gc.run({}, options), (err) =>
    err instanceof KernelApiError && err.code === "gc.busy" && err.httpStatus === 409 && err.detail === null);
} else {
  assert.equal(mode, "reclaim");
  console.log(JSON.stringify(await client.gc.run({}, options)));
}
