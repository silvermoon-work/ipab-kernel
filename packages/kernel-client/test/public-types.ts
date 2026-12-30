import { KernelClient, type GcReport, type RootSnapshot, type Target } from "@ipab/kernel-client";

export async function verifyPublicTypes(client: KernelClient) {
  const root: RootSnapshot = await client.root.create({ initialCid: null, ttlMs: 1000 });
  const targets: Target[] = [{ rootId: root.rootId, path: "/" }, { cid: root.headCid, path: "/" }];
  for (const target of targets) await client.content.inspect({ target });
  const report: GcReport = await client.gc.run();
  BigInt(report.generation);
  // @ts-expect-error v1 selector was removed.
  await client.content.inspect({ target: { root: null, path: "/" } });
  // @ts-expect-error selectors cannot be combined.
  await client.downloadCar({ target: { rootId: root.rootId, cid: root.headCid, path: "/" } });
  // @ts-expect-error manual GC accepts no wire keys.
  await client.gc.run({ force: true });
  // @ts-expect-error a v2 subscription requires the roots filter.
  client.subscribeEvents({ topics: ["*"], sessions: ["*"] });
}
