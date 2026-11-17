// The permission-set cache (src/permsets.ts).

import assert from "node:assert/strict";
import { test } from "node:test";

import { PermissionSetCache, SetsUnavailable } from "../src/index.js";
import { FakeClock, documentFor } from "./support.js";

test("the permission-set cache fetches a version once and keeps it", async () => {
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const urls: string[] = [];
  const cache = new PermissionSetCache("https://auth.example.com", { fetch: async (url) => (urls.push(url), doc) });
  const [one, two] = await Promise.all([cache.get(v), cache.get(v)]);
  assert.equal(one, two);
  assert.ok((await cache.get(v)).get("buyer")!.allows("order.own.read"));
  assert.deepEqual(urls, [`https://auth.example.com/permission-sets/${v}`], "one fetch, even for two at once");
});

test("a document that doesn't hash to its version is refused, and retried after 5 s", async () => {
  const [v] = await documentFor({ buyer: ["order.own.read"] });
  const [, wrong] = await documentFor({ buyer: ["*"] });
  const clock = new FakeClock();
  let served = wrong;
  let calls = 0;
  const cache = new PermissionSetCache("https://auth.example.com", { clock: clock.read, fetch: async () => (calls++, served) });
  await assert.rejects(cache.get(v), SetsUnavailable);
  await assert.rejects(cache.get(v), SetsUnavailable);
  assert.equal(calls, 1);
  clock.now += 6;
  served = (await documentFor({ buyer: ["order.own.read"] }))[1];
  assert.ok((await cache.get(v)).has("buyer"));
  assert.equal(calls, 2);
});

test("the permission-set cache keeps only so many versions, and fetches over https only", async () => {
  const docs = new Map<string, Uint8Array>();
  for (let i = 0; i < 5; i++) {
    const [v, d] = await documentFor({ a: [`r${i}.own.read`] });
    docs.set(v, d);
  }
  let calls = 0;
  const cache = new PermissionSetCache("https://auth.example.com", { maxEntries: 3, fetch: async (url) => (calls++, docs.get(url.split("/").pop()!)!) });
  for (const v of docs.keys()) await cache.get(v);
  await cache.get([...docs.keys()][0]!);
  assert.equal(calls, 6, "the first was evicted and fetched again");
  assert.throws(() => new PermissionSetCache("http://auth.example.com"), TypeError);
  await assert.rejects(cache.get("not-a-version"), SetsUnavailable);
});

test("a fetcher that throws synchronously doesn't stop the permission-set cache for good", async () => {
  const [v, doc] = await documentFor({ buyer: ["*"] });
  const clock = new FakeClock();
  let throwNow = true;
  const cache = new PermissionSetCache("https://auth.example.com", {
    clock: clock.read,
    fetch: (() => {
      if (throwNow) throw new Error("down");
      return Promise.resolve(doc);
    }) as never,
  });
  await assert.rejects(cache.get(v), SetsUnavailable);
  throwNow = false;
  clock.now += 6;
  assert.ok((await cache.get(v)).has("buyer"));
});

test("the retry wait starts when a fetch fails, not when it began", async () => {
  const [v] = await documentFor({ buyer: ["*"] });
  const clock = new FakeClock();
  let calls = 0;
  const cache = new PermissionSetCache("https://auth.example.com", {
    clock: clock.read,
    fetch: async () => {
      calls++;
      clock.now += 5; // hung for its whole timeout
      throw new Error("timed out");
    },
  });
  await assert.rejects(cache.get(v), SetsUnavailable);
  await assert.rejects(cache.get(v), SetsUnavailable);
  assert.equal(calls, 1);
});
