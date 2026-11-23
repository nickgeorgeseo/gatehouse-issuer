// The permission-set cache (src/permsets.ts).

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { PERMISSION_SETS_PATH, PermissionSetCache, SetsUnavailable, StaticPermissionSets, parseDocument, parsePermsRef } from "../src/index.js";
import { sha256b64url } from "../src/jose.js";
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

test("a base URL without a trailing slash gets one, and the default fetcher reads a real server", async () => {
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const seen: string[] = [];
  const server = createServer((req, res) => {
    seen.push(`${req.url} ${req.headers["accept"]}`);
    res.end(doc);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/sets`;
    const cache = new PermissionSetCache("https://auth.example.com", { baseUrl: base });
    assert.equal(cache.baseUrl, `${base}/`);
    assert.ok((await cache.get(v)).get("buyer")!.allows("order.own.read"));
    assert.deepEqual(seen, [`/sets/${v} application/json`]);
  } finally {
    server.close();
  }
});

test("the default base URL is the issuer's /permission-sets/", () => {
  assert.equal(new PermissionSetCache("https://auth.example.com/").baseUrl, `https://auth.example.com${PERMISSION_SETS_PATH}`);
  assert.equal(PERMISSION_SETS_PATH, "/permission-sets/");
  assert.equal(new PermissionSetCache("https://auth.example.com", { baseUrl: undefined }).baseUrl, `https://auth.example.com${PERMISSION_SETS_PATH}`);
});

test("an empty baseUrl is refused, not taken for the default", () => {
  assert.throws(() => new PermissionSetCache("https://auth.example.com", { baseUrl: "" }), (e: unknown) => e instanceof TypeError && e.message === "baseUrl is empty");
});

test("the record of failures is bounded too, oldest first out", async () => {
  const versions = [(await documentFor({ a: ["x.*"] }))[0], (await documentFor({ b: ["x.*"] }))[0]];
  const clock = new FakeClock();
  let calls = 0;
  const cache = new PermissionSetCache("https://auth.example.com", {
    maxEntries: 1, clock: clock.read,
    fetch: async () => {
      calls++;
      throw new Error("down");
    },
  });
  await assert.rejects(cache.get(versions[0]!), SetsUnavailable);
  await assert.rejects(cache.get(versions[0]!), SetsUnavailable);
  assert.equal(calls, 1, "the failure is remembered");
  await assert.rejects(cache.get(versions[1]!), SetsUnavailable);
  assert.equal(calls, 2);
  await assert.rejects(cache.get(versions[0]!), SetsUnavailable);
  assert.equal(calls, 3, "the first failure was forgotten, so it's tried again at once");
});

test("a good fetch clears a version's failure", async () => {
  const [v, doc] = await documentFor({ buyer: ["*"] });
  const clock = new FakeClock();
  let down = true;
  const cache = new PermissionSetCache("https://auth.example.com", {
    clock: clock.read, retrySeconds: 0,
    fetch: async () => {
      if (down) throw new Error("down");
      return doc;
    },
  });
  await assert.rejects(cache.get(v), SetsUnavailable);
  down = false;
  assert.ok((await cache.get(v)).has("buyer"), "retrySeconds 0 retries at once");
});

test("parseDocument checks the hash first, then the shape", async () => {
  const bytes = (text: string) => new TextEncoder().encode(text);
  const check = async (text: string, message: string) => {
    const body = bytes(text);
    await assert.rejects(parseDocument(body, await sha256b64url(body)), (e: unknown) => e instanceof SetsUnavailable && e.message === message, text);
  };
  await check('{"perms_v": 1, "permission_sets": {}, "perms_v": 1}', "the document isn't strict JSON");
  await check("[]", "the document isn't strict JSON");
  await check('{"perms_v": 2, "permission_sets": {}}', "the document isn't a permission-set document");
  await check('{"perms_v": 1, "permission_sets": []}', "the document isn't a permission-set document");
  await check('{"perms_v": 1, "permission_sets": {}, "x": 1}', "the document isn't a permission-set document");
  await check('{"perms_v": 1}', "the document isn't a permission-set document");
  await check('{"perms_v": 1, "permission_sets": {"a": ["Order.*"]}}', "a set in the document doesn't parse");
  await check('{"perms_v": 1, "permission_sets": {"a": "order.*"}}', "a set in the document doesn't parse");
  await assert.rejects(parseDocument(bytes("not even json"), "A".repeat(43)), (e: unknown) => e instanceof SetsUnavailable && e.message === "the document doesn't match its version");
  const ok = bytes('{"perms_v": 1, "permission_sets": {"a": [], "b": ["order.*"]}}');
  const sets = await parseDocument(ok, await sha256b64url(ok));
  assert.deepEqual([...sets.keys()], ["a", "b"]);
  assert.equal(sets.get("a")!.size, 0);
});

test("parsePermsRef takes exactly sets and v", async () => {
  const v = (await documentFor({ a: [] }))[0];
  assert.deepEqual(parsePermsRef({ sets: ["a", "b"], v }), { sets: ["a", "b"], v });
  const sets = ["a"];
  const ref = parsePermsRef({ sets, v });
  sets.push("b");
  assert.deepEqual(ref.sets, ["a"], "a copy");
  for (const bad of [null, [], "x", { sets: ["a"] }, { v }, { sets: ["a"], v, x: 1 }, { sets: [], v }, { sets: ["a", "a"], v }, { sets: [""], v }, { sets: ["a"], v: v.slice(1) }]) {
    assert.throws(() => parsePermsRef(bad), TypeError, JSON.stringify(bad));
  }
});

test("static documents: strings or bytes, and one that doesn't check out is as if never published", async () => {
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const [w, other] = await documentFor({ seller: ["order.any.*"] });
  const sets = new StaticPermissionSets({ [v]: new TextDecoder().decode(doc), [w]: other, ["B".repeat(43)]: doc });
  assert.ok((await sets.get(v)).has("buyer"));
  assert.ok((await sets.get(w)).has("seller"));
  await assert.rejects(sets.get("B".repeat(43)), (e: unknown) => e instanceof SetsUnavailable && e.message === "no document has that version");
  await assert.rejects(new StaticPermissionSets().get(v), SetsUnavailable);
});

test("the permission-set cache passes its timeout and size cap to the fetcher: by default 5 s and 512 KiB", async () => {
  const [v, doc] = await documentFor({ buyer: ["*"] });
  const asked: unknown[][] = [];
  const fetch = async (...args: [string, number, number]) => (asked.push(args), doc);
  await new PermissionSetCache("https://auth.example.com", { fetch }).get(v);
  await new PermissionSetCache("https://auth.example.com", { fetch, timeout: 1, maxBytes: 77 }).get(v);
  assert.deepEqual(asked, [[`https://auth.example.com/permission-sets/${v}`, 5, 512 * 1024], [`https://auth.example.com/permission-sets/${v}`, 1, 77]]);
});
