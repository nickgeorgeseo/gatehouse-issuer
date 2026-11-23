// The JWKS cache and static keys (src/jwks.ts).

import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { JwksCache, KeyUnavailable, StaticKeys, UnknownKey, parseJwks } from "../src/index.js";
import { FakeClock, body, signer } from "./support.js";

test("the JWKS cache uses fresh keys, refetches an unknown kid at most every 30 s, and survives an outage for 24 h", async () => {
  const a = await signer("a");
  const b = await signer("b");
  const clock = new FakeClock();
  let served = { keys: [a.jwk] };
  let down = false;
  let calls = 0;
  const cache = new JwksCache("https://auth.example.com/.well-known/jwks.json", {
    clock: clock.read,
    fetch: async () => {
      calls++;
      if (down) throw new Error("down");
      return body(served);
    },
  });
  await cache.get("a");
  await cache.get("a");
  assert.equal(calls, 1, "fresh: no request");
  served = { keys: [a.jwk, b.jwk] };
  await assert.rejects(cache.get("b"), UnknownKey);
  assert.equal(calls, 1, "an unknown kid refetches at most every 30 s, the first fetch included");
  clock.now += 30;
  await cache.get("b");
  assert.equal(calls, 2, "an unknown kid refetches");
  await assert.rejects(cache.get("nope"), UnknownKey);
  assert.equal(calls, 2, "but not again inside 30 s");
  clock.now += 301;
  down = true;
  await cache.get("a");
  assert.equal(calls, 3, "stale: tried, failed, and the old keys still work");
  clock.now += 86_400;
  await assert.rejects(cache.get("a"), KeyUnavailable);
});

test("a JWKS that isn't strict JSON is a failed fetch", async () => {
  const a = await signer("a");
  const cache = new JwksCache("https://auth.example.com/jwks", { fetch: async () => body(`{"keys": [${JSON.stringify(a.jwk)}], "keys": []}`) });
  await assert.rejects(cache.get("a"), KeyUnavailable);
});

test("a fetcher that throws synchronously doesn't stop the JWKS cache for good", async () => {
  const key = await signer("a");
  const clock = new FakeClock();
  let throwNow = true;
  let calls = 0;
  const cache = new JwksCache("https://auth.example.com/jwks", {
    clock: clock.read,
    fetch: (() => {
      calls++;
      if (throwNow) throw new Error("down");
      return Promise.resolve(body({ keys: [key.jwk] }));
    }) as never,
  });
  await assert.rejects(cache.get("a"), KeyUnavailable);
  throwNow = false;
  clock.now += 31;
  await cache.get("a");
  assert.equal(calls, 2, "it fetched again once allowed");
});

test("static keys need a key set", () => {
  assert.throws(() => new StaticKeys({ keys: "x" }), TypeError);
  assert.throws(() => new StaticKeys(null), TypeError);
});

test("tokens that arrive together share one fetch", async () => {
  const a = await signer("a");
  let calls = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  const cache = new JwksCache("https://auth.example.com/jwks", {
    clock: new FakeClock().read,
    fetch: async () => {
      calls++;
      await gate;
      return body({ keys: [a.jwk] });
    },
  });
  const both = Promise.all([cache.get("a"), cache.get("a"), cache.get("nope").catch((e: unknown) => e)]);
  release();
  const [one, two, unknown] = await both;
  assert.equal(one, two);
  assert.ok(unknown instanceof UnknownKey, "the one waiting on the fetch still gets its answer");
  assert.equal(calls, 1);
});

test("a fetched document that isn't a key set is a failed fetch, and the old keys stay", async () => {
  const a = await signer("a");
  const clock = new FakeClock();
  let served: unknown = { keys: [a.jwk] };
  const cache = new JwksCache("https://auth.example.com/jwks", { clock: clock.read, fetch: async () => body(served) });
  const key = await cache.get("a");
  for (const bad of [{ keys: "x" }, [], { keys: {} }, "not json"]) {
    served = bad;
    clock.now += 301;
    assert.equal(await cache.get("a"), key, JSON.stringify(bad));
  }
  const fresh = new JwksCache("https://auth.example.com/jwks", { fetch: async () => body({ keys: null }) });
  await assert.rejects(fresh.get("a"), KeyUnavailable);
});

test("parseJwks wants an object with a keys array, and skips entries that aren't keys", async () => {
  for (const bad of [null, [], { keys: "x" }, { keys: { a: 1 } }, "x"]) await assert.rejects(parseJwks(bad), TypeError, JSON.stringify(bad));
  const a = await signer("a");
  const found = await parseJwks({ keys: [null, "x", 1, [], { ...a.jwk, kid: "" }, { ...a.jwk, kid: 7 }, a.jwk] });
  assert.deepEqual([...found.keys()], ["a"]);
  assert.deepEqual([...(await parseJwks({ keys: [] })).keys()], []);
});

test("a key with use or alg set to null is left out, as Python's parse_jwks does", async () => {
  const a = await signer("a");
  const { use: _use, alg: _alg, ...bare } = a.jwk;
  assert.deepEqual([...(await parseJwks({ keys: [{ ...bare, use: null }] })).keys()], [], "use: null isn't sig");
  assert.deepEqual([...(await parseJwks({ keys: [{ ...bare, alg: null }] })).keys()], ["a"], "alg: null is no alg");
  assert.deepEqual([...(await parseJwks({ keys: [bare] })).keys()], ["a"]);
});

test("the JWKS cache fetches over https only, and refetchInterval may be zero", async () => {
  for (const url of ["http://auth.example.com/jwks", "file:///etc/jwks.json", ""]) {
    assert.throws(() => new JwksCache(url), TypeError, url);
  }
  const a = await signer("a");
  let calls = 0;
  const cache = new JwksCache("https://auth.example.com/jwks", { refetchInterval: 0, fetch: async () => (calls++, body({ keys: [a.jwk] })) });
  await assert.rejects(cache.get("b"), UnknownKey);
  await assert.rejects(cache.get("b"), UnknownKey);
  assert.equal(calls, 2, "with no interval, every unknown kid refetches");
  assert.equal(cache.url, "https://auth.example.com/jwks");
});

test("the JWKS cache's default fetcher reads a real server, asking for JSON", async () => {
  const a = await signer("a");
  const accepts: string[] = [];
  const server = createServer((req, res) => {
    accepts.push(String(req.headers["accept"]));
    res.setHeader("content-type", "application/json").end(JSON.stringify({ keys: [a.jwk] }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const cache = new JwksCache(`http://127.0.0.1:${(server.address() as AddressInfo).port}/.well-known/jwks.json`);
    await cache.get("a");
    assert.deepEqual(accepts, ["application/json"]);
  } finally {
    server.close();
  }
});

test("static keys answer UnknownKey for a kid they don't have", async () => {
  const a = await signer("a");
  const keys = new StaticKeys({ keys: [a.jwk] });
  await keys.get("a");
  await assert.rejects(keys.get("b"), UnknownKey);
  await assert.rejects(new StaticKeys({ keys: [] }).get("a"), UnknownKey);
});

test("ttl, maxStale, timeout and maxBytes are the cache's to set", async () => {
  const a = await signer("a");
  const clock = new FakeClock();
  const asked: unknown[][] = [];
  let down = false;
  const cache = new JwksCache("https://auth.example.com/jwks", {
    ttl: 10, maxStale: 20, timeout: 2, maxBytes: 999, refetchInterval: 0, clock: clock.read,
    fetch: async (...args) => {
      asked.push(args);
      if (down) throw new Error("down");
      return body({ keys: [a.jwk] });
    },
  });
  await cache.get("a");
  assert.deepEqual(asked, [["https://auth.example.com/jwks", 2, 999]]);
  clock.now += 9;
  await cache.get("a");
  assert.equal(asked.length, 1, "fresh for 10 s");
  clock.now += 1;
  down = true;
  await cache.get("a");
  assert.equal(asked.length, 2, "then refetched, and the old keys kept");
  clock.now += 10;
  await assert.rejects(cache.get("a"), KeyUnavailable, "until 20 s after the last good fetch");
});

test("the default JWKS limits: 64 KiB and 5 s", async () => {
  const a = await signer("a");
  const asked: unknown[][] = [];
  await new JwksCache("https://auth.example.com/jwks", { fetch: async (...args) => (asked.push(args), body({ keys: [a.jwk] })) }).get("a");
  assert.deepEqual(asked, [["https://auth.example.com/jwks", 5, 64 * 1024]]);
});
