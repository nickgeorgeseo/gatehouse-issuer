// The JWKS cache and static keys (src/jwks.ts).

import assert from "node:assert/strict";
import { test } from "node:test";

import { JwksCache, KeyUnavailable, StaticKeys, UnknownKey } from "../src/index.js";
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
