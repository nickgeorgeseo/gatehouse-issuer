// The JWKS cache, the permission-set cache and the default fetcher.

import assert from "node:assert/strict";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { JwksCache, KeyUnavailable, PermissionSetCache, SetsUnavailable, StaticKeys, UnknownKey, checkFetchUrl } from "../src/index.js";
import { sha256b64url } from "../src/jose.js";
import { defaultFetch } from "../src/jwks.js";
import { FakeClock, body, signer } from "./support.js";

test("fetch URLs are https, or http to a loopback host", () => {
  for (const good of ["https://auth.example.com/jwks", "http://localhost:8000/x", "http://127.0.0.1/x", "http://[::1]:9/x", "http://a.localhost/x"]) {
    assert.equal(checkFetchUrl(good), good);
  }
  for (const bad of ["http://auth.example.com/jwks", "ftp://x/y", "not a url", "http://128.0.0.1/x"]) {
    assert.throws(() => checkFetchUrl(bad), TypeError, bad);
  }
});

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

test("static keys need a key set", () => {
  assert.throws(() => new StaticKeys({ keys: "x" }), TypeError);
  assert.throws(() => new StaticKeys(null), TypeError);
});

async function documentFor(sets: Record<string, string[]>): Promise<[string, Uint8Array]> {
  const sorted = Object.fromEntries(Object.entries(sets).sort(([x], [y]) => (x < y ? -1 : 1)));
  const bytes = body({ perms_v: 1, permission_sets: sorted });
  return [await sha256b64url(bytes), bytes];
}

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

async function serve(handler: Parameters<typeof createServer>[1]): Promise<[Server, string]> {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return [server, `http://127.0.0.1:${(server.address() as AddressInfo).port}`];
}

test("the default fetcher refuses redirects, other statuses and oversized bodies", async () => {
  const [server, base] = await serve((req, res) => {
    if (req.url === "/redirect") res.writeHead(302, { Location: "/ok" }).end();
    else if (req.url === "/big") res.end("x".repeat(2000));
    else if (req.url === "/missing") res.writeHead(404).end("no");
    else res.end("ok");
  });
  try {
    assert.equal(new TextDecoder().decode(await defaultFetch(`${base}/ok`, 5, 100)), "ok");
    await assert.rejects(defaultFetch(`${base}/redirect`, 5, 100));
    await assert.rejects(defaultFetch(`${base}/missing`, 5, 100));
    await assert.rejects(defaultFetch(`${base}/big`, 5, 100));
  } finally {
    server.close();
  }
});

test("the default fetcher gives up at its deadline", async () => {
  const [server, base] = await serve((_req, res) => {
    res.write("x");
    setTimeout(() => res.end("y"), 3000);
  });
  try {
    const started = Date.now();
    await assert.rejects(defaultFetch(`${base}/slow`, 0.3, 100));
    assert.ok(Date.now() - started < 2000);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
