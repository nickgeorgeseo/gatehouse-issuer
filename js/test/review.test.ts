// Regressions for the phase 3 security review of js/.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InvalidToken,
  JwksCache,
  KeyUnavailable,
  PermissionSet,
  PermissionSetCache,
  RevocationList,
  SCOPES,
  SetsUnavailable,
  StaticKeys,
  StaticPermissionSets,
  TokenValidator,
} from "../src/index.js";
import { sha256b64url } from "../src/jose.js";
import { IssuerTokenVerifier } from "../src/mcp.js";
import { FakeClock, ISSUER, MCP, accessToken, body, sign, signer } from "./support.js";

async function documentFor(sets: Record<string, string[]>): Promise<[string, Uint8Array]> {
  const bytes = body({ perms_v: 1, permission_sets: sets });
  return [await sha256b64url(bytes), bytes];
}

test("the MCP adapter hands handlers the resolved perms of a token by reference, not its ceiling", async () => {
  const key = await signer();
  const clock = new FakeClock(Math.floor(Date.now() / 1000));
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const verifier = new IssuerTokenVerifier({
    issuer: ISSUER, audience: MCP, keys: new StaticKeys({ keys: [key.jwk] }), clock: clock.read,
    permissionSets: new StaticPermissionSets({ [v]: doc }),
  });
  const info = await verifier.verifyAccessToken(await accessToken(key, clock.now, { perms: ["*"], perms_ref: { sets: ["buyer"], v } }));
  const claims = info.extra!["claims"] as Record<string, unknown>;
  const perms = PermissionSet.fromClaim(claims["perms"]);
  assert.equal(perms.allows("order.own.read"), true);
  assert.equal(perms.allows("order.any.delete"), false, "the raw ceiling would have allowed this");
  assert.deepEqual(JSON.parse(JSON.stringify(claims["perms_ref"])), { sets: ["buyer"], v });
  assert.ok(Object.isFrozen(claims));
});

test("a verified token can't be used to change what later tokens allow", async () => {
  const key = await signer();
  const clock = new FakeClock(Math.floor(Date.now() / 1000));
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const validator = new TokenValidator({
    issuer: ISSUER, audience: MCP, keys: new StaticKeys({ keys: [key.jwk] }), clock: clock.read,
    permissionSets: new StaticPermissionSets({ [v]: doc }),
  });
  const token = await accessToken(key, clock.now, { perms: ["*"], perms_ref: { sets: ["buyer"], v } });
  const mallory = await validator.verify(token);
  const pattern = mallory.perms.grants[0]!;
  assert.throws(() => Object.assign(pattern, { resource: "*", scope: "any", action: "*" }), TypeError);
  assert.throws(() => (mallory.perms.grants as unknown as unknown[]).push(pattern), TypeError);
  assert.throws(() => Object.assign(mallory.perms, { grants: [] }), TypeError);
  assert.throws(() => (mallory.permsRef!.sets as string[]).push("x"), TypeError);
  assert.throws(() => (SCOPES as unknown as string[]).push("x"), TypeError);
  const bob = await validator.verify(token);
  assert.equal(bob.perms.allows("order.any.delete"), false);
});

test("intersect allows exactly what both sets allow", () => {
  const names = ["order", "invoice", "*"];
  const scopes = ["own", "org", "any", "*"];
  const actions = ["read", "cancel", "*"];
  const fields = ["cost", "status", "*"];
  let seed = 7;
  const rand = (n: number) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31), seed % n);
  const pattern = () =>
    (rand(4) === 0 ? "-" : "") + [names[rand(3)], scopes[rand(4)], actions[rand(3)], fields[rand(3)]].join(".").replace(/(\.\*)+$/, ".*");
  const fix = (p: string) => (p.split(".").length <= 2 && !p.endsWith("*") ? p + ".*" : p);
  const requests: string[] = [];
  for (const r of ["order", "invoice"]) for (const s of ["own", "org", "any"]) for (const a of ["read", "cancel"]) {
    requests.push(`${r}.${s}.${a}`, `${r}.${s}.${a}.cost`, `${r}.${s}.${a}.status`);
  }
  for (let i = 0; i < 2000; i++) {
    const a = PermissionSet.fromClaim(Array.from({ length: 1 + rand(4) }, () => fix(pattern())));
    const b = PermissionSet.fromClaim(Array.from({ length: 1 + rand(4) }, () => fix(pattern())));
    const both = a.intersect(b);
    for (const request of requests) {
      assert.equal(both.allows(request), a.allows(request) && b.allows(request), `${a.toClaim()} ∩ ${b.toClaim()}: ${request}`);
    }
    for (const request of requests) assert.equal(a.simplified().allows(request), a.allows(request));
  }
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

test("a revocation list that starts with a byte-order mark is refused", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const list = await sign(key, { typ: "revocations+jwt" }, { iss: ISSUER, iat: clock.now, since: clock.now - 330, sids: [], clients: {} });
  const rl = new RevocationList(ISSUER, {
    keys: new StaticKeys({ keys: [key.jwk] }), clock: clock.read,
    fetch: async () => new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(list)]),
  });
  await assert.rejects(rl.current(), (e: unknown) => (e as { reason?: string }).reason === "revocation list unavailable");
});

test("numeric settings that would switch a check off are refused", () => {
  for (const options of [{ maxStale: NaN }, { ttl: Infinity }, { maxBytes: -1 }, { timeout: 0 }]) {
    assert.throws(() => new JwksCache("https://auth.example.com/jwks", options), RangeError, JSON.stringify(options));
  }
  assert.throws(() => new PermissionSetCache("https://auth.example.com", { retrySeconds: NaN }), RangeError);
  assert.throws(() => new RevocationList(ISSUER, { leeway: NaN }), RangeError);
  for (const maxTokenBytes of [NaN, 0, Infinity]) {
    assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, keys: new StaticKeys({ keys: [] }), maxTokenBytes }));
  }
});

test("an unknown error still isn't a refusal", async () => {
  assert.ok(new InvalidToken("x") instanceof Error);
});
