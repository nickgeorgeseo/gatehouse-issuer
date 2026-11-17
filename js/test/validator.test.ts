// What the token vectors can't show: configuration, defaults, and the shape of a verified token.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ConfigurationError,
  InvalidToken,
  JwksCache,
  PermissionSetCache,
  RevocationList,
  SCOPES,
  StaticKeys,
  StaticPermissionSets,
  TokenValidator,
  fieldsAllowed,
  redact,
} from "../src/index.js";
import { FakeClock, ISSUER, MCP, accessToken, documentFor, keysFor, signer } from "./support.js";

const noKeys = new StaticKeys({ keys: [] });

test("a validator with no audience refuses to start", () => {
  for (const audience of [undefined, "", [], ["", "x"], "   "]) {
    assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: audience as string, keys: noKeys }), ConfigurationError);
  }
});

test("the issuer must be https, with http only to localhost or in dev mode", () => {
  assert.throws(() => new TokenValidator({ issuer: "http://auth.example.com", audience: MCP, keys: noKeys }), ConfigurationError);
  assert.throws(() => new TokenValidator({ issuer: "not a url", audience: MCP, keys: noKeys }), ConfigurationError);
  new TokenValidator({ issuer: "http://localhost:8000", audience: MCP, keys: noKeys });
  new TokenValidator({ issuer: "http://issuer:8000", audience: MCP, keys: noKeys, dev: true });
});

test("leeway is whole seconds, at most 300", () => {
  for (const leeway of [-1, 301, 1.5]) {
    assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys, leeway }), ConfigurationError);
  }
});

test("the default key source is the issuer's JWKS", () => {
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP });
  assert.equal((v.keys as unknown as { url: string }).url, `${ISSUER}/.well-known/jwks.json`);
});

test("a verified token is frozen, and a refusal never echoes the token", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read });
  const verified = await v.verify(await accessToken(key, clock.now, { org: "acme", act: { sub: "agent:bot" } }));
  assert.equal(verified.agent, "agent:bot");
  assert.ok(Object.isFrozen(verified) && Object.isFrozen(verified.claims) && Object.isFrozen(verified.claims["perms"]));
  assert.throws(() => {
    (verified.claims as Record<string, unknown>)["sub"] = "mallory";
  }, TypeError);
  const forged = (await accessToken(key, clock.now)).slice(0, -4) + "AAAA";
  await assert.rejects(v.verify(forged), (e: unknown) => e instanceof InvalidToken && !e.message.includes(forged));
});

test("a dev validator with an http issuer still starts; it can't fetch permission sets", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const v = new TokenValidator({ issuer: "http://issuer:8000", audience: MCP, keys: keysFor(key), clock: clock.read, dev: true });
  const token = await accessToken(key, clock.now, { iss: "http://issuer:8000", perms: ["*"], perms_ref: { sets: ["a"], v: "A".repeat(43) } });
  await assert.rejects(v.verify(token), (e: unknown) => e instanceof InvalidToken && e.reason === "permission sets unavailable");
});

test("fieldsAllowed and redact keep what the token may see of a record", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read, permissionSets: new StaticPermissionSets() });
  const token = await v.verify(await accessToken(key, clock.now, { org: "acme", perms: ["order.own.read", "-order.own.read.cost", "order.org.read.status"] }));
  const mine = { id: "4417", owner: "alice", org: "acme", status: "open", cost: 12, createdAt: "x" };
  const colleagues = { ...mine, owner: "dana" };
  assert.deepEqual(fieldsAllowed(token, "order", "read", mine, { owner: "owner", org: "org" }), ["id", "owner", "org", "status"]);
  assert.deepEqual(redact(mine, token, "order", "read", { owner: "owner" }), { id: "4417", owner: "alice", org: "acme", status: "open" });
  assert.deepEqual(redact(colleagues, token, "order", "read", { owner: (r) => r.owner, org: (r) => r.org }), { status: "open" });
  assert.deepEqual(redact(colleagues, token, "order", "read", { owner: "owner" }), {}, "without an org getter it's any");
});

test("a verified token can't be used to change what later tokens allow", async () => {
  const key = await signer();
  const clock = new FakeClock(Math.floor(Date.now() / 1000));
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const validator = new TokenValidator({
    issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read,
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

test("numeric settings that would switch a check off are refused", () => {
  for (const options of [{ maxStale: NaN }, { ttl: Infinity }, { maxBytes: -1 }, { timeout: 0 }]) {
    assert.throws(() => new JwksCache("https://auth.example.com/jwks", options), RangeError, JSON.stringify(options));
  }
  assert.throws(() => new PermissionSetCache("https://auth.example.com", { retrySeconds: NaN }), RangeError);
  assert.throws(() => new RevocationList(ISSUER, { leeway: NaN }), RangeError);
  for (const maxTokenBytes of [NaN, 0, Infinity]) {
    assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys, maxTokenBytes }));
  }
});
