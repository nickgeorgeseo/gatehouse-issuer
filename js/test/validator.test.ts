// What the token vectors can't show: configuration, defaults, and the shape of a verified token.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ACCESS_TOKEN_TYP,
  ConfigurationError,
  InvalidToken,
  JwksCache,
  KeyUnavailable,
  PermissionSetCache,
  RevocationList,
  SCOPES,
  StaticKeys,
  StaticPermissionSets,
  TokenValidator,
  UnknownKey,
  fieldsAllowed,
  parseAuthorizationDetails,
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
  for (const leeway of [-1, 301, 1.5, true, "30"] as unknown as number[]) {
    assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys, leeway }), ConfigurationError, String(leeway));
  }
});

test("dev mode is on only for dev: true", () => {
  for (const dev of [undefined, false, "yes", 1] as unknown as boolean[]) {
    assert.equal(new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys, dev }).dev, false, String(dev));
  }
  assert.equal(new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys, dev: true }).dev, true);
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

test("an issuer is required", () => {
  for (const issuer of [undefined, "", null, 42]) {
    assert.throws(() => new TokenValidator({ issuer: issuer as string, audience: MCP, keys: noKeys }), (e: unknown) => e instanceof ConfigurationError && e.message === "an issuer URL is required");
  }
  for (const issuer of ["https://", "ftp://auth.example.com", "http://[::2]:8000"]) {
    assert.throws(() => new TokenValidator({ issuer, audience: MCP, keys: noKeys }), ConfigurationError, issuer);
  }
  new TokenValidator({ issuer: "http://127.0.0.1:8000", audience: MCP, keys: noKeys });
  new TokenValidator({ issuer: "http://[::1]:8000", audience: MCP, keys: noKeys });
});

test("the settings a validator was given are what it reports", () => {
  const v = new TokenValidator({ issuer: ISSUER, audience: [MCP, "https://other.example.com"], keys: noKeys, leeway: 0, maxTokenBytes: 100 });
  assert.equal(v.issuer, ISSUER);
  assert.deepEqual([...v.audiences], [MCP, "https://other.example.com"]);
  assert.ok(Object.isFrozen(v.audiences));
  assert.equal(v.leeway, 0);
  assert.equal(v.maxTokenBytes, 100);
  assert.equal(v.dev, false);
  assert.equal(v.keys, noKeys);
  assert.equal(v.revocations, null);
  const defaults = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys });
  assert.equal(defaults.leeway, 30);
  assert.equal(defaults.maxTokenBytes, 16 * 1024);
});

test("jwksUrl moves the key fetch, and is held to https too", () => {
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, jwksUrl: "https://keys.example.com/jwks" });
  assert.equal((v.keys as JwksCache).url, "https://keys.example.com/jwks");
  assert.throws(() => new TokenValidator({ issuer: ISSUER, audience: MCP, jwksUrl: "http://keys.example.com/jwks" }), TypeError);
});

test("an empty jwksUrl is refused, not taken for the default; left out, it is the issuer's", () => {
  for (const keys of [undefined, noKeys]) {
    assert.throws(
      () => new TokenValidator({ issuer: ISSUER, audience: MCP, jwksUrl: "", ...(keys ? { keys } : {}) }),
      (e: unknown) => e instanceof ConfigurationError && e.message === "jwksUrl is empty",
    );
  }
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, jwksUrl: undefined });
  assert.equal((v.keys as JwksCache).url, `${ISSUER}/.well-known/jwks.json`);
});

test("a key source's failures become unknown kid, or issuer keys unavailable", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const token = await accessToken(key, clock.now);
  const failing = (error: Error) => new TokenValidator({ issuer: ISSUER, audience: MCP, clock: clock.read, keys: { get: async () => { throw error; } } });
  const reason = async (v: TokenValidator) => v.verify(token).then(() => "accepted", (e: unknown) => (e as InvalidToken).reason);
  assert.equal(await reason(failing(new KeyUnavailable())), "issuer keys unavailable");
  assert.equal(await reason(failing(new UnknownKey())), "unknown kid");
  assert.equal(await reason(failing(new RangeError("a source of the deployer's own, falling over"))), "unknown kid");
});

test("a permission-set source's failure, whatever it is, is permission sets unavailable", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const [v] = await documentFor({ buyer: ["order.own.read"] });
  const token = await accessToken(key, clock.now, { perms: ["*"], perms_ref: { sets: ["buyer"], v } });
  const broken = { get: async (): Promise<never> => { throw new RangeError("fell over"); } };
  const validator = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read, permissionSets: broken });
  await assert.rejects(validator.verify(token), (e: unknown) => e instanceof InvalidToken && e.reason === "permission sets unavailable");
});

test("the token's kid is what's asked of the key source", async () => {
  const key = await signer("the-kid");
  const clock = new FakeClock();
  const asked: string[] = [];
  const keys = keysFor(key);
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, clock: clock.read, keys: { get: (kid) => (asked.push(kid), keys.get(kid)) } });
  await v.verify(await accessToken(key, clock.now));
  assert.deepEqual(asked, ["the-kid"]);
});

test("a verified token's fields", async () => {
  const key = await signer();
  const clock = new FakeClock();
  const v = new TokenValidator({ issuer: ISSUER, audience: ["https://first.example.com", MCP], keys: keysFor(key), clock: clock.read });
  const details = [{ type: "order", identifier: "4417", actions: ["read"] }];
  const t = await v.verify(await accessToken(key, clock.now, { aud: [MCP, "https://first.example.com"], scope: "a b", org: "acme", authorization_details: details }));
  assert.equal(t.issuer, ISSUER);
  assert.equal(t.subject, "alice");
  assert.equal(t.clientId, "web");
  assert.equal(t.audience, "https://first.example.com", "the first configured audience the token names");
  assert.equal(t.sessionId, "s-1");
  assert.equal(t.tokenId, "j-1");
  assert.equal(t.expiresAt, clock.now + 290);
  assert.deepEqual([...t.scopes], ["a", "b"]);
  assert.equal(t.org, "acme");
  assert.equal(t.act, null);
  assert.equal(t.agent, null);
  assert.deepEqual(JSON.parse(JSON.stringify(t.authorizationDetails)), details);
  assert.ok(Object.isFrozen(t.authorizationDetails![0]));
  assert.equal(t.permsRef, null);
  assert.equal(t.dev, false);
  assert.equal(t.perms.allows("order.own.read"), true);
  const bare = await v.verify(await accessToken(key, clock.now));
  assert.deepEqual([...bare.scopes], [], "no scope, no scopes");
  assert.equal(bare.org, null);
  assert.equal(bare.authorizationDetails, null);
});

test("anything but a string is not a token", async () => {
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: noKeys });
  for (const token of [undefined, null, 42, {}, ["a.b.c"], ""]) {
    await assert.rejects(v.verify(token), (e: unknown) => e instanceof InvalidToken && e.reason === "not a token", String(token));
  }
});

test("parseAuthorizationDetails takes the shape the issuer accepts", () => {
  assert.deepEqual(parseAuthorizationDetails([{ type: "order", identifier: null, actions: null }]), [{ type: "order" }], "null counts as absent");
  assert.deepEqual(parseAuthorizationDetails([{ type: "order", actions: ["read", "cancel"] }]), [{ type: "order", actions: ["read", "cancel"] }]);
  for (const bad of [[], {}, [{}], [{ type: "Order" }], [{ type: "order", locations: [] }], [{ type: "order", actions: [] }], [{ type: "order", identifier: "" }]]) {
    assert.throws(() => parseAuthorizationDetails(bad), TypeError, JSON.stringify(bad));
  }
  assert.equal(ACCESS_TOKEN_TYP, "at+jwt");
});

test("the package can be loaded with require(), as the README says", () => {
  // In a CommonJS process of its own (warnings off: Node 22 calls require(esm) experimental).
  const script = (file: string, name: string) =>
    `const m = require(${JSON.stringify(fileURLToPath(new URL(file, import.meta.url)))}); if (typeof m.${name} !== "function") process.exit(1);`;
  for (const [file, name] of [["../src/index.js", "TokenValidator"], ["../src/mcp.js", "IssuerTokenVerifier"]] as const) {
    execFileSync(process.execPath, ["--no-warnings", "-e", script(file, name)], { stdio: "pipe" });
  }
});
