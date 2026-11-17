// The MCP adapter against the SDK's real bearer-auth middleware (decisions B46, B47):
// @modelcontextprotocol/express's requireBearerAuth, and the server package's
// fetch(request) gate. A refused token must come back as 401 with a challenge.

import assert from "node:assert/strict";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { createMcpExpressApp, requireBearerAuth as expressBearerAuth } from "@modelcontextprotocol/express";
import { requireBearerAuth as fetchBearerAuth } from "@modelcontextprotocol/server";

import { PermissionSet, StaticPermissionSets } from "../src/index.js";
import { IssuerTokenVerifier, verifiedToken } from "../src/mcp.js";
import { FakeClock, ISSUER, MCP, accessToken, documentFor, keysFor, signer } from "./support.js";

async function setup() {
  const key = await signer();
  const verifier = new IssuerTokenVerifier({ issuer: ISSUER, audience: MCP, keys: keysFor(key) });
  const now = Math.floor(Date.now() / 1000);
  return { key, verifier, now };
}

test("the Express middleware lets a good token through, with the verified token attached", async () => {
  const { key, verifier, now } = await setup();
  const app = createMcpExpressApp();
  app.get("/mcp", expressBearerAuth({ verifier, expectedResource: new URL(MCP) }), (req: { auth?: Parameters<typeof verifiedToken>[0] }, res: { json(v: unknown): void }) => {
    const verified = verifiedToken(req.auth);
    res.json({ client: req.auth?.clientId, subject: verified?.subject, mayRead: verified?.perms.allows("order.own.read") });
  });
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  try {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
    const ok = await fetch(base, { headers: { Authorization: `Bearer ${await accessToken(key, now, { scope: "orders:read" })}` } });
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { client: "web", subject: "alice", mayRead: true });

    const expired = await fetch(base, { headers: { Authorization: `Bearer ${await accessToken(key, now, { iat: now - 400, nbf: now - 400, exp: now - 100 })}` } });
    assert.equal(expired.status, 401);
    assert.match(expired.headers.get("www-authenticate") ?? "", /^Bearer /);
    assert.deepEqual(await expired.json(), { error: "invalid_token", error_description: "expired" });

    const elsewhere = await fetch(base, { headers: { Authorization: `Bearer ${await accessToken(key, now, { aud: "https://api.example.com" })}` } });
    assert.equal(elsewhere.status, 401, "a token for another audience");

    const none = await fetch(base);
    assert.equal(none.status, 401);
  } finally {
    server.close();
  }
});

test("the fetch(request) gate answers a refused token with its 401 response", async () => {
  const { key, verifier, now } = await setup();
  const gate = fetchBearerAuth({ verifier, expectedResource: new URL(MCP) });
  const good = await gate(new Request(MCP, { headers: { Authorization: `Bearer ${await accessToken(key, now)}` } }));
  assert.ok(!(good instanceof Response));
  assert.equal(verifiedToken(good)?.sessionId, "s-1");
  assert.equal(good.expiresAt, now + 290);
  const forged = (await accessToken(key, now)).slice(0, -4) + "AAAA";
  const refused = await gate(new Request(MCP, { headers: { Authorization: `Bearer ${forged}` } }));
  assert.ok(refused instanceof Response);
  assert.equal(refused.status, 401);
  assert.equal(((await refused.json()) as { error: string }).error, "invalid_token");
});

test("anything but a refusal is not dressed up as one", async () => {
  const broken = new IssuerTokenVerifier({
    validator: { verify: async () => {
      throw new Error("boom");
    } } as never,
  });
  await assert.rejects(broken.verifyAccessToken("x"), /boom/);
});

test("the MCP adapter hands handlers the resolved perms of a token by reference, not its ceiling", async () => {
  const key = await signer();
  const clock = new FakeClock(Math.floor(Date.now() / 1000));
  const [v, doc] = await documentFor({ buyer: ["order.own.read"] });
  const verifier = new IssuerTokenVerifier({
    issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read,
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
