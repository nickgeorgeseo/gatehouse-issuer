// The MCP adapter against the SDK's real bearer-auth middleware (decisions B46, B47):
// @modelcontextprotocol/express's requireBearerAuth, and the server package's
// fetch(request) gate. A refused token must come back as 401 with a challenge.

import assert from "node:assert/strict";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { createMcpExpressApp, requireBearerAuth as expressBearerAuth } from "@modelcontextprotocol/express";
import {
  LATEST_PROTOCOL_VERSION,
  McpServer,
  OAuthError,
  OAuthErrorCode,
  WebStandardStreamableHTTPServerTransport,
  requireBearerAuth as fetchBearerAuth,
} from "@modelcontextprotocol/server";

import { ConfigurationError, PermissionSet, StaticPermissionSets, TokenValidator } from "../src/index.js";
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

test("the AuthInfo carries the token, its client, scopes, expiry, resource and claims", async () => {
  const { key, verifier, now } = await setup();
  const token = await accessToken(key, now, { scope: "orders:read orders:write" });
  const info = await verifier.verifyAccessToken(token);
  assert.equal(info.token, token);
  assert.equal(info.clientId, "web");
  assert.deepEqual(info.scopes, ["orders:read", "orders:write"]);
  assert.equal(info.expiresAt, now + 290);
  assert.ok(info.resource instanceof URL);
  assert.equal(info.resource.href, MCP);
  assert.equal(info.extra!["subject"], "alice");
  const verified = verifiedToken(info)!;
  assert.equal(info.extra!["claims"], verified.claims, "a token with inline perms hands over its own claims");
  info.scopes.push("admin");
  assert.deepEqual([...verified.scopes], ["orders:read", "orders:write"], "the scopes are a copy");
});

test("a validator can be handed in ready-made", async () => {
  const key = await signer();
  const validator = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key) });
  const verifier = new IssuerTokenVerifier({ validator });
  assert.equal(verifier.validator, validator);
  const info = await verifier.verifyAccessToken(await accessToken(key, Math.floor(Date.now() / 1000)));
  assert.equal(info.clientId, "web");
});

test("the verifier won't start without an audience, as the validator won't", () => {
  for (const audience of ["", "  ", [] as string[]]) {
    assert.throws(() => new IssuerTokenVerifier({ issuer: ISSUER, audience, keys: keysFor() }), ConfigurationError);
  }
});

test("every refusal is the SDK's invalid_token, with the validator's reason", async () => {
  const { key, verifier, now } = await setup();
  const cases: Array<[string, string]> = [
    ["not a jwt", "malformed token"],
    [await accessToken(key, now, { iss: "https://other.example.com" }), "wrong issuer"],
    [await accessToken(key, now, { dev: true }), "dev-mode token refused outside dev mode"],
  ];
  for (const [token, reason] of cases) {
    await assert.rejects(verifier.verifyAccessToken(token), (e: unknown) => {
      assert.ok(e instanceof OAuthError);
      assert.equal(e.code, OAuthErrorCode.InvalidToken);
      assert.equal(e.message, reason);
      return true;
    });
  }
});

test("an audience that isn't a URL leaves resource out, and the SDK's resource check then refuses", async () => {
  const key = await signer();
  const verifier = new IssuerTokenVerifier({ issuer: ISSUER, audience: "orders-api", keys: keysFor(key) });
  const token = await accessToken(key, Math.floor(Date.now() / 1000), { aud: "orders-api" });
  const info = await verifier.verifyAccessToken(token);
  assert.equal("resource" in info, false);
  assert.equal(verifiedToken(info)?.audience, "orders-api");
  const open = await fetchBearerAuth({ verifier })(new Request(MCP, { headers: { Authorization: `Bearer ${token}` } }));
  assert.ok(!(open instanceof Response), "with no expectedResource the gate lets it through");
  const checked = await fetchBearerAuth({ verifier, expectedResource: new URL(MCP) })(new Request(MCP, { headers: { Authorization: `Bearer ${token}` } }));
  assert.ok(checked instanceof Response);
  assert.equal(checked.status, 401);
});

test("the SDK's requiredScopes and resourceMetadataUrl work with the verifier", async () => {
  const { key, verifier, now } = await setup();
  const resourceMetadataUrl = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
  const gate = fetchBearerAuth({ verifier, expectedResource: new URL(MCP), requiredScopes: ["orders:write"], resourceMetadataUrl });
  const call = async (token: string) => gate(new Request(MCP, { headers: { Authorization: `Bearer ${token}` } }));

  const narrow = await call(await accessToken(key, now, { scope: "orders:read" }));
  assert.ok(narrow instanceof Response);
  assert.equal(narrow.status, 403);
  const challenge = narrow.headers.get("www-authenticate") ?? "";
  assert.match(challenge, /error="insufficient_scope"/);
  assert.match(challenge, /scope="orders:write"/);
  assert.ok(challenge.includes(`resource_metadata="${resourceMetadataUrl}"`));

  const wide = await call(await accessToken(key, now, { scope: "orders:read orders:write" }));
  assert.ok(!(wide instanceof Response));
  assert.equal(wide.resourceMetadataUrl, resourceMetadataUrl);

  const expired = await call(await accessToken(key, now, { scope: "orders:write", iat: now - 400, nbf: now - 400, exp: now - 100 }));
  assert.ok(expired instanceof Response);
  assert.equal(expired.status, 401);
  const refused = expired.headers.get("www-authenticate") ?? "";
  assert.ok(refused.includes('error_description="expired"'), refused);
  assert.ok(refused.includes(`resource_metadata="${resourceMetadataUrl}"`), "so the client can find the issuer");
});

test("a validator that breaks becomes the SDK's 500, not a 401", async () => {
  const verifier = new IssuerTokenVerifier({
    validator: { verify: async () => {
      throw new TypeError("boom");
    } } as never,
  });
  const answer = await fetchBearerAuth({ verifier })(new Request(MCP, { headers: { Authorization: "Bearer x" } }));
  assert.ok(answer instanceof Response);
  assert.equal(answer.status, 500);
  assert.equal(((await answer.json()) as { error: string }).error, "server_error");
});

test("verifiedToken finds nothing in an AuthInfo another verifier made", () => {
  const base = { token: "t", clientId: "c", scopes: [] };
  assert.equal(verifiedToken(undefined), null);
  assert.equal(verifiedToken(base), null);
  assert.equal(verifiedToken({ ...base, extra: {} }), null);
  assert.equal(verifiedToken({ ...base, extra: { verified: null } }), null);
  assert.equal(verifiedToken({ ...base, extra: { verified: "alice" } }), null);
});

test("a tool handler reads the verified token from ctx.http.authInfo, as the README says", async () => {
  const { key, verifier, now } = await setup();
  const gate = fetchBearerAuth({ verifier, expectedResource: new URL(MCP) });
  const handle = async (request: Request): Promise<Response> => {
    const auth = await gate(request);
    if (auth instanceof Response) return auth;
    const server = new McpServer({ name: "orders", version: "1" });
    server.registerTool("whoami", { description: "who's calling" }, async (ctx) => {
      const token = verifiedToken(ctx.http?.authInfo);
      const text = JSON.stringify({ subject: token?.subject, read: token?.perms.allows("order.own.read"), cost: token?.perms.allows("order.own.read.cost") });
      return { content: [{ type: "text", text }] };
    });
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    return transport.handleRequest(request, { authInfo: auth });
  };
  const call = (authorization: string | null) =>
    handle(new Request(MCP, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": LATEST_PROTOCOL_VERSION,
        ...(authorization ? { authorization } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "whoami", arguments: {} } }),
    }));

  const ok = await call(`Bearer ${await accessToken(key, now)}`);
  assert.equal(ok.status, 200);
  const result = (await ok.json()) as { result: { content: Array<{ text: string }> } };
  assert.deepEqual(JSON.parse(result.result.content[0]!.text), { subject: "alice", read: true, cost: false });
  assert.equal((await call(null)).status, 401);
});
