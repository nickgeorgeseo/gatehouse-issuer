// The runtime smoke test: the built package (dist/) on whatever runtime loads
// this module. It runs every case in spec/vectors.json and
// spec/token-vectors.json through the public API, as test/vectors.test.ts and
// test/token-vectors.test.ts do under Node, then validates one freshly signed
// token end to end, keys fetched from a JWKS by the validator's own fetcher.
//
// Web-standard APIs only (WebCrypto, fetch's Response, TextEncoder), so the
// same module runs on Node, Deno, Bun and workerd. It's handed the parsed
// vector files rather than reading them: cli.mjs imports them as JSON
// modules, and workerd.mjs inlines them for the worker.

import {
  InvalidToken,
  MalformedPermission,
  MalformedRequest,
  RevocationList,
  StaticKeys,
  StaticPermissionSets,
  TokenValidator,
  evaluate,
} from "../dist/index.js";

function equal(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => equal(x, b[i]));
  }
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  const ka = Object.keys(a);
  return ka.length === Object.keys(b).length && ka.every((k) => Object.hasOwn(b, k) && equal(a[k], b[k]));
}

const show = (value) => JSON.stringify(value);

// test/vectors.test.ts
function permissionVectors(doc, fail) {
  if (doc.version !== 1) fail("vectors.json", `version ${doc.version}, not 1`);
  for (const c of doc.cases) {
    let got;
    try {
      got = evaluate(c.perms, c.request);
    } catch (error) {
      if (!(error instanceof MalformedPermission || error instanceof MalformedRequest)) {
        fail(c.id, `threw ${error}`);
        continue;
      }
      got = "error";
    }
    if (got !== c.expect) fail(c.id, `got ${got}, want ${c.expect}: ${c.note}`);
  }
  return doc.cases.length;
}

// test/token-vectors.test.ts
async function tokenVectors(doc, fail) {
  if (doc.version !== 1) fail("token-vectors.json", `version ${doc.version}, not 1`);
  const ids = doc.cases.map((c) => c.id);
  if (new Set(ids).size !== ids.length) fail("token-vectors.json", "duplicate ids");

  const keys = new StaticKeys(doc.jwks);
  const sets = new StaticPermissionSets(doc.permission_sets);

  // An error none of the package's own: what a deployer's own source might throw (`source_error`).
  const failing = {
    get: async () => {
      throw new Error("the source fell over");
    },
  };

  // A setting this file doesn't know would be silently ignored, so it fails instead.
  const SETTINGS = new Set([...Object.keys(doc.validator), "revocation_list", "revocation_max_stale", "source_error"]);
  const BROKEN = [undefined, "keys", "permission_sets", "revocation_fetch", "revocation_keys"];

  const validator = (c) => {
    const s = { ...doc.validator, ...(c.validator ?? {}) };
    const unknown = Object.keys(s).filter((k) => !SETTINGS.has(k));
    if (unknown.length || !BROKEN.includes(s.source_error)) throw new Error(`settings smoke.mjs doesn't know: ${show(unknown)} ${show(s.source_error)}`);
    const broken = s.source_error;
    let revocations;
    if ("revocation_list" in s) {
      const text = s.revocation_list;
      revocations = new RevocationList(s.issuer, {
        keys: broken === "revocation_keys" ? failing : keys,
        clock: () => s.now,
        maxStale: s.revocation_max_stale ?? 30,
        fetch: async () => {
          if (broken === "revocation_fetch") throw new Error("the fetcher fell over");
          if (text === null || text === undefined) throw new Error("the issuer couldn't be reached");
          return new TextEncoder().encode(text);
        },
      });
    }
    return new TokenValidator({
      issuer: s.issuer,
      audience: s.audience,
      keys: broken === "keys" ? failing : keys,
      leeway: s.leeway,
      dev: s.dev,
      maxTokenBytes: s.max_token_bytes,
      clock: () => s.now,
      permissionSets: broken === "permission_sets" ? failing : sets,
      ...(revocations ? { revocations } : {}),
    });
  };

  const fields = (v) => ({
    issuer: v.issuer,
    subject: v.subject,
    client_id: v.clientId,
    audience: v.audience,
    session_id: v.sessionId,
    token_id: v.tokenId,
    expires_at: v.expiresAt,
    scopes: [...v.scopes],
    org: v.org,
    act: v.act === null ? null : { ...v.act },
    agent: v.agent,
    authorization_details: v.authorizationDetails === null ? null : v.authorizationDetails.map((d) => ({ ...d })),
    perms: [...v.claims["perms"]],
    dev: v.dev,
  });

  for (const c of doc.cases) {
    let verified;
    try {
      verified = await validator(c).verify(c.token);
    } catch (error) {
      if (!(error instanceof InvalidToken)) fail(c.id, `threw ${error}`);
      else if (c.expect !== "refuse") fail(c.id, `refused (${error.reason}), want accept: ${c.note}`);
      else if (error.reason !== c.reason) fail(c.id, `reason ${show(error.reason)}, want ${show(c.reason)}: ${c.note}`);
      continue;
    }
    if (c.expect === "refuse") {
      fail(c.id, `accepted, want refuse (${c.reason}): ${c.note}`);
      continue;
    }
    const got = fields(verified);
    for (const [name, expected] of Object.entries(c.verified ?? {})) {
      if (name === "requests") {
        for (const [request, outcome] of Object.entries(expected)) {
          const decision = verified.perms.allows(request) ? "allow" : "deny";
          if (decision !== outcome) fail(c.id, `${request}: ${decision}, want ${outcome}`);
        }
      } else if (!equal(got[name], expected)) {
        fail(c.id, `${name}: ${show(got[name])}, want ${show(expected)}`);
      }
    }
  }
  return doc.cases.length;
}

const b64url = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64json = (value) => b64url(new TextEncoder().encode(JSON.stringify(value)));

// A key made here, a token signed with it, and a validator that finds the key
// the way it would in production: the default JwksCache, fetching the
// issuer's /.well-known/jwks.json with the default fetcher. Only fetch itself
// is replaced, so nothing leaves the process.
async function endToEnd(fail) {
  const issuer = "https://auth.example.com";
  const audience = "https://mcp.example.com/mcp";
  const kid = "smoke-key";
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const jwks = { keys: [{ kty: "EC", crv: "P-256", x, y, kid, use: "sig", alg: "ES256" }] };

  const now = Math.floor(Date.now() / 1000);
  const signingInput = `${b64json({ alg: "ES256", typ: "at+jwt", kid })}.${b64json({
    iss: issuer,
    sub: "alice",
    aud: audience,
    exp: now + 300,
    iat: now,
    nbf: now,
    jti: "smoke-1",
    client_id: "web",
    sid: "s-1",
    perms: ["order.own.read", "-order.own.read.cost"],
    perms_v: 1,
  })}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(signingInput));
  const sig = b64url(new Uint8Array(signature));
  const token = `${signingInput}.${sig}`;

  const fetched = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    fetched.push(url);
    if (url !== `${issuer}/.well-known/jwks.json`) return new Response("not found", { status: 404 });
    return new Response(JSON.stringify(jwks), { headers: { "content-type": "application/json" } });
  };
  try {
    const validator = new TokenValidator({ issuer, audience });
    const verified = await validator.verify(token);
    if (verified.subject !== "alice" || verified.clientId !== "web") fail("end-to-end", `verified ${verified.subject}/${verified.clientId}`);
    if (!verified.perms.allows("order.own.read") || verified.perms.allows("order.own.read.cost")) fail("end-to-end", "wrong permissions");

    // The first character, not the last: its low bits are padding, which strict base64url refuses outright.
    const tampered = `${signingInput}.${sig[0] === "A" ? "B" : "A"}${sig.slice(1)}`;
    try {
      await validator.verify(tampered);
      fail("end-to-end", "a tampered signature was accepted");
    } catch (error) {
      if (!(error instanceof InvalidToken) || error.reason !== "bad signature") fail("end-to-end", `tampered token: ${error}`);
    }
  } catch (error) {
    fail("end-to-end", `threw ${error}`);
  } finally {
    globalThis.fetch = realFetch;
  }
  if (!equal(fetched, [`${issuer}/.well-known/jwks.json`])) fail("end-to-end", `fetched ${show(fetched)}`);
  return 1;
}

/**
 * Runs everything and resolves to a one-line summary, or rejects with every
 * failure listed.
 */
export async function smoke({ permissions, tokens }) {
  const failures = [];
  const fail = (id, message) => failures.push(`${id}: ${message}`);
  const p = permissionVectors(permissions, fail);
  const t = await tokenVectors(tokens, fail);
  await endToEnd(fail);
  const runtime = globalThis.navigator?.userAgent ?? "unknown runtime";
  if (failures.length) {
    throw new Error(`smoke on ${runtime}: ${failures.length} failed\n${failures.join("\n")}`);
  }
  return `smoke on ${runtime}: ${p} permission vectors, ${t} token vectors, end-to-end ok`;
}
