// Every case in spec/token-vectors.json (spec/tokens.md), against TokenValidator.
// The Python validator runs the same file (tests/test_token_vectors.py): a case
// passing in both means the two make the same checks, with the same reasons.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { InvalidToken, RevocationList, StaticKeys, StaticPermissionSets, TokenValidator, type VerifiedToken } from "../src/index.js";

interface Settings {
  issuer: string;
  audience: string[];
  leeway: number;
  dev: boolean;
  max_token_bytes: number;
  now: number;
  revocation_list?: string | null;
  revocation_max_stale?: number;
  source_error?: "keys" | "permission_sets" | "revocation_fetch" | "revocation_keys";
}

interface Case {
  id: string;
  token: string;
  validator?: Partial<Settings>;
  expect: "accept" | "refuse";
  reason?: string;
  verified?: Record<string, unknown>;
  note: string;
}

const VECTORS = JSON.parse(readFileSync(new URL("../../../spec/token-vectors.json", import.meta.url), "utf-8")) as {
  version: number;
  jwks: unknown;
  validator: Settings;
  permission_sets: Record<string, string>;
  cases: Case[];
};

const keys = new StaticKeys(VECTORS.jwks);
const sets = new StaticPermissionSets(VECTORS.permission_sets);

/** An error none of this package's own: what a source of the deployer's own might throw (`source_error`). */
class Broken extends Error {}
const failing = {
  get: async (): Promise<never> => {
    throw new Broken("the source fell over");
  },
};

function validator(c: Case): TokenValidator {
  const s: Settings = { ...VECTORS.validator, ...(c.validator ?? {}) };
  const broken = s.source_error;
  assert.ok([undefined, "keys", "permission_sets", "revocation_fetch", "revocation_keys"].includes(broken), `${c.id}: source_error`);
  let revocations: RevocationList | undefined;
  if ("revocation_list" in s) {
    const text = s.revocation_list;
    revocations = new RevocationList(s.issuer, {
      keys: broken === "revocation_keys" ? failing : keys,
      clock: () => s.now,
      maxStale: s.revocation_max_stale ?? 30,
      fetch: async () => {
        if (broken === "revocation_fetch") throw new Broken("the fetcher fell over");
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
}

function fields(v: VerifiedToken): Record<string, unknown> {
  return {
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
    perms: [...(v.claims["perms"] as string[])],
    dev: v.dev,
  };
}

test("the file is the version this port implements, with unique ids", () => {
  assert.equal(VECTORS.version, 1);
  const ids = VECTORS.cases.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
});

for (const c of VECTORS.cases) {
  test(`token vector ${c.id}`, async () => {
    const v = validator(c);
    if (c.expect === "refuse") {
      await assert.rejects(v.verify(c.token), (error: unknown) => {
        assert.ok(error instanceof InvalidToken, `${c.id}: ${String(error)}`);
        assert.equal(error.reason, c.reason, c.note);
        return true;
      });
      return;
    }
    const verified = await v.verify(c.token);
    const got = fields(verified);
    for (const [name, expected] of Object.entries(c.verified ?? {})) {
      if (name === "requests") {
        for (const [request, outcome] of Object.entries(expected as Record<string, string>)) {
          assert.equal(verified.perms.allows(request) ? "allow" : "deny", outcome, `${request}: ${c.note}`);
        }
      } else {
        assert.deepEqual(got[name], expected, `${name}: ${c.note}`);
      }
    }
  });
}
