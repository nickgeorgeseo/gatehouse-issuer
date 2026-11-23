// Field-level permissions on output (src/fields.ts): recordScope, fieldsAllowed and
// redact, as the Python fields_allowed and redact in gatehouse.py have them.

import assert from "node:assert/strict";
import { test } from "node:test";

import { PermissionSet, TokenValidator, type VerifiedToken, fieldsAllowed, recordScope, redact } from "../src/index.js";
import { FakeClock, ISSUER, MCP, accessToken, keysFor, signer } from "./support.js";

async function verified(overrides: Record<string, unknown>): Promise<VerifiedToken> {
  const key = await signer();
  const clock = new FakeClock();
  const v = new TokenValidator({ issuer: ISSUER, audience: MCP, keys: keysFor(key), clock: clock.read });
  return v.verify(await accessToken(key, clock.now, overrides));
}

const PERMS = ["order.own.read", "-order.own.read.cost", "order.org.read.status", "order.any.read.id"];

test("the README's example: cost was denied", async () => {
  const token = await verified({ perms: ["order.own.read", "-order.own.read.cost"] });
  const order = { id: "4417", owner: "alice", status: "open", cost: 12 };
  assert.deepEqual(redact(order, token, "order", "read", { owner: "owner" }), { id: "4417", owner: "alice", status: "open" });
});

test("recordScope is own, then org, then any", async () => {
  const token = await verified({ org: "acme", perms: PERMS });
  const options = { owner: "owner", org: "org" };
  assert.equal(recordScope(token, { owner: "alice", org: "other" }, options), "own", "own wins over org");
  assert.equal(recordScope(token, { owner: "dana", org: "acme" }, options), "org");
  assert.equal(recordScope(token, { owner: "dana", org: "other" }, options), "any");
  assert.equal(recordScope(token, { owner: "alice", org: "acme" }), "any", "with no getters every record is any");
  assert.equal(recordScope(token, { owner: "dana", org: "acme" }, { owner: "owner" }), "any", "no org getter, no org scope");
  assert.equal(recordScope(token, { who: { id: "alice" } }, { owner: (r: { who: { id: string } }) => r.who.id }), "own", "a getter function");
  assert.equal(recordScope(token, {}, options), "any", "a record missing the properties");
});

test("a token without an org never puts a record in org scope", async () => {
  const token = await verified({ perms: PERMS });
  assert.equal(token.org, null);
  assert.equal(recordScope(token, { org: null }, { org: "org" }), "any", "a null org on the record doesn't match a missing one on the token");
  assert.equal(recordScope(token, {}, { org: "org" }), "any", "nor does a missing one");
  assert.equal(recordScope(token, { org: "acme" }, { org: () => undefined }), "any");
});

test("a record that isn't an object has no fields and no owner", async () => {
  const token = await verified({ perms: ["*"] });
  for (const record of [null, undefined, 42, "alice"]) {
    assert.equal(recordScope(token, record, { owner: "owner", org: "org" }), "any", String(record));
    assert.deepEqual(fieldsAllowed(token, "order", "read", record), [], String(record));
  }
  assert.deepEqual(fieldsAllowed(token, "order", "read", 42, { fields: ["id", "status"] }), ["id", "status"], "named fields still decide");
});

test("fieldsAllowed reads the record's own keys in order, or the fields named, in their order", async () => {
  const token = await verified({ org: "acme", perms: PERMS });
  const mine = { cost: 1, status: "open", id: "1", owner: "alice" };
  assert.deepEqual(fieldsAllowed(token, "order", "read", mine, { owner: "owner" }), ["status", "id", "owner"]);
  assert.deepEqual(fieldsAllowed(token, "order", "read", mine, { owner: "owner", fields: ["owner", "cost", "id"] }), ["owner", "id"]);
  assert.deepEqual(fieldsAllowed(token, "order", "read", mine, { owner: "owner", fields: new Set(["id"]) }), ["id"], "any iterable");
  const colleagues = { ...mine, owner: "dana", org: "acme" };
  assert.deepEqual(fieldsAllowed(token, "order", "read", colleagues, { owner: "owner", org: "org" }), ["status", "id"]);
  assert.deepEqual(fieldsAllowed(token, "order", "read", colleagues), ["id"], "any scope");
  assert.deepEqual(fieldsAllowed(token, "order", "cancel", mine, { owner: "owner" }), [], "another action");
  assert.deepEqual(fieldsAllowed(token, "invoice", "read", mine, { owner: "owner" }), [], "another resource");
});

test("a field whose name can't be a permission segment is never allowed, and doesn't throw", async () => {
  const token = await verified({ perms: ["*"] });
  const record = { id: 1, createdAt: "x", "a.b": 1, "*": 1, "": 1, "naïve": 1 };
  assert.deepEqual(fieldsAllowed(token, "order", "read", record), ["id"]);
  assert.deepEqual(fieldsAllowed(token, "order", "read", record, { fields: ["id", 7 as unknown as string, "createdAt"] }), ["id"]);
  assert.deepEqual(redact(record, token, "order"), { id: 1 });
});

test("a resource or action that can't be a segment allows nothing", async () => {
  const token = await verified({ perms: ["*"] });
  assert.deepEqual(fieldsAllowed(token, "Order", "read", { id: 1 }), []);
  assert.deepEqual(redact({ id: 1 }, token, "order", "*"), {});
});

test("redact defaults to the read action and to any scope", async () => {
  const token = await verified({ perms: ["order.own.read", "order.any.read.id", "order.any.list"] });
  const mine = { id: "1", owner: "alice", status: "open" };
  assert.deepEqual(redact(mine, token, "order"), { id: "1" }, "without an owner getter the record is any");
  assert.deepEqual(redact(mine, token, "order", "read", { owner: "owner" }), mine);
  assert.deepEqual(redact(mine, token, "order", "list"), mine, "another action");
});

test("redact returns a shallow copy, leaving the record alone", async () => {
  const token = await verified({ perms: ["order.any.read", "-order.any.read.cost"] });
  const nested = { lines: [1, 2] };
  const record = { id: "1", cost: 3, detail: nested };
  const out = redact(record, token, "order");
  assert.deepEqual(out, { id: "1", detail: nested });
  assert.notEqual(out, record);
  assert.equal(out.detail, nested, "shallow");
  assert.deepEqual(Object.keys(record), ["id", "cost", "detail"], "the record keeps its fields");
});

test("a getter that throws isn't taken for a scope", async () => {
  // Python turns the getter's error into a PermissionError; here it propagates as it is. Either way, no fields.
  const token = await verified({ org: "acme", perms: ["*"] });
  const boom = () => {
    throw new RangeError("no owner");
  };
  assert.throws(() => recordScope(token, {}, { owner: boom }), RangeError);
  assert.throws(() => fieldsAllowed(token, "order", "read", { id: 1 }, { owner: boom }), RangeError);
  assert.throws(() => redact({ id: 1 }, token, "order", "read", { org: boom }), RangeError, "an org getter, when the token has an org");
  const noOrg = await verified({ perms: ["*"] });
  assert.deepEqual(redact({ id: 1 }, noOrg, "order", "read", { org: boom }), { id: 1 }, "without an org on the token, the org getter isn't called");
});

test("only a request that doesn't parse is skipped: any other error from the permission check propagates", () => {
  const perms = { allowsField: () => { throw new Error("broken"); } } as unknown as PermissionSet;
  const token = { subject: "alice", org: null, perms } as unknown as VerifiedToken;
  assert.throws(() => fieldsAllowed(token, "order", "read", { id: 1 }), /broken/);
});
