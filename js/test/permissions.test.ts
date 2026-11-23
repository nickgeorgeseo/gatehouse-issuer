// The permission matcher beyond the shared vectors (src/permissions.ts).

import assert from "node:assert/strict";
import { test } from "node:test";

import { MalformedPermission, MalformedRequest, PERMS_VERSION, Pattern, PermissionSet, SCOPES, type Scope, evaluate } from "../src/index.js";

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

const set = (...perms: string[]) => PermissionSet.fromClaim(perms);

test("size counts grants and denials", () => {
  assert.equal(new PermissionSet().size, 0);
  assert.equal(set("order.own.read", "-order.own.read.cost", "invoice.*").size, 3);
});

test("decideAction and decideField say which patterns decided", () => {
  const perms = set("order.own.read", "order.any.read.status", "-order.own.read.cost");
  const action = perms.decideAction("order", "own", "read");
  assert.equal(action.allowed, true);
  assert.equal(String(action.grant), "order.own.read");
  assert.equal(action.denial, null);
  assert.deepEqual(perms.decideAction("order", "org", "read"), { allowed: false, grant: null, denial: null }, "a field grant never opens an action");
  const cost = perms.decideField("order", "own", "read", "cost");
  assert.equal(cost.allowed, false);
  assert.equal(String(cost.grant), "order.own.read");
  assert.equal(String(cost.denial), "-order.own.read.cost", "a denial wins over the grant it overlaps");
  assert.equal(String(perms.decideField("order", "org", "read", "status").grant), "order.any.read.status");
});

test("a denial on one field doesn't close the action, but a denial on every field does", () => {
  assert.equal(set("order.own.read", "-order.own.read.cost").allowsAction("order", "own", "read"), true);
  assert.equal(set("order.own.read", "-order.own.read").allowsAction("order", "own", "read"), false);
});

test("allowsAction, allowsField and allows agree", () => {
  const perms = set("order.org.*", "-order.org.cancel", "-order.own.read.cost");
  for (const scope of SCOPES) {
    for (const action of ["read", "cancel"]) {
      assert.equal(perms.allowsAction("order", scope, action), perms.allows(`order.${scope}.${action}`));
      for (const field of ["cost", "status"]) {
        assert.equal(perms.allowsField("order", scope, action, field), perms.allows(`order.${scope}.${action}.${field}`));
      }
    }
  }
  assert.equal(perms.allowsAction("order", "own", "read"), true);
  assert.equal(perms.allowsField("order", "own", "read", "cost"), false);
  assert.equal(perms.allowsField("order", "org", "read", "cost"), true);
});

test("scopesFor lists the scopes an action is allowed at, narrowest first", () => {
  assert.deepEqual(set("order.org.read").scopesFor("order", "read"), ["own", "org"]);
  assert.deepEqual(set("order.*").scopesFor("order", "read"), ["own", "org", "any"]);
  assert.deepEqual(set("order.any.read", "-order.org.read").scopesFor("order", "read"), ["any"], "a denial at org reaches own too, but not a record outside the org");
  assert.deepEqual(set("order.any.read", "-order.any.read").scopesFor("order", "read"), []);
  assert.deepEqual(set("order.own.read.status").scopesFor("order", "read"), [], "a field grant isn't an action grant");
  assert.deepEqual(set("invoice.*").scopesFor("order", "read"), []);
});

test("fieldsAllowed keeps the fields allowed, in the order given", () => {
  const perms = set("order.own.read", "-order.own.read.cost", "order.any.read.status");
  assert.deepEqual(perms.fieldsAllowed("order", "own", "read", ["status", "cost", "id"]), ["status", "id"]);
  assert.deepEqual(perms.fieldsAllowed("order", "any", "read", new Set(["id", "status"])), ["status"], "any iterable");
  assert.throws(() => perms.fieldsAllowed("order", "own", "read", ["createdAt"]), MalformedRequest, "a name that can't be a field is an error here");
});

test("a request that doesn't parse is an error, never an allow, whichever method asks", () => {
  const all = set("*");
  for (const bad of [() => all.allows(42 as unknown as string), () => all.allows("order.own"), () => all.allows("order.*.read")]) {
    assert.throws(bad, MalformedRequest);
  }
  const calls: Array<() => unknown> = [
    () => all.decideAction("Order", "own", "read"),
    () => all.decideAction("order", "*" as Scope, "read"),
    () => all.decideAction("order", "own", ""),
    () => all.decideField("order", "own", "read", "cost.x"),
    () => all.allowsAction("order", "mine" as Scope, "read"),
    () => all.allowsField("order", "own", "read", "*"),
    () => all.scopesFor("order", "*"),
    () => all.scopesFor(null as unknown as string, "read"),
    () => all.fieldsAllowed("order", "any" as Scope, "read", [7 as unknown as string]),
  ];
  for (const call of calls) assert.throws(call, MalformedRequest);
});

test("a set is built from Pattern objects only", () => {
  assert.throws(() => new PermissionSet(["order.*"] as unknown as Pattern[]), TypeError);
  assert.equal(new PermissionSet([Pattern.parse("order.*"), Pattern.parse("-order.own.cancel")]).denials.length, 1);
});

test("a pattern that isn't a string, or a perms that isn't an array, doesn't parse", () => {
  for (const bad of [null, 1, ["order.*"], { a: 1 }]) assert.throws(() => Pattern.parse(bad), MalformedPermission);
  for (const bad of [null, "order.*", { 0: "order.*" }, 3]) assert.throws(() => PermissionSet.fromClaim(bad), MalformedPermission);
  assert.throws(() => PermissionSet.fromClaim(["order.*", 7]), MalformedPermission, "one bad entry rejects the whole set");
});

test("an error message shows a long pattern cut short, quoted and escaped", () => {
  const long = "x".repeat(500) + "\n";
  assert.throws(
    () => Pattern.parse(long),
    (e: unknown) => e instanceof MalformedPermission && e.message.length < 200 && e.message.startsWith(`"${"x".repeat(76)}...: `),
  );
  assert.throws(() => Pattern.parse("a\nb.*"), (e: unknown) => e instanceof MalformedPermission && !e.message.includes("\n"));
  assert.throws(() => set("order.*").allows("order.own.read\r\nforged: yes"), (e: unknown) => e instanceof MalformedRequest && !/[\r\n]/.test(e.message));
});

test("patterns parse to four segments and print in canonical form", () => {
  const cases: Array<[string, string, [string, string, string, string]]> = [
    ["*", "*.*.*", ["*", "*", "*", "*"]],
    ["order.*", "order.*.*", ["order", "*", "*", "*"]],
    ["order.own.*", "order.own.*", ["order", "own", "*", "*"]],
    ["order.own.read", "order.own.read", ["order", "own", "read", "*"]],
    ["order.own.read.*", "order.own.read", ["order", "own", "read", "*"]],
    ["-order.any.read.cost", "-order.any.read.cost", ["order", "any", "read", "cost"]],
  ];
  for (const [text, canonical, [resource, scope, action, field]] of cases) {
    const p = Pattern.parse(text);
    assert.deepEqual([p.resource, p.scope, p.action, p.field], [resource, scope, action, field], text);
    assert.equal(String(p), canonical, text);
    assert.equal(p.deny, text.startsWith("-"));
    assert.equal(p.allFields, field === "*");
    assert.ok(Object.isFrozen(p));
  }
  assert.equal(Pattern.parse("order.*.read").rank, Pattern.parse("order.any.read").rank, "* ranks as any");
});

test("toClaim is canonical, sorted and unique, and round-trips", () => {
  const perms = set("order.own.read.*", "order.own.read", "-order.own.read.cost", "invoice.*", "-order.own.read.cost");
  assert.deepEqual(perms.toClaim(), ["-order.own.read.cost", "invoice.*.*", "order.own.read"]);
  assert.deepEqual(PermissionSet.fromClaim(perms.toClaim()).toClaim(), perms.toClaim());
});

test("merge is the union, and a denial in one set overrides a grant in another", () => {
  const merged = PermissionSet.merge([set("order.own.read"), set("invoice.any.read"), set("order.any.read", "-order.any.read.cost")]);
  assert.equal(merged.allows("order.own.read"), true);
  assert.equal(merged.allows("invoice.org.read"), true);
  assert.equal(merged.allows("order.own.read.cost"), false, "the third set's denial reaches the first set's grant");
  assert.deepEqual(merged.toClaim(), ["-order.any.read.cost", "invoice.any.read", "order.any.read"], "and the result is simplified");
  assert.equal(PermissionSet.merge([]).size, 0);
});

test("simplified drops what can't change a decision", () => {
  assert.deepEqual(set("order.own.read", "order.*", "order.any.*").simplified().toClaim(), ["order.*.*"], "covered grants go");
  assert.deepEqual(set("order.own.read", "-order.*").simplified().toClaim(), [], "a grant a denial covers entirely, and then the denial nothing overlaps");
  assert.deepEqual(set("order.own.read", "-invoice.*").simplified().toClaim(), ["order.own.read"]);
  assert.deepEqual(set("order.*.read", "order.any.read").simplified().toClaim(), ["order.*.read"], "* and any rank alike; the first is kept");
});

test("evaluate decides a raw perms value as the vectors do", () => {
  assert.equal(evaluate(["order.own.*"], "order.own.read"), "allow");
  assert.equal(evaluate(["order.own.*"], "order.org.read"), "deny");
  assert.throws(() => evaluate("order.*", "order.own.read"), MalformedPermission);
  assert.throws(() => evaluate(["order.*"], "order"), MalformedRequest);
  assert.equal(PERMS_VERSION, 1);
  assert.deepEqual([...SCOPES], ["own", "org", "any"]);
});
