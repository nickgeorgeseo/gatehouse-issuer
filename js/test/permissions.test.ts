// The permission matcher beyond the shared vectors (src/permissions.ts).

import assert from "node:assert/strict";
import { test } from "node:test";

import { PermissionSet } from "../src/index.js";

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
