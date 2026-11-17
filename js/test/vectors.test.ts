// Every case in spec/vectors.json (spec/permissions.md), against the port of the matcher.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { MalformedPermission, MalformedRequest, evaluate } from "../src/index.js";

interface Case {
  id: string;
  perms: unknown;
  request: string;
  expect: "allow" | "deny" | "error";
  note: string;
}

const VECTORS = JSON.parse(readFileSync(new URL("../../../spec/vectors.json", import.meta.url), "utf-8")) as { version: number; cases: Case[] };

test("the file is the version this port implements", () => {
  assert.equal(VECTORS.version, 1);
  assert.ok(VECTORS.cases.length >= 133);
});

for (const c of VECTORS.cases) {
  test(`permission vector ${c.id}`, () => {
    let got: string;
    try {
      got = evaluate(c.perms, c.request);
    } catch (error) {
      if (!(error instanceof MalformedPermission || error instanceof MalformedRequest)) throw error;
      got = "error";
    }
    assert.equal(got, c.expect, c.note);
  });
}
