// Strict base64url and JSON (spec/tokens.md section 2). The token vectors pin
// most of this through tokens; these pin the parser directly.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  type CryptoKey,
  Malformed,
  asciiLower,
  b64urlDecode,
  b64urlEncode,
  codePoints,
  deepFreeze,
  es256Ok,
  isAscii,
  parseStrict,
  parseStrictObject,
  sha256b64url,
} from "../src/jose.js";

const parse = (text: string) => parseStrict(new TextEncoder().encode(text));

test("base64url round-trips and refuses everything else", () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  assert.deepEqual(b64urlDecode(b64urlEncode(bytes)), bytes);
  for (const bad of ["+A", "/A", "AA==", "A", "AB C", "AB\n", "AQ=", "AR"]) {
    assert.throws(() => b64urlDecode(bad), Malformed, bad);
  }
  assert.deepEqual(b64urlDecode(""), new Uint8Array());
});

test("JSON values parse as they should", () => {
  // Objects have no prototype (so __proto__ is an ordinary name): compare as JSON.
  assert.deepEqual(JSON.parse(JSON.stringify(parse(' {"a": [1, -2, 0, true, false, null, "x"], "b": {}} '))), {
    a: [1, -2, 0, true, false, null, "x"],
    b: {},
  });
  assert.equal(parse('"\\u00e9\\ud83d\\ude00\\n\\/"'), "é😀\n/");
  assert.equal(parse(String(Number.MAX_SAFE_INTEGER)), Number.MAX_SAFE_INTEGER);
  assert.equal(parse(String(-Number.MAX_SAFE_INTEGER)), -Number.MAX_SAFE_INTEGER);
});

test("anything outside strict JSON is refused", () => {
  for (const bad of [
    "1.0", "1e3", "1E3", "-", "01", "NaN", "Infinity", String(Number.MAX_SAFE_INTEGER + 1), "[1,]", "{,}", '{"a":1,}',
    "'x'", '"\\x"', '"\\u12"', '"\u0001"', '{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '"\\ud800"', '"\\udc00\\ud800"',
    "﻿{}", "{} {}", "", " ", "tru", "nul", "[1 2]", '{"a" 1}',
  ]) {
    assert.throws(() => parse(bad), Malformed, JSON.stringify(bad));
  }
});

test("a member named __proto__ is just a member, and still can't repeat", () => {
  const value = parse('{"__proto__": {"admin": true}}') as Record<string, unknown>;
  assert.deepEqual(Object.keys(value), ["__proto__"]);
  assert.equal(({} as Record<string, unknown>)["admin"], undefined, "no prototype was polluted");
  assert.throws(() => parse('{"__proto__": 1, "__proto__": 2}'), Malformed);
});

test("nesting stops at 16", () => {
  assert.doesNotThrow(() => parse("[".repeat(16) + "]".repeat(16)));
  assert.throws(() => parse("[".repeat(17) + "]".repeat(17)), Malformed);
  assert.throws(() => parse("[".repeat(5000) + "]".repeat(5000)), Malformed, "and deep input can't overflow the stack");
});

test("bytes that aren't UTF-8 are refused", () => {
  assert.throws(() => parseStrict(new Uint8Array([0x22, 0xff, 0x22])), Malformed);
  assert.throws(() => parseStrict(new Uint8Array([0x22, 0xed, 0xa0, 0x80, 0x22])), Malformed, "an encoded surrogate");
});

test("lengths are code points", () => {
  assert.equal(codePoints("😀😀"), 2);
  assert.equal("😀😀".length, 4);
});

test("an unterminated string, and objects nested too deep, are refused", () => {
  for (const bad of ['"abc', '{"a": "b', '["x', '"\\']) assert.throws(() => parse(bad), Malformed, JSON.stringify(bad));
  const objects = (n: number) => '{"a":'.repeat(n - 1) + "{}" + "}".repeat(n - 1);
  assert.doesNotThrow(() => parse(objects(16)));
  assert.throws(() => parse(objects(17)), (e: unknown) => e instanceof Malformed && e.message === "nested too deeply");
  assert.throws(() => parse("[".repeat(8) + objects(9) + "]".repeat(8)), Malformed, "arrays and objects count alike");
});

test("parseStrictObject wants an object", () => {
  const bytes = (text: string) => new TextEncoder().encode(text);
  assert.deepEqual(Object.keys(parseStrictObject(bytes('{"a": 1}'))), ["a"]);
  for (const bad of ["[]", "1", '"x"', "null"]) {
    assert.throws(() => parseStrictObject(bytes(bad)), (e: unknown) => e instanceof Malformed && e.message === "not a JSON object", bad);
  }
});

test("header values compare case-insensitively in ASCII only", () => {
  assert.equal(asciiLower("AT+JWT"), "at+jwt");
  assert.equal(asciiLower("at+jwtK"), null, "the Kelvin sign would lower-case to k");
  assert.equal(isAscii("abc\x7f"), true);
  assert.equal(isAscii("é"), false);
});

test("es256Ok is false, never a throw, for a wrong-length signature or a key that isn't ECDSA", async () => {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as { publicKey: CryptoKey; privateKey: CryptoKey };
  const input = "a.b";
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(input)));
  assert.equal(await es256Ok(pair.publicKey, input, signature), true);
  assert.equal(await es256Ok(pair.publicKey, "a.c", signature), false);
  assert.equal(await es256Ok(pair.publicKey, input, signature.subarray(0, 63)), false);
  assert.equal(await es256Ok(pair.publicKey, input, new Uint8Array([...signature, 0])), false);
  const hmac = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  assert.equal(await es256Ok(hmac as CryptoKey, input, signature), false, "WebCrypto throws for the wrong kind of key; that's a bad signature");
  assert.equal(await es256Ok(pair.privateKey, input, signature), false, "a private key can't verify");
});

test("deepFreeze freezes everything inside, in place", () => {
  const value = { a: [{ b: 1 }], c: { d: "x" } };
  assert.equal(deepFreeze(value), value);
  assert.ok(Object.isFrozen(value) && Object.isFrozen(value.a) && Object.isFrozen(value.a[0]) && Object.isFrozen(value.c));
  assert.equal(deepFreeze(null), null);
  assert.equal(deepFreeze(3), 3);
});

test("sha256b64url is the unpadded base64url SHA-256", async () => {
  assert.equal(await sha256b64url(new Uint8Array()), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
});
