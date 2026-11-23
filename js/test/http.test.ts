// The fetcher, URL check and helpers the caches share (src/http.ts).

import assert from "node:assert/strict";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { checkFetchUrl } from "../src/index.js";
import { defaultFetch, isLoopback, issuerUrl, positive } from "../src/http.js";

test("fetch URLs are https, or http to a loopback host", () => {
  for (const good of ["https://auth.example.com/jwks", "http://localhost:8000/x", "http://127.0.0.1/x", "http://[::1]:9/x", "http://a.localhost/x"]) {
    assert.equal(checkFetchUrl(good), good);
  }
  for (const bad of ["http://auth.example.com/jwks", "ftp://x/y", "not a url", "http://128.0.0.1/x"]) {
    assert.throws(() => checkFetchUrl(bad), TypeError, bad);
  }
});

async function serve(handler: Parameters<typeof createServer>[1]): Promise<[Server, string]> {
  const server = createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return [server, `http://127.0.0.1:${(server.address() as AddressInfo).port}`];
}

test("the default fetcher refuses redirects, other statuses and oversized bodies", async () => {
  const [server, base] = await serve((req, res) => {
    if (req.url === "/redirect") res.writeHead(302, { Location: "/ok" }).end();
    else if (req.url === "/big") res.end("x".repeat(2000));
    else if (req.url === "/missing") res.writeHead(404).end("no");
    else res.end("ok");
  });
  try {
    assert.equal(new TextDecoder().decode(await defaultFetch(`${base}/ok`, 5, 100)), "ok");
    await assert.rejects(defaultFetch(`${base}/redirect`, 5, 100));
    await assert.rejects(defaultFetch(`${base}/missing`, 5, 100));
    await assert.rejects(defaultFetch(`${base}/big`, 5, 100));
  } finally {
    server.close();
  }
});

test("the default fetcher gives up at its deadline", async () => {
  const [server, base] = await serve((_req, res) => {
    res.write("x");
    setTimeout(() => res.end("y"), 3000);
  });
  try {
    const started = Date.now();
    await assert.rejects(defaultFetch(`${base}/slow`, 0.3, 100));
    assert.ok(Date.now() - started < 2000);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("loopback is localhost, *.localhost, ::1 and 127.0.0.0/8, in any case", () => {
  for (const host of ["localhost", "LOCALHOST", "a.b.localhost", "[::1]", "::1", "127.0.0.1", "127.255.255.255"]) assert.equal(isLoopback(host), true, host);
  for (const host of ["localhost.example.com", "notlocalhost", "128.0.0.1", "127.0.0.256", "127.0.0", "0127.0.0.1", "::2", "example.com"]) {
    assert.equal(isLoopback(host), false, host);
  }
});

test("issuerUrl joins a path to the issuer without doubling the slash", () => {
  assert.equal(issuerUrl("https://a.example", "/x"), "https://a.example/x");
  assert.equal(issuerUrl("https://a.example//", "/x"), "https://a.example/x");
  assert.equal(issuerUrl("https://a.example/tenant/", "/x"), "https://a.example/tenant/x");
});

test("positive refuses what would switch a check off", () => {
  assert.equal(positive("n", 1.5), 1.5);
  assert.equal(positive("n", 0, true), 0);
  for (const bad of [0, -1, NaN, Infinity, -Infinity, "5" as unknown as number]) assert.throws(() => positive("n", bad), RangeError, String(bad));
  assert.throws(() => positive("n", -1, true), RangeError);
});

test("the default fetcher sends the Accept it's given", async () => {
  const accepts: string[] = [];
  const [server, base] = await serve((req, res) => {
    accepts.push(String(req.headers["accept"]));
    res.end("{}");
  });
  try {
    await defaultFetch(`${base}/a`, 5, 100);
    await defaultFetch(`${base}/b`, 5, 100, "application/jwt");
    assert.deepEqual(accepts, ["application/json", "application/jwt"]);
  } finally {
    server.close();
  }
});

test("a body of exactly maxBytes is fine, one more isn't, and an empty one is empty", async () => {
  const [server, base] = await serve((req, res) => {
    if (req.url === "/empty") res.end();
    else res.end("x".repeat(req.url === "/100" ? 100 : 101));
  });
  try {
    assert.equal((await defaultFetch(`${base}/100`, 5, 100)).length, 100);
    await assert.rejects(defaultFetch(`${base}/101`, 5, 100), /too large/);
    assert.equal((await defaultFetch(`${base}/empty`, 5, 100)).length, 0);
  } finally {
    server.close();
  }
});

test("a body that won't cancel doesn't hide why the fetch failed", async () => {
  const stubborn = (chunk?: Uint8Array) =>
    new ReadableStream<Uint8Array>({
      start(controller) {
        if (chunk) controller.enqueue(chunk);
      },
      cancel() {
        throw new Error("won't cancel");
      },
    });
  const real = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(stubborn(), { status: 404 });
    await assert.rejects(defaultFetch("https://auth.example.com/x", 5, 100), /fetch returned 404/);
    globalThis.fetch = async () => new Response(stubborn(new Uint8Array(200)), { status: 200 });
    await assert.rejects(defaultFetch("https://auth.example.com/x", 5, 100), /response too large/);
    globalThis.fetch = async () => new Response(null, { status: 200 });
    await assert.rejects(defaultFetch("https://auth.example.com/x", 5, 100), /fetch returned 200/, "a 200 with no body");
  } finally {
    globalThis.fetch = real;
  }
});
