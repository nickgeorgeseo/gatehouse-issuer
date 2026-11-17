// The fetcher, URL check and helpers the caches share (src/http.ts).

import assert from "node:assert/strict";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";

import { checkFetchUrl } from "../src/index.js";
import { defaultFetch } from "../src/http.js";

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
