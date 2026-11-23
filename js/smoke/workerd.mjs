// smoke.mjs as a Cloudflare Worker, in workerd through Miniflare:
// `node smoke/workerd.mjs`, after `npm run build`. Node runs only this
// driver. The worker is dist/'s modules, smoke.mjs, the vector files inlined
// as a module, and a fetch handler that runs the smoke test and answers with
// its result. No nodejs_compat flag, so a Node API the package leaned on
// would fail here as it would in production.

import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { Miniflare } from "miniflare";

const root = fileURLToPath(new URL("..", import.meta.url));
const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

const entry = `
import { permissions, tokens } from "./vectors.mjs";
import { smoke } from "./smoke.mjs";

export default {
  async fetch() {
    try {
      return new Response(await smoke({ permissions, tokens }));
    } catch (error) {
      return new Response(String(error?.stack ?? error), { status: 500 });
    }
  },
};
`;
const vectors = `export const permissions = ${read("../../spec/vectors.json")};
export const tokens = ${read("../../spec/token-vectors.json")};
`;

// mcp.js is left out: it imports @modelcontextprotocol/server, and nothing in index.js imports it.
const dist = readdirSync(new URL("../dist/", import.meta.url)).filter((name) => name.endsWith(".js") && name !== "mcp.js");

const mf = new Miniflare({
  modulesRoot: root,
  modules: [
    { type: "ESModule", path: `${root}smoke/entry.mjs`, contents: entry },
    { type: "ESModule", path: `${root}smoke/vectors.mjs`, contents: vectors },
    { type: "ESModule", path: `${root}smoke/smoke.mjs`, contents: read("./smoke.mjs") },
    ...dist.map((name) => ({ type: "ESModule", path: `${root}dist/${name}`, contents: read(`../dist/${name}`) })),
  ],
  compatibilityDate: "2026-07-01",
});

try {
  const response = await mf.dispatchFetch("http://smoke.test/");
  const body = await response.text();
  if (response.status !== 200) {
    console.error(body);
    process.exitCode = 1;
  } else {
    console.log(body);
  }
} finally {
  await mf.dispose();
}
