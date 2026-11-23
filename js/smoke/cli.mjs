// smoke.mjs on the runtime running this file: `node smoke/cli.mjs`,
// `deno run smoke/cli.mjs`, `bun smoke/cli.mjs`. Build dist/ first
// (`npm run build`). The vector files come in as JSON modules, which all
// three load without file-system access.

import permissions from "../../spec/vectors.json" with { type: "json" };
import tokens from "../../spec/token-vectors.json" with { type: "json" };
import { smoke } from "./smoke.mjs";

console.log(await smoke({ permissions, tokens }));
