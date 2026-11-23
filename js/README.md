# gatehouse-issuer for JavaScript

Validate [gatehouse-issuer](https://github.com/nickgeorgeseo/gatehouse-issuer)
access tokens in JavaScript or TypeScript: ES256 JWTs checked offline
against the issuer's public JWKS, with the permission language they carry.
It makes the same checks as the Python validator, in the same order, with the
same reasons. Both pass the shared vectors in
[`spec/token-vectors.json`](../spec/token-vectors.json) and
[`spec/vectors.json`](../spec/vectors.json).

There are no runtime dependencies. It needs only WebCrypto and `fetch`, so it
runs on Node 22.12+, Cloudflare Workers, Deno and Bun. CI runs the whole test
suite on Node 22.12, 24 and 26, and runs the built package through both vector
files and an end-to-end validation on Deno 2, Bun 1 and workerd (the Workers
runtime, through Miniflare): `npm run smoke` does Node and workerd locally.
It's ESM only; Node 22.12+ can `require()` it.

> Not on npm yet: it's published with gatehouse-issuer 0.1.0.

Until then, build it in a clone and depend on the folder:

```bash
git clone https://github.com/nickgeorgeseo/gatehouse-issuer
cd gatehouse-issuer/js && npm ci --ignore-scripts && npm run build   # writes dist/
cd /path/to/your-app && npm install /path/to/gatehouse-issuer/js
```

npm links the folder rather than copying it, so your app picks up the next
`npm run build` there.

## Validate a token

```ts
import { InvalidToken, TokenValidator } from "gatehouse-issuer";

const validator = new TokenValidator({
  issuer: "https://auth.example.com",
  audience: "https://mcp.example.com/mcp", // required: this service's own resource URL
});

try {
  const token = await validator.verify(bearer);
  token.subject;    // "alice"
  token.clientId;   // "web", or the agent's ID
  token.agent;      // "agent:support-bot" when an agent acts for the user
  token.perms.allows("order.own.cancel");
} catch (error) {
  if (error instanceof InvalidToken) console.log(error.reason); // "expired", "wrong audience", ...
}
```

It holds no secret. Keys come from `<issuer>/.well-known/jwks.json`. They're
cached for 5 minutes, refetched on an unknown `kid` at most every 30 s, and
the last good keys stay in use for up to 24 h while the issuer can't be
reached.

A `--dev` issuer, like the one in the
[quickstart](../README.md#five-minute-quickstart), marks every token
`"dev": true`, and the validator refuses those unless it's in dev mode too:

```ts
new TokenValidator({ issuer: "http://localhost:8000", audience: "http://localhost:9000/mcp", dev: true });
```

## Strict mode

Offline validation can't see a revoked session until the token expires (at
most five minutes). A `RevocationList` polls the issuer's signed list of
revoked sessions and removed clients every 5 s. It refuses those tokens
within seconds, and it fails closed: with no list newer than `maxStale` (30 s
by default, 60 at most), every token is refused.

```ts
import { RevocationList, TokenValidator } from "gatehouse-issuer";

const validator = new TokenValidator({
  issuer: "https://auth.example.com",
  audience: "https://mcp.example.com/mcp",
  revocations: new RevocationList("https://auth.example.com"),
});
```

The issuer has to serve the list (`revocations: {enabled: true}`). The list
is public and signed with the issuer's key, so this validator still holds no
secret.

## Permission sets by reference

A token too big to carry its permissions names its permission sets instead
(`perms_ref`). The validator fetches that version's document from the issuer
the first time it sees it, checks the document against the version's hash,
and keeps it. `token.perms` is then what both the sets and the token's inline
ceiling allow. Nothing to configure.

## Fields

```ts
import { fieldsAllowed, redact } from "gatehouse-issuer";

const order = { id: "4417", owner: "alice", status: "open", cost: 12 };
redact(order, token, "order", "read", { owner: "owner" }); // { id, owner, status }: cost was denied
```

Only the handlers that call `redact` filter fields. A handler that doesn't
shows every field nobody denied on purpose.

## MCP servers

`gatehouse-issuer/mcp` is an `OAuthTokenVerifier` for the MCP TypeScript
SDK's `requireBearerAuth` (v2). It needs `@modelcontextprotocol/server`.

```ts
import { requireBearerAuth } from "@modelcontextprotocol/express";
import { IssuerTokenVerifier, verifiedToken } from "gatehouse-issuer/mcp";

const verifier = new IssuerTokenVerifier({ issuer: "https://auth.example.com", audience: "https://mcp.example.com/mcp" });
app.use("/mcp", requireBearerAuth({ verifier, expectedResource: new URL("https://mcp.example.com/mcp") }));
// In a handler: verifiedToken(ctx.http.authInfo)?.perms.allows("order.own.read")
```

A refused token gets a 401 with a `WWW-Authenticate` challenge, and the
validator's reason as its description. On `fetch(request)` hosts (Workers,
Deno) use `requireBearerAuth` from `@modelcontextprotocol/server`; CI tests
this adapter on Node only.

## What's checked

[`spec/tokens.md`](../spec/tokens.md) is the contract. In short:

- `alg` is exactly ES256 and `typ` is `at+jwt`, with no `crit` or embedded
  keys.
- The signature is checked against the published key for the token's `kid`.
- `iss`, `aud`, `exp`, `nbf` and `iat` are checked, with 30 s of leeway.
- The claim set is closed, and every permission must parse.
- Dev tokens are refused unless the validator is in dev mode.
- Everything is parsed strictly: base64url per RFC 7515, and I-JSON with
  integer-only numbers.
- A validator with no audience refuses to start.

## Developing

```bash
npm ci --ignore-scripts
npm test        # both vector files, the unit tests, the MCP adapter
npm run lint    # tsc --strict
```

MIT licensed.
