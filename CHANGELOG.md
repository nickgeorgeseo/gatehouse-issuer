# Changelog

## Unreleased: phase 2

Phase 2 of [`docs/design.md`](docs/design.md), built to decisions B13 to B25.

- **MCP clients sign users in directly**: `/authorize`, the authorization
  code flow with PKCE (S256 only), `iss` on every response (RFC 9207), and
  the `authorization_code` grant. Sign-in goes upstream as the provider's
  OIDC client (PKCE, `state`, `nonce`, `private_key_jwt` or a secret file),
  through a hand-off page you host (Firebase; `examples/firebase_login`),
  or the `--dev` form. A consent page for clients that aren't first-party,
  remembered per client, resource and scopes. Codes are single-use, 60
  seconds, and a second use revokes the session.
- **What those tokens hold**: OAuth `scopes:` map to permission ceilings. A
  client that isn't first-party gets the user's permissions within its
  scopes' ceilings and its own `ceiling`, and `act: {"sub": "client:<id>"}`;
  a `first_party` client gets what the sign-in exchange gives. Both hold
  at every refresh, and clients can set their own refresh lifetimes.
- **Client registration**: pre-registered clients in the YAML, and Client
  ID Metadata Documents, fetched with SSRF guards (DNS checked and pinned,
  public addresses only, TLS, no redirects, 5 s, 5 KB) and cached per
  `Cache-Control`. Off until `client_metadata.audiences` lists one. No
  dynamic client registration.
- **Introspection** (RFC 7662) for service clients that `introspects:`
  their audiences, and strict mode for validators:
  `TokenValidator(..., introspect=Introspector(...))`, failing closed.
- **Cookie mode**: `/cookie/sign-in`, `/cookie/refresh` and
  `/cookie/sign-out` move tokens into an `HttpOnly` `__Host-` access cookie
  and a path-scoped `__Secure-` refresh cookie, behind a `Sec-Fetch-Site` /
  `Origin` check. `gatehouse_issuer.csrf.CookieBearer` lets a service
  accept the cookie. `/token` is unchanged.
- **The admin API**: `/admin/members`, `/admin/sessions` and
  `/admin/consents`, on the issuer's own tokens for `<issuer>/admin`, with
  permissions like `member.org.manage`. `membership: store` keeps members
  in the store (`gatehouse-issuer members import`); groups marked
  `assignable` are the only ones it hands out.
- **Postgres** (`[postgres]`, psycopg 3): `store.postgres`, safe across
  replicas, with no password in the config. The whole server suite runs on
  it in CI.
- **Signing keys in Google Cloud KMS** (`[gcp-kms]`): `keys.gcp_kms`, over
  the REST API with `google-auth`, every signature checked by CRC32C and
  verified before use.
- `IssuerTokenVerifier.auth_settings(scopes=...)`, and
  `gatehouse-issuer check-resource <url>` to check an MCP server's
  protected resource metadata against the issuer.
- `examples/mcp_client_login`: the MCP SDK's own OAuth client signing in
  and calling mcp-gatehouse's demo order desk.
- Fixed: `keys revoke` couldn't take a kid starting with `-` (one in 64;
  use `--kid=KID`), and `tokens.refresh_grace_seconds: 0` still let a reuse
  in the same second through.
- The store's SQLite file moves to schema 2 in place.

## 0.1.0 (unreleased)

Phase 1 of the design in [`docs/design.md`](docs/design.md).

- **The permission language**, `[-]resource.scope.action[.field]`, specified
  in `spec/permissions.md` with 133 test vectors in `spec/vectors.json`,
  and a reference matcher that passes them all. Scopes nest, denial always
  wins, and one malformed pattern rejects the whole token.
- **Keys and JWKS**: ES256, a `kid` (RFC 7638 thumbprint) on every key,
  rotation with overlap read off timestamps, emergency rotation and
  revocation, and a `KeyBackend` protocol with a local-file implementation.
- **The token format** (RFC 9068 `at+jwt`) and `TokenValidator`: `alg`
  pinned to ES256, `iss`, `aud`, `exp`, `nbf` and `iat` checked with leeway,
  the claim set closed, dev tokens refused outside dev mode. A validator
  with no audience refuses to start.
- **The issuer server**: token exchange for upstream ID tokens and for
  agents (`act`, an intersected ceiling, `authorization_details`), refresh
  with rotation, reuse detection and a grace window, `client_credentials`
  with `private_key_jwt`, `/revoke`, metadata, JWKS and `/healthz`. An OIDC
  upstream with a Firebase preset and a dev fake, admission hooks at
  sign-in and every refresh, YAML membership that reloads, SQLite sessions,
  a JSONL audit sink, and per-client and per-IP rate limits.
- **The mcp-gatehouse adapter**: `IssuerTokenVerifier`, `permits()` with
  specific deny reasons, `visible_scope()`, `fields_allowed()` and `redact()`.
- **An end-to-end example**: mcp-gatehouse's demo order desk over
  streamable HTTP, with an agent backend.
- A Dockerfile, the CLI (`serve`, `check`, `keys`, `sessions`,
  `client-key`, `dev id-token`), and `gatehouse_issuer.client` for calling
  the issuer from Python.
- The `[server]` extra needs `uvicorn>=0.31.1` and `pyyaml>=6.0.1`. The
  floors it claimed before couldn't be installed: uvicorn 0.31.0 conflicts
  with mcp 2.3 (the `[gatehouse]` floor), and PyYAML 6.0 has no wheel for
  Python 3.12 or later and no longer builds from source. CI now installs
  every declared floor together and runs the tests on it.
