# Changelog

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
