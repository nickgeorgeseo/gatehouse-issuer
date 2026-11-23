# Contributing

## Set up

Python 3.10 or later:

```bash
git clone https://github.com/nickgeorgeseo/gatehouse-issuer
cd gatehouse-issuer
python -m venv .venv
. .venv/bin/activate
pip install -e ".[server,gatehouse,dev]"
```

Add `postgres` and `gcp-kms` to the extras to run those tests too.

## Tests

```bash
pytest -q
```

That includes both examples end to end, over real HTTP on free ports on
127.0.0.1. The Postgres half runs when `GATEHOUSE_ISSUER_TEST_POSTGRES`
names a database: the store's contract on Postgres, then the whole server
suite on it. The password goes in `PGPASSWORD`, since the issuer refuses a
DSN that holds one. With Docker:

```bash
pip install -e ".[server,gatehouse,postgres,dev]"
docker run --rm -d --name gatehouse-issuer-pg -p 5432:5432 -e POSTGRES_USER=issuer \
  -e POSTGRES_PASSWORD=local-only -e POSTGRES_DB=issuer postgres:16-alpine
GATEHOUSE_ISSUER_TEST_POSTGRES=postgresql://issuer@127.0.0.1:5432/issuer PGPASSWORD=local-only pytest -q
docker stop gatehouse-issuer-pg
```

Give the database a few seconds to start before running the tests.

## Lint

```bash
ruff check src tests examples scripts
```

`pyproject.toml` holds CI's rules, and the `dev` extra pins CI's ruff.
Without installing it: `uvx ruff@0.9.6 check src tests examples scripts`.

## The JavaScript package

In [`js/`](js), on Node 22.12 or later:

```bash
cd js
npm ci --ignore-scripts
npm test        # both vector files, the unit tests, the MCP adapter
npm run lint    # tsc --strict
```

## The token vectors

[`spec/token-vectors.json`](spec/token-vectors.json) holds the signed
tokens both validators must accept or refuse, with the same reasons. It's
generated, and the output is committed:

```bash
python scripts/make_token_vectors.py
```

Every run makes fresh throwaway keys and re-signs every token, so the whole
file changes. Regenerate it when a case changes or is added, then run
`pytest -q tests/test_token_vectors.py` and `npm test` in `js/`. No private
key is kept.

## Decisions

[`docs/design.md`](docs/design.md) records the design and the decisions
taken on it, and they're binding. A change that would alter one needs the
owner's agreement first: open an issue that names the decision before the
pull request.

## Reporting a vulnerability

Not in a public issue. [SECURITY.md](SECURITY.md#reporting-a-vulnerability)
says how.

## Where things are

Reviewing for security? Start with the eight files [the
README](README.md#reviewing-the-code) lists.

| Path | |
|---|---|
| `src/gatehouse_issuer/` | the Python package: the validator side at the top, the issuer in `server/` |
| `tests/` | pytest; `server_support.py` and `authorize_support.py` build issuers for the tests |
| `examples/` | runnable examples; `support.py` is the plumbing they share |
| `spec/` | the formats a port follows: `permissions.md` and `tokens.md`, with their vectors |
| `js/` | the JavaScript validator, npm package `gatehouse-issuer` |
| `scripts/make_token_vectors.py` | writes `spec/token-vectors.json` |
| `docs/` | going to production, administering it, embedding it, the reference; `design.md`, the design and its decisions |
| `Dockerfile` | the server image |

In `src/gatehouse_issuer/`:

| Module | |
|---|---|
| `validator.py`, `claims.py`, `_jose.py` | `TokenValidator`: the checks `spec/tokens.md` lists, the claim set, strict parsing |
| `_http.py` | every outbound request: no redirects, a size cap, a timeout, https only |
| `jwks.py` | fetches and caches the issuer's public keys |
| `permissions.py` | the permission language, the reference for `spec/permissions.md` |
| `permsets.py` | permission sets by reference (`perms_ref`) |
| `revocations.py`, `introspection.py` | strict mode: the revocation list, and RFC 7662 introspection |
| `client.py` | `TokenClient`: sign-in, refresh, an agent's exchange, `client_credentials`, revocation |
| `gatehouse.py` | the mcp-gatehouse adapter: `IssuerTokenVerifier`, `permits()`, `redact()` |
| `csrf.py` | `CookieBearer`, cookie mode for services |
| `keys/` | ES256 signing keys and rotation, in a key file or Cloud KMS |
| `server/__init__.py` | `build_issuer`, `create_app`, `load_config`: the wiring |
| `server/cli.py` | the `gatehouse-issuer` command |
| `server/config.py`, `server/membership.py` | the YAML config, and the members, clients and agents in it |
| `server/values.py` | `ConfigError`, and the checked readers config parsing is built from |
| `server/issuer.py` | `Issuer`: one per deployment; mints tokens and serves metadata |
| `server/app.py`, `server/web.py` | the Starlette app and its routes and rate limits; reading forms, shaping answers |
| `server/grants/` | the `/token` grants: exchange, refresh, `authorization_code`, `client_credentials`; `pins.py`, the pins exchange and refresh share |
| `server/joining.py` | who a sign-in is for: the member, or one who joins with `new_members` |
| `server/authorize/`, `server/clients/` | `/authorize` with PKCE and consent; YAML and metadata-document clients |
| `server/client_auth.py` | `private_key_jwt` |
| `server/upstream/` | the identity providers: any OIDC, Firebase, and the dev one |
| `server/admission.py` | admission hooks |
| `server/store.py` | the store: its protocols, the SQL both databases run (`SqlStore`), and `SqliteStore` |
| `server/postgres.py` | `PostgresStore`: the same SQL, on Postgres |
| `server/audit.py` | the audit trail and its sinks |
| `server/admin/` | the admin API and the admin UI |
| `server/cookies.py` | cookie mode's endpoints |
| `server/permsets.py`, `server/revocations.py` | serving permission-set documents and the revocation list |
| `server/resource_check.py` | `gatehouse-issuer check-resource` |
