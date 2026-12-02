# Changelog

## Unreleased

- **The project's home page** is https://nickgeorgeai.com/open-source/gatehouse-issuer. It's the
  `Homepage` in `pyproject.toml` and the `homepage` in `js/package.json`, so
  PyPI and npm link it from the next release.

## 0.1.0 (2026-11-30)

The first release, on PyPI and npm. It's everything below, newest first.

### Decisions before 0.1.0

- **A member ID can't be a service client's ID** (B74). A service client's
  token carries its client ID as `sub`, so the two would be one subject to
  every API. The config won't load, or reload, with such a member in the
  YAML or a service client named for a member in the store, and the admin
  API, the portal (approving an access request too) and `members import`
  refuse to make one.
- **Schema import lists the tables it leaves out** (B77), with why: a name
  with no a-z or 0-9 in it, or every name it would use already taken.
- **The Python and JavaScript validators agree** (B75). A key source,
  permission-set source or fetcher of your own that fails with an
  unexpected error now refuses the token in Python too (`unknown kid`,
  `permission sets unavailable`), with the error kept as the cause, instead
  of escaping. An empty `jwks_url`/`jwksUrl`, revocation `url` or
  `base_url`/`baseUrl` is a configuration error on both sides, where Python
  quietly used the default. In Python, `dev` must be `True` or `False`
  (`dev="yes"` used to switch dev mode on) and `leeway` an int, not a bool.
- **The JavaScript validator is tested on Deno, Bun and workerd** (B76), as
  well as Node, and that found a bug: on Deno, a JWKS key whose point isn't
  on the P-256 curve was imported, so a token signed for it failed as "bad
  signature" rather than "unknown kid". `parseJwks` now checks the curve
  itself.
- **`gatehouse-issuer init`** (B79) writes the quickstart's `issuer.yaml`,
  and **`gatehouse-issuer dev token alice@dev --dev`** (B80) signs alice in
  at the running issuer and prints the access token, so the quickstart is
  four short steps with no curl.
- **`dev token` with the admin portal on** no longer asks for `--client`: the
  portal's own client (`gatehouse-issuer-admin`) isn't counted among the
  public clients to sign in as.
- **Quickstart step 5 runs as written:** `server.py`, a small MCP server
  behind mcp-gatehouse with its own two orders, and `call.py`, which calls
  it as alice. She reads her order without `cost` and is refused dana's,
  and the audit log says why. Both files are in `examples/quickstart/`,
  and a test runs them as the README shows them.
- **Without the `server` extra**, `gatehouse-issuer` says to
  `pip install 'gatehouse-issuer[server]'` instead of printing a traceback.
- **`rate_limits` is read strictly** (B78): each entry needs `per_minute`, a
  positive number, and `burst`, a whole number of at least 1. A string,
  `true` or a fractional burst no longer loads, and each error names the
  field. A config that relied on `"5"` being read as 5 now fails at
  startup and says which field to fix.

### The README, here and on PyPI

- **The README is an onboarding path:** the pitch, the quickstart, agents,
  MCP clients and permissions, then a glossary and the eight files to read
  first when reviewing for security. Going to production, administering it,
  embedding it, and the configuration and endpoint tables move to
  `docs/production.md`, `docs/admin.md`, `docs/embedding.md` and
  `docs/reference.md`. Quickstart step 3 prints what the issuer answered
  when no token comes back.
- **The README on PyPI** (B73): its links and its explainer are GitHub URLs
  in the package description, so they work there; README.md keeps them
  relative. Building now needs `hatch-fancy-pypi-readme`, which pip fetches
  as it does `hatchling`. The still image shown when motion is reduced
  (`srcset`) is made absolute too.
- **The README in plain words**, in the order a reader's questions come:
  what it is, why you'd want it, how it works, install, the quickstart, an
  agent end to end, then agents, MCP clients, services calling services
  (new), permissions, the glossary, the standards it uses, and what it
  doesn't do. The quickstart's code and output are unchanged.

### A test for every behaviour

A pass before 0.1.0 that gave every behaviour a test (Python branch coverage
92% to 99%, the JavaScript package to 99.9% of lines), and fixed what the
new tests found.

- **Fixed, `/authorize`:** a client or `redirect_uri` that stopped being
  registered while a user was signing in still had the browser sent to it:
  with an error after the upstream sign-in, and with a code that could be
  redeemed from the consent page. Now the request ends on a page on the
  issuer and nothing goes to that URI (RFC 6749 §4.1.2.1, as SECURITY.md
  says), and the consent POST checks again. At `/token`, a code is refused
  once its `redirect_uri` is no longer registered for the client.
- **Fixed, `TokenClient`:** `authorization_details=[]` was dropped, so a
  front end whose user had picked nothing got a token with every permission
  instead of the issuer's `invalid_authorization_details`. An empty list is
  now sent. Pins given as any mapping, not only `dict`, are sent, and an
  error body that's JSON but not an object is an `IssuerError`, not an
  `AttributeError`.
- **Fixed, rate limits behind a proxy:** only the first `X-Forwarded-For`
  line was read, so behind a proxy that adds its own line (HAProxy's
  `option forwardfor`) a client chose its own per-IP bucket. The lines are
  now one list, as RFC 9110 §5.3 says. An IPv4 proxy seen as
  `::ffff:a.b.c.d` on a dual-stack listener now matches `trusted_proxies`.
- **Fixed, Client ID Metadata Documents:** a request refused because the
  issuer was busy fetching others left a lock behind for its URL, so naming
  new `client_id` URLs while fetches were slow grew memory without bound.
  The in-flight limit is now checked and taken in one step, too.
- **The CLI's errors:** an unknown kid says so in a sentence; a path it
  can't write is one line, not a traceback; `issuer: https://localhost`
  means port 443 to the port check; `check-resource` says why a fetch
  failed (https required, say) and suggests `auth_settings()` only when the
  server answered without metadata.

### Sign-up

Every user had to be a member before their first sign-in, so an app with
self-signup called the admin API on every sign-up. Decisions B69 to B72.
Nothing changes for a config without `new_members:`.

- **`new_members:`** (with `membership: store`): a user the upstream signs
  in who isn't a member joins at their first sign-in, at the sign-in
  exchange, `/cookie/sign-in` and `/authorize`, once the admission hooks
  admit them (B69). A hook that rejects stores nothing. `email_domains`
  narrows it to verified emails in those domains.
- A member who joins gets a random ID, `m-` and 12 base32 characters, as
  their `sub` (B70), and their verified email in `metadata`.
- `new_members.groups` may name only groups marked `assignable` (B71).
  With `policy: store`, a group that's gone or no longer assignable refuses
  every join until it's fixed, and the portal flags it.
- `org_from_claim` reads a new member's `org` from an upstream claim the
  identity provider controls (B72).
- Joins are audited as `member_joined`. A refused join tells the client
  "this user isn't a member", as before, and the audit line says why.
- The member store protocol gains `join_member`: two first sign-ins at once
  make one member. The admin UI's sign-in never makes one. The portal's
  setup page shows the setting.
- With access requests on too, joining comes first: a sign-in that
  can't join is kept as an access request, one a hook rejects isn't, and
  joining clears any request kept for that person.

### Pins the user sets

An agent's `authorization_details` used to come from the agent alone, so in
an agent a model drives, a pin was whatever the model decided. Decisions
B65 to B68. Nothing changes for a config that doesn't use them.

- **A user pins at refresh** (B65): the `refresh_token` grant takes
  `authorization_details`, and the access token it returns is pinned to
  them (the user's permissions ∩ `type.*.action`). The session and later
  refreshes aren't narrowed. A malformed entry is
  `invalid_authorization_details`, and doesn't spend the refresh token.
  `TokenClient.refresh(..., authorization_details=...)`.
- **An agent keeps the user's pins**: exchanging a pinned user token gives
  a token with the same entries, or narrower ones the agent sends; wider
  ones are `invalid_authorization_details`.
- **`needs_user_pin`** (B66): per agent, patterns cut from its ceiling
  unless the user pinned the token it exchanges. Pins the agent sends
  itself don't lift it. The resource catalog checks them like ceilings, and
  the admin portal's setup page shows them.
- Token responses that carry `authorization_details` return them as
  granted (RFC 9396 §7), and so does `TokenResponse`. The issuer's audit
  lines gain `pinned_by` (`user` or `agent`) and `needs_user_pin` (what was
  cut).
- Cookie mode refuses `authorization_details` at `/cookie/refresh` for now
  (B67).
- The order-desk example (B68): alice's front end pins "cancel 4418", the
  agent's own pin on 4417 cancels nothing, and her pinned cancel goes
  through.

### Access requests

Approving people who signed in but aren't members, to decisions B58 to
B64. Nothing changes for a config that doesn't turn it on.

- **Access requests** (B58 to B61, B64): with `access_requests: true` (it
  needs `admin_ui: true`), a sign-in the upstream accepted but no member
  entry matches is still refused with the same `access_denied` (B3, B62),
  and is also kept: the upstream `iss` and `sub`, the ID token's `email`,
  `email_verified` and `name`, and the client they tried. One entry per
  person, for 7 days after they last tried, and at most 200, the one seen
  least recently dropped first. It's recorded at `/token`,
  `/cookie/sign-in` and `/authorize`.
- **The portal** lists them under People for admins with
  `member.any.read`, marks an email the provider didn't verify, and
  approves one into a member with the ID, groups, org and metadata the
  admin picks, checked as adding a member (`member.<scope>.manage` by the
  chosen org, assignable groups only). Approving never replaces an existing
  member. Dismissing needs `member.any.manage` and a ticked box. With
  `membership: yaml`, it shows the entry to paste instead.
- **The admin API** has `GET /admin/access-requests`,
  `POST /admin/access-requests/{id}/approve` and
  `DELETE /admin/access-requests/{id}`.
- **Audit** (B63): `member_saved` with reason `approved from an access
  request`, `access_request_dismissed`, and `access_request_dropped` (with
  `count`) when the cap pushes one out. No line carries the email, the name
  or the upstream subject.
- The store's schema is 5 (an `access_requests` table). SQLite stores at
  schema 1 to 4, and Postgres stores at 2 to 4, move to it when they open.
  A store of your own needs the `AccessRequestStore` protocol to turn the
  feature on.

### The admin portal

A policy editor, schema import and a better console, to decisions B54 to
B57. Nothing changes for a config that doesn't use them.

- **A resource catalog** (B55, B57): `resources:` names each resource's
  scopes, actions and fields, and which fields decide `own` and `org`. Once
  it lists one resource, a pattern naming anything it doesn't have is
  refused, in the permission sets and in every ceiling. The issuer's own
  resources are always in it. Scopes stay `own` ⊆ `org` ⊆ `any`; the token
  format and the validators don't change.
- **Policy in the store** (B54): with `policy: store` (and `membership:
  store`), the catalog, groups and permission sets live in the store as
  revisions, compare-and-swap, the newest 200 kept. Editing needs the new
  permission `policy.any.manage`; a change that would take it from the
  admin making it, a group anyone is still in, or a resource, action or
  field a set still uses is refused. Every save is audited as
  `policy_saved`, with the new audit field `revision`.
- **Schema import** (B56): databases named under `schema_sources:`
  (Postgres with no password in the DSN, or a SQLite file) are read, schema
  only and read-only, into proposed resources. An import keeps whatever the
  permission sets and the YAML's ceilings already name on a resource.
- **The admin portal** has a new look (a sidebar, light and dark themes,
  still no JavaScript) and new pages: groups, permission sets with a
  pattern builder and plain-English meanings, resources with their
  `permits()` calls, import, history with restore, and every live session.
  A member's page shows what they can do on each resource at each scope,
  and which fields are hidden. Deleting anything needs a ticked box.
- **The admin API** has `GET` and `PUT /admin/policy` and
  `GET /admin/policy/revisions`. It now allows only what both the admin
  token and the caller's current groups allow, so an admin moved out of a
  group loses those rights at once, not when the token expires.
- A reload that switches `membership:` or `policy:` between the YAML and
  the store is refused with a message to restart; before, it applied only
  after one, silently.
- **The CLI** has `policy import`, `replace`, `export`, `history` and
  `schema SOURCE`; `members import` checks groups against the store's policy
  under `policy: store`; `check` reports the catalog and what's in the store.
- The store's schema is 4 (a `policy_revisions` table). SQLite and Postgres
  stores at schema 1 to 3 move to it when they open.

### Maintenance before 0.1.0

A pass for modularity and simplicity, to decisions B50 to B53. Behaviour is
unchanged except where it says so.

- **Dev mode keeps its own state** (B50): with `--dev`, the default key file
  and SQLite store live in `<data_dir>/dev/`. Before, a production run in
  the same folder signed with the key dev mode generated, and refreshed
  sessions the fake identity provider had started into tokens with no `dev`
  mark.
- **The store** (B51, B52) is `gatehouse_issuer.server.store`: its
  protocols in one place, the SQL both databases run in `SqlStore`, and
  `SqliteStore` (formerly `SqliteSessionStore` in `server/sessions.py`).
  `PostgresStore` runs the same SQL. `build_issuer(store=...)` takes your
  own, and the protocols an embedder implements (`SessionStore`,
  `AuthorizationStore`, `Upstream`, `AuditSink`, `Hook`) are exported from
  `gatehouse_issuer.server`.
- Removed (B53): `PermissionSet.parse` (use `from_claim`),
  `hash_refresh_token` (use `hash_secret`), `TokenRequest.client_ip`, and in
  the JavaScript package the `Permissions` interface and the `Malformed`
  export. A `RevocationList` given no keys now shares its validator's.
- The CLI has `--version`, help for every command and option, says where it
  looked for a missing config, reports the signing key in `check`, and warns
  when `--port` isn't the port in `issuer:`.
- `from gatehouse_issuer.gatehouse import ...` without the extra says to
  install `gatehouse-issuer[gatehouse]`.
- Fixed: a SQLite write that couldn't begin (the database locked by another
  process past the timeout) left the store's lock held, so every later call
  hung. `CookieBearer`'s 403 body was not valid JSON when the refused
  request's `Sec-Fetch-Site` held a quote. The "restart to apply" warning
  missed changes to `keys.gcp_kms`, `keys.jwks_cache_seconds`,
  `store.postgres` and `store.schema`. `upstream.oidc` accepted
  `http://localhost.example.com` at load and failed at the first sign-in; it
  is now checked as every fetch is. `/healthz` no longer pings the store on
  the event loop. `visible_scope` raised a private exception for a token with
  no `perms`; it raises `PermissionError`, as for no grant. A store without
  the revocation tables is refused at start-up with `revocations` on,
  instead of failing at the first poll.
- For contributors: `CONTRIBUTING.md`, ruff's rules in `pyproject.toml`,
  tests filed under the module they cover, and the HTTP plumbing the
  validators share in one module (`_http.py`, `http.ts`).

### Phase 3

Phase 3 of [`docs/design.md`](docs/design.md), built to decisions B26 to B49.

- **A JavaScript validator** in [`js/`](js) (`gatehouse-issuer` on npm,
  published with 0.1.0): the same checks as the Python one, in the same
  order and with the same reasons. It also has the permission matcher,
  `fieldsAllowed` and `redact`, the revocation list, and permission sets by
  reference. It has no runtime dependencies, uses WebCrypto and `fetch`,
  and is ESM only; Node 22.12+ is tested on 22, 24 and 26.
  `gatehouse-issuer/mcp` is an `OAuthTokenVerifier` for the MCP
  TypeScript SDK v2's `requireBearerAuth`, tested against the real
  middleware.
- **`spec/tokens.md` and `spec/token-vectors.json`**: the access token and
  every validator check, in order with exact reasons, and 284 cases that
  both languages pass. The permission language keeps its own spec and
  vectors.
- **Strict parsing.** Both validators refuse what they used to read
  leniently: base64url that isn't RFC 7515's (`+`, `/`, padding,
  non-canonical bits), and JSON that isn't I-JSON with integer-only
  numbers (`NaN`, `1.0`, duplicate names, lone surrogates). Nothing
  forgeable was accepted before, but the two languages would have
  disagreed. `TokenValidator` makes its own claim checks now, so `exp`
  and `nbf` use its clock; PyJWT's used the system clock.
- **Strict mode without a key.** With `revocations: {enabled: true}`, the
  issuer serves a signed list at `/revocations`. It names the sessions
  revoked, and the clients and agents removed from the config, within the
  longest token lifetime.
  `TokenValidator(..., revocations=RevocationList(issuer))` polls it every
  5 s and refuses those tokens. The list says where it begins, and a token
  issued before then is refused, whatever the validator's leeway or clock.
  With no list newer than `max_stale` (30 s), it refuses every token. When the config changes, the issuer now revokes
  the live sessions of members removed from the YAML, and of clients the
  `client_metadata` policy no longer accepts.
- **Permission sets by reference**, for tokens too big to carry them. Mark
  an audience `perms_by_reference` and a token over its budget (or over a
  cookie's 3800 bytes) names its sets and a version in `perms_ref`, with
  only the ceiling inline. Validators fetch the document from
  `/permission-sets/<v>`, check it against the version's hash, and keep
  it. `IssuerTokenVerifier` hands mcp-gatehouse the resolved `perms`.
- **The admin UI** at `/admin/ui/`, with `admin_ui: true`. It covers
  members, sessions and consents, a token preview, and read-only views of
  the policy (`policy.any.read`) and the signing keys (`key.any.read`).
  Admins sign in through `/authorize` as the built-in client
  `gatehouse-issuer-admin`, for 30 minutes idle and 12 hours at most. Its
  pages are escaped HTML with no JavaScript, and its cookies are Strict.
  The admin API's logic moved into `AdminService`, which the API and the
  UI share.
- The Docker image takes `--build-arg EXTRAS=server,postgres,gcp-kms`.
- Fixed: a JWKS with a key whose point isn't on the curve raised PyJWT's
  `InvalidKeyError` instead of skipping that key.
- A JWKS key with a coordinate at or above P-256's field prime is skipped,
  as WebCrypto does. `/introspect` reports what a token by reference
  allows, with its `perms_ref`. Numeric settings that would switch a check
  off (NaN, infinity) are refused.
- The store moves to schema 3 in place (SQLite from 1 or 2, Postgres from 2).

### Phase 2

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

### Phase 1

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
