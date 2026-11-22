# gatehouse-issuer

[![CI](https://github.com/nickgeorgeseo/gatehouse-issuer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nickgeorgeseo/gatehouse-issuer/actions/workflows/ci.yml)

**A token issuer for [mcp-gatehouse](https://github.com/nickgeorgeseo/mcp-gatehouse),
and for any service that validates JWTs.** It mints short-lived, narrowly
scoped access tokens. Your services and MCP servers only validate them,
offline, from a public JWKS: none of them holds a key that could mint one.

<!-- PyPI doesn't resolve relative paths: make these two absolute URLs before 0.1.0 goes to PyPI. -->
<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/social/architecture.png">
  <img src="docs/social/explainer.gif" alt="How gatehouse-issuer works: alice's agent trades her token for one of its own: good only at one MCP server, cut to what the agent may do, and gone in 5 minutes. The bullets below walk through it.">
</picture>

```
pip install "gatehouse-issuer[server]"      # the issuer
pip install gatehouse-issuer                # a validator, for any Python service
pip install "gatehouse-issuer[gatehouse]"   # the mcp-gatehouse adapter
pip install "gatehouse-issuer[server,postgres,gcp-kms]"   # the issuer on Postgres, keys in Cloud KMS
```

Nothing is on PyPI yet, so until 0.1.0 install from a clone, with the
extras you need. It needs Python 3.10 or later.

```bash
git clone https://github.com/nickgeorgeseo/gatehouse-issuer
pip install "./gatehouse-issuer[server]"
```

Services written in JavaScript or TypeScript validate with the npm package
in [`js/`](js): the same checks, in the same order, with the same reasons,
and no runtime dependencies (it's published with 0.1.0).

mcp-gatehouse decides on the record, inside your MCP server: is this order
the caller's, may it be cancelled. It reads who the caller is from the
token, and it expects that token to be as narrow as the task ("Allowed
isn't the same as wanted"). It doesn't mint tokens. This is where they
come from:

- **A user signs in** with your identity provider (Firebase, Auth0,
  Google, Keycloak, any OpenID Connect provider) and the issuer exchanges
  the ID token for a 5-minute access token plus a rotating refresh token.
  Admission hooks run at sign-in and at every refresh ("signed the current
  agreement").
- **An agent acts for the user** by exchanging the user's token for one of
  its own (RFC 8693): audience the MCP server, `act` naming the agent,
  permissions cut down to the agent's ceiling, and optionally pinned to one
  record with `authorization_details` (RFC 9396). For what matters, the
  user sets that pin, not the agent, so a prompt-injected model can't
  choose the record. The agent never forwards the user's token.
- **An MCP client signs a user in directly**: Claude Code, Cursor, or the
  MCP SDK's own OAuth client, at `/authorize` with PKCE. It finds the
  issuer through the MCP server's protected resource metadata, the user
  signs in upstream and sees a consent page, and the token it gets holds
  only what its scopes allow, with `act` naming the client.
- **Services call services** with `client_credentials` and a key of their own.

Only standards on the wire: a JWT (RFC 9068), a JWKS, OAuth metadata (RFC
8414), the authorization code flow with PKCE (OAuth 2.1, RFC 7636),
authorization-response `iss` (RFC 9207), Client ID Metadata Documents,
token exchange (RFC 8693), resource indicators (RFC 8707),
`private_key_jwt` (RFC 7523), revocation (RFC 7009) and introspection (RFC
7662). Any JWT library can validate the tokens. Two optional features
need more than a JWT library: permission sets by reference, and the
revocation list. Both are signed or hash-pinned JSON, specified in
[`spec/tokens.md`](spec/tokens.md).

## Five-minute quickstart

Dev mode, with a fake identity provider, so nothing to sign up for.

**1. A config.** Save as `issuer.yaml`:

```yaml
issuer: http://localhost:8000
upstream:
  dev: true                    # the fake IdP; only runs with --dev
audiences:
  - http://localhost:9000/mcp  # your MCP server
clients:
  web:
    type: public
    audiences: [http://localhost:9000/mcp]
groups:
  buyers: [buyer]
permission_sets:
  buyer: ["order.own.read", "-order.own.read.cost", "order.own.cancel"]
members:
  - id: alice
    sub_from_upstream: alice@dev
    groups: [buyers]
```

**2. Run the issuer.**

```bash
gatehouse-issuer serve --config issuer.yaml --dev
```

It generates a signing key, opens a SQLite store under `.gatehouse-issuer/dev/`
(dev mode's own, so nothing from it is used without `--dev`), and writes one
audit line per token to stdout. It runs in the foreground, so
run the next steps in a second terminal, in the same directory.

If port 8000 is taken, pick another and use it wherever 8000 appears: the
config's `issuer:`, `--port` here, and the URLs below. They must match,
because validators fetch the keys from the `issuer:` URL. Without
`--config`, it reads `$GATEHOUSE_ISSUER_CONFIG`, else `issuer.yaml`.

**3. Sign alice in.** The fake IdP prints an ID token; the issuer exchanges it:

```bash
ID_TOKEN=$(gatehouse-issuer dev id-token alice@dev --config issuer.yaml --dev)
```

```bash
export ACCESS_TOKEN=$(curl -s localhost:8000/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  -d client_id=web -d resource=http://localhost:9000/mcp \
  --data-urlencode "subject_token=$ID_TOKEN" |
  python -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')
```

The last line keeps the access token from the response. Without it, curl
prints the whole response:

```json
{"access_token": "eyJ0eXAiOiJhdCtqd3Qi…", "token_type": "Bearer", "expires_in": 300,
 "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "refresh_token": "gir_…"}
```

**4. Validate it**, anywhere, with the issuer's URL and nothing secret. Save
this as `validate.py` and run `python validate.py` in the same terminal:

```python
import os

from gatehouse_issuer import TokenValidator

validator = TokenValidator("http://localhost:8000", "http://localhost:9000/mcp", dev=True)
token = validator.verify(os.environ["ACCESS_TOKEN"])
print(token.subject, token.client_id, token.perms.allows("order.own.cancel"))   # alice web True
```

`dev=True` because a dev issuer marks every token `"dev": true`, and
validators refuse those unless they're in dev mode too. The token lasts 5
minutes; after that `verify` raises `InvalidToken("expired")`, and step 3
gets a new one.

**5. Put it in front of an MCP server** with mcp-gatehouse, after
`pip install "gatehouse-issuer[gatehouse]"`. `Order` and `load_order` are
your app's own record type and loader;
[`examples/order_desk_http/server.py`](examples/order_desk_http/server.py)
is a complete file:

```python
from typing import Annotated
from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import AccessTier, AuditLog, ConditionalWrite, Gatehouse, Load, Policy, terminal_approver
from gatehouse_issuer.gatehouse import IssuerTokenVerifier, permits, redact

verifier = IssuerTokenVerifier("http://localhost:8000", "http://localhost:9000/mcp", dev=True)
mcp = MCPServer("orders", token_verifier=verifier, auth=verifier.auth_settings())
gatehouse = Gatehouse(mcp, policy=Policy(approver=terminal_approver),
                      audit=AuditLog(path="audit.jsonl"), consistency=ConditionalWrite())

@gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read", owner="owner"))
def lookup_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> dict:
    return redact(order, None, "order", "read", owner="owner")   # drops `cost`

@gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=permits("order", "cancel", owner="owner"))
def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str: ...

mcp.run(transport="streamable-http", port=9000)
```

Every mcp-gatehouse audit line now names the user and the client from the
token, and every refusal says why: `policy: has order.own.cancel; order
4420 belongs to someone else`.

## The whole thing, end to end

[`examples/order_desk_http`](examples/order_desk_http) runs mcp-gatehouse's
demo order desk over streamable HTTP on issuer tokens, with an agent backend
working for alice. The examples run from a clone, in its root, after
`pip install -e ".[server,gatehouse]"`:

```bash
python -m examples.order_desk_http.run --approve yes
```

```
alice's own token, sent straight to the order desk: HTTP 401 (it was minted for the agent)

The order desk's audit log (mcp-gatehouse), one line per call:
  list_orders   ok      for 'alice' via 'support-bot'
  lookup_order  ok      for 'alice' via 'support-bot'
  add_note      ok      for 'alice' via 'support-bot'
  lookup_order  denied  for 'alice' via 'support-bot'  policy: has order.own.read; order 4420 belongs to someone else
  cancel_order  denied  for 'alice' via 'support-bot'  policy: no grant for order.own.cancel
  cancel_order  denied  for 'alice' via 'support-bot'  policy: token is pinned to order 4418; this is order 4417
  lookup_order  denied  for 'alice' via 'support-bot'  policy: no grant for order.own.read
  cancel_order  ok      for 'alice' via 'support-bot'

The issuer's audit log:
  token_issued    sub='alice' client='web'
  token_issued    sub='alice' client='web' pinned=[{"type": "order", "identifier": "4418", "actions": ["cancel"]}]
  token_exchanged sub='alice' client='support-bot' act='agent:support-bot' for client 'web' cut=["order.*.cancel"] (needs the user's pin)
  token_exchanged sub='alice' client='support-bot' act='agent:support-bot' for client 'web' pinned by agent=[{"type": "order", "identifier": "4417", "actions": ["cancel"]}] cut=["order.*.cancel"] (needs the user's pin)
  token_exchanged sub='alice' client='support-bot' act='agent:support-bot' for client 'web' pinned by user=[{"type": "order", "identifier": "4418", "actions": ["cancel"]}]
```

The gatehouse line says "alice via support-bot"; the issuer's line for the
same token (joined by `jti` and `sid`) adds that support-bot was acting for
alice's session in the `web` front end. The first `cancel_order` is the
agent pinning its own token to 4417, as a prompt-injected model would: it
gets no cancel at all. The last three use the token alice's front end
pinned to 4418.

## Agents

An agent backend receives the user's token, issued for the agent's own
audience, and exchanges it for one per task:

```python
from gatehouse_issuer.client import TokenClient, load_private_key

issuer = TokenClient("https://auth.example.com", client_id="support-bot",
                     private_key=load_private_key("support-bot.pem"))
token = issuer.exchange_for_agent(user_token, resource="https://mcp.example.com")
```

The agent's token:

- is for the MCP server only (`aud`), and names the agent in `client_id`
  and `act: {"sub": "agent:support-bot"}`;
- holds the user's permissions ∩ the agent's `ceiling`, and ∩ whatever
  `authorization_details` pin it (below);
- shares the user's session, so revoking the user revokes the agent's
  next exchange, and expires with the user's token or after 5 minutes,
  whichever is sooner. There's no refresh token.

**Pins, and who sets them.** `authorization_details` (RFC 9396) pins a
token to records: `[{"type": "order", "identifier": "4418", "actions":
["cancel"]}]` cuts it to `order.*.cancel`, and `permits()` refuses any
order but 4418. An agent can pin its own token, which limits a token that
leaks. But in an agent a model drives, a pin the agent chooses is whatever
the model decided, a prompt-injected one included. For the actions that
matter, the user sets the pin:

```python
# The front end, when the user picks "cancel order 4418":
front_end = TokenClient("https://auth.example.com", client_id="web")
picked = front_end.refresh(refresh_token, resource="https://agent.example.com",
                           authorization_details=[{"type": "order", "identifier": "4418", "actions": ["cancel"]}])
# It keeps picked.refresh_token, and hands picked.access_token to the agent with the task.
```

Only the front end holds the refresh token, so the agent can't make a
user's pin itself. Only that access token is pinned; the session isn't.
The agent's token from it keeps the pin, and an agent may narrow it but
never widen it. In the agent's config, `needs_user_pin` names what it may
do only under a user's pin:

```yaml
agents:
  support-bot:
    ceiling: ["order.own.read", "order.own.note", "order.own.cancel"]
    needs_user_pin: ["order.*.cancel"]   # cut, unless the user pinned the token
```

Without the user's pin those patterns are cut from the agent's token,
whatever it pins itself, so it still reads and writes notes but cancels
nothing. The issuer's audit line says who pinned each token and what was
cut. Cookie mode doesn't pin tokens yet.

The agent proves who it is with `private_key_jwt`: a short JWT it signs with
its own key, sent as the `actor_token`. The issuer holds only the public
key. `gatehouse-issuer client-key support-bot --out support-bot.pem` makes
a pair and prints the JWK for the config.

In a policy, `permits(..., agents=False)` refuses agent tokens outright, for
the actions a user must take themselves.

## MCP clients sign in directly

The MCP spec has a client find the authorization server through the MCP
server's protected resource metadata (RFC 9728), then sign the user in
with the authorization code flow and PKCE. `IssuerTokenVerifier.auth_settings()`
already makes the MCP SDK serve that metadata, pointing at the issuer;
give it the scopes the server needs:

```python
mcp = MCPServer("orders", token_verifier=verifier, auth=verifier.auth_settings(scopes=["orders:read"]))
```

On the issuer, say how users sign in upstream, what each OAuth scope may
grant, and which clients may sign in:

```yaml
upstream:
  oidc: https://login.example.com
  client_id: web-frontend
  login:                                  # /authorize sends users here
    client_id: gatehouse-issuer           # the issuer's own client at the provider
    private_key_file: upstream-login.pem  # private_key_jwt; or client_secret_file
scopes:                                   # a scope is a ceiling on the token's permissions
  orders:read: ["order.own.read"]
  orders:write: ["order.own.note"]
clients:
  desk-cli:
    type: public
    name: Order desk CLI
    audiences: [https://mcp.example.com/mcp]
    scopes: [orders:read, orders:write]
    redirect_uris: [http://127.0.0.1/callback]   # loopback: any port
client_metadata:                          # clients that bring a Client ID Metadata Document
  audiences: [https://mcp.example.com/mcp]       # off until you list one
```

With Firebase, `/authorize` hands off to a sign-in page you host
(`login: {handoff: https://app.example.com/issuer-login.html}`);
[`examples/firebase_login`](examples/firebase_login) is that page.

What the client's token holds:

- **A client that isn't first-party** (an MCP client, or a partner's app)
  gets the user's permissions cut down to the ceilings of the scopes the
  user consented to, and to the client's own `ceiling` if it has one, plus
  `act: {"sub": "client:<client_id>"}`. So `permits(..., agents=False)`
  refuses it what only the user may do, as it refuses an agent. The user
  sees a consent page naming the client, where it returns to, and what its
  tokens could do; the answer is remembered for 30 days.
- **Your own front end** (`first_party: true`) gets what the sign-in
  exchange gives: the user's full permissions, no consent page, no `act`.

[`examples/mcp_client_login`](examples/mcp_client_login) runs it end to
end with the MCP SDK's own OAuth client:

```bash
python -m examples.mcp_client_login.run
```

```
The MCP SDK's client opened /authorize with:
  client_id              desk-cli
  resource               http://127.0.0.1:53320/mcp
  scope                  orders:read
  code_challenge_method  S256

The order desk's audit log (mcp-gatehouse):
  list_orders   ok      for 'alice' via 'desk-cli'
  lookup_order  ok      for 'alice' via 'desk-cli'
  add_note      denied  for 'alice' via 'desk-cli'  policy: no grant for order.own.note
  cancel_order  denied  for 'alice' via 'desk-cli'  policy: no grant for order.own.cancel
```

`gatehouse-issuer check-resource https://mcp.example.com/mcp` checks that
the server's metadata and the issuer agree: the resource, the issuer, the
audience, PKCE, and a ceiling for every scope.

## Permissions

`[-]resource.scope.action[.field]`, for example `order.own.read`,
`-order.own.read.cost`, `invoice.org.*`.

- Scopes nest: `any` ⊇ `org` ⊇ `own`. A record is `own` if the token's
  `sub` owns it, `org` if it's in the token's `org`, else `any`. The token
  can't know who owns a record; `permits()` asks the record your loader
  returned.
- A trailing `*` reaches below (`order.*` is everything on orders); a `*` in
  the middle matches one segment. No field means every field.
- A denial (`-…`) always wins, whatever its specificity, at its scope and
  every narrower one.
- A call needs a grant covering every field; field denials take fields out
  of what `fields_allowed` and `redact` return.
- One pattern that doesn't parse rejects the whole token.

**A resource catalog** says what permissions may name. Once it lists one
resource, a pattern naming a resource, action or field it doesn't have is
refused when the config loads, so `-ordr.own.read.cost` can't quietly deny
nothing. `*` still matches anything, and the issuer's own resources
(`member`, `session`, `consent`, `policy`, `key`) are always there:

```yaml
resources:
  order:
    scopes: [own, org, any]      # which apply; a table nobody owns has only any
    owner_field: owner_id        # what decides own, for permits(owner=...)
    org_field: org_id
    actions: [read, create, update, delete, cancel]
    fields: [id, status, total, cost, owner_id, org_id]
```

You don't have to write it by hand: `gatehouse-issuer policy schema app`
reads the tables of a database named under `schema_sources:` and prints
them as resources, and the admin portal does the same with a preview.

The spec is [`spec/permissions.md`](spec/permissions.md), and
[`spec/vectors.json`](spec/vectors.json) is the test suite a port to any
other language has to pass (133 cases).

## Going to production

**Upstream.** Firebase:

```yaml
upstream:
  firebase: my-firebase-project
  session_claims: [signup_complete, agreement_version]   # what admission hooks may read
```

Any OIDC provider: `oidc: https://login.example.com` with `client_id: …`
(the audience it puts in ID tokens). Discovery and JWKS are fetched and
cached; only asymmetric algorithms are accepted.

**Admission hooks** are Python callables, listed by import path
(`admission: ["myapp.hooks:agreement_v3"]`) or passed to `build_issuer`:

```python
from gatehouse_issuer.server import Admit, Reject

def agreement_v3(upstream_claims, member, stage):     # stage: "login" or "refresh"
    if upstream_claims.get("agreement_version", 0) >= 3:
        return Admit()
    return Reject("buyer agreement v3 not signed")
```

At refresh the claims are the ones stored at sign-in, so a stricter rule
ends old sessions at their next refresh, and the user signs in again with
fresh claims. A hook that raises, times out or returns anything but `Admit`
rejects.

**Keys.** Outside dev mode the issuer won't start without a key file:

```bash
gatehouse-issuer keys init --config issuer.yaml
```

Rotate on a schedule with `keys rotate` (the new key is published one JWKS
cache period before it signs) and `keys prune` (drops keys whose tokens have
all expired). The emergency runbook is in [SECURITY.md](SECURITY.md#keys).

**Docker.**

```bash
docker build -t gatehouse-issuer .
docker run --rm -v $PWD/issuer.yaml:/etc/gatehouse-issuer/issuer.yaml:ro \
  -v gatehouse-issuer-data:/var/lib/gatehouse-issuer gatehouse-issuer keys init
docker run -p 8000:8000 -v $PWD/issuer.yaml:/etc/gatehouse-issuer/issuer.yaml:ro \
  -v gatehouse-issuer-data:/var/lib/gatehouse-issuer gatehouse-issuer
```

The image runs as an unprivileged user, keeps keys and the session store in
the volume (mode 0600), and has a health check on `/healthz`. It installs
the `[server]` extra. For Postgres or Cloud KMS, name the extras when you
build: `docker build --build-arg EXTRAS=server,postgres,gcp-kms -t gatehouse-issuer .`

**Sessions.** `gatehouse-issuer sessions list`, `sessions revoke SID`,
`sessions revoke-member ID`. Revocation stops refreshes and agent exchanges
at once; access tokens already out expire within 5 minutes. The full table
is in [SECURITY.md](SECURITY.md#revocation-latency).

**Membership** lives in the YAML (config as code), and the issuer re-reads
it when the file changes. A broken edit keeps the last good directory and
says so. With `membership: store`, members live in the store instead, for
apps where people sign up: seed it with `gatehouse-issuer members import
people.yaml`, then manage it with the admin API. Clients, agents,
audiences and OAuth scopes stay in the YAML either way.

**Sign-up.** Without anything else, a user who signs in upstream but isn't
a member is refused. With `membership: store`, `new_members:` lets them
join at their first sign-in instead, on every sign-in path:

```yaml
membership: store
new_members:
  groups: [customers]            # only groups marked assignable: true
  email_domains: [acme.com]      # optional: verified emails in these domains only
  org_from_claim: org_id         # optional: a claim your identity provider sets
```

A member who joins gets a random ID (`m-7k2q5x4w3c6v`) as their `sub`, so
switching identity providers later doesn't change it, and their verified
email in `metadata`, so the portal shows who it is. Your admission hooks
run first and see the member about to be made; one that rejects stores
nothing. Each join is audited as `member_joined`. Admins still come from
the YAML or the admin API: the portal's own sign-in never makes a member.

**Policy in the store.** With `policy: store` as well, the resource
catalog, groups and permission sets live in the store too, and admins edit
them in the portal. Every save is a revision that records who made it and
what changed, any revision can be restored, and replicas pick a save up
within 2 seconds. Seed it, and back it up, from the command line:

```bash
gatehouse-issuer policy import policy.yaml     # add or replace what the file names
gatehouse-issuer policy export > policy.yaml   # the newest revision, as YAML
gatehouse-issuer policy replace policy.yaml    # the file becomes the whole policy
gatehouse-issuer policy history
```

**Postgres.** `store: {postgres: postgresql://issuer@db.internal/issuer}`
(the password comes from `PGPASSWORD`, `~/.pgpass` or IAM, never the
config) shares sessions, codes, consents and members across replicas.

**Keys in Cloud KMS.** `keys: {gcp_kms: projects/P/locations/L/keyRings/R/cryptoKeys/K}`,
a CryptoKey that is `ASYMMETRIC_SIGN` with `EC_SIGN_P256_SHA256`. The
private key never leaves KMS; `keys init`, `rotate`, `revoke` and `prune`
work as with a key file.

**Strict mode**, for a validator that can't wait up to five minutes for a
revocation. There are two ways, and both fail closed.

- **The revocation list.** With `revocations: {enabled: true}`, the issuer
  serves a signed list of the sessions revoked, and the clients and agents
  removed, recently. A validator with a `RevocationList` polls it every 5
  seconds and refuses those tokens. The list is signed with the issuer's
  own key, so the validator still holds no secret. If its newest list is
  older than `max_stale` (30 s), it refuses every token:

  ```python
  from gatehouse_issuer import RevocationList

  verifier = IssuerTokenVerifier("https://auth.example.com", "https://mcp.example.com/mcp",
                                 revocations=RevocationList("https://auth.example.com"))
  ```

- **Introspection** (RFC 7662). The validator asks the issuer about each
  token after its own checks. For that it holds a key, as a `type: service`
  client with `introspects: [its audience]`:

  ```python
  from gatehouse_issuer import Introspector

  strict = Introspector("https://auth.example.com", client_id="orders-mcp", private_key=load_private_key("orders-mcp.pem"))
  verifier = IssuerTokenVerifier("https://auth.example.com", "https://mcp.example.com/mcp", introspect=strict)
  ```

The two can be combined; the list is checked first.

**Permission sets too big for a token.** A token over `tokens.max_bytes`,
or over a cookie's 3800 bytes in cookie mode, is refused at issuance.
Mark an audience `perms_by_reference` and its tokens name their permission
sets instead, with only the ceiling inline:

```yaml
audiences:
  - url: https://mcp.example.com/mcp
    perms_by_reference: true
  - https://api.example.com        # still inline, or refused if too big
```

Validators fetch the document for that version from
`/permission-sets/<v>` the first time they see it, check it against the
version's hash, and keep it. They need no configuration. The documents
are public, as the JWKS is, so anyone can read your permission sets. Every
validator of a marked audience must be this version or later; an older one
refuses those tokens.

**Cookie mode**, for a browser front end that shouldn't hold tokens in
JavaScript. Route the issuer and your services under one host, list the
front end in `cookies.clients`, and use `/cookie/sign-in`,
`/cookie/refresh` and `/cookie/sign-out` instead of `/token`. The access
token travels in an `HttpOnly` `__Host-` cookie; the refresh token in a
`__Secure-` cookie only the issuer's `/cookie` path sees. Services wrap
their ASGI app in `gatehouse_issuer.csrf.CookieBearer`, which refuses a
cross-site write before turning the cookie into a bearer token.

**The admin API.** Add `https://auth.example.com/admin` to `audiences` and
call `/admin/members`, `/admin/sessions`, `/admin/consents` and
`/admin/policy` with an access token for it. What a caller may do is a
permission like any other: `member.org.manage` lets an org admin manage
the members of their own org, and nobody else's. Members can be put only
in groups marked `assignable: true`. `PUT /admin/policy` takes the whole
policy and the revision it replaces, and answers 409 if someone saved
first, so automation can keep the policy in git.

**The admin portal.** `admin_ui: true` serves it at `/admin/ui/`:

- **Members**: find them by ID, subject, org, name or email; add, edit and
  delete them (with `membership: store`); revoke their sessions and
  consents. Each member's page shows what they can do, resource by
  resource and scope by scope, which fields are hidden from them, and how
  big their token is against the budget and the cookie limit.
- **Sessions**: every live session you may see, filtered by member or
  client, with a revoke button on each.
- **Access requests** (with `access_requests: true`, and `member.any.read`
  to see them): people who signed in at the identity provider but have no
  member entry. They're still refused, and see nothing new, but you no
  longer have to dig up their Firebase UID: pick an ID, groups and an org
  and approve, and they're a member; or dismiss them. Approving is checked
  as adding a member, by the org you choose. An email the provider didn't
  verify is marked, since anyone could have typed it.
- **Groups, permission sets and resources** (`policy.any.read` to see them,
  and with `policy: store`, `policy.any.manage` to change them). A set's
  page builds patterns from the catalog (pick a resource, then its scope,
  action and field), explains each one in words, flags one another already
  covers, and shows what the set allows. A resource's page shows the
  `permits()` call for each action.
- **Import from a database**: pick a source under `schema_sources:`, and
  each table becomes a resource with its columns as fields, `read`,
  `create`, `update` and `delete`, and the owner and org columns guessed
  (`owner_id`, `user_id`, `org_id`, `tenant_id`, ...). Untick or rename what
  you don't want; nothing is saved until you accept.
- **History**: every change, who made it and what it was, with restore.
- **Clients & agents** and **signing keys**, read-only (`policy.any.read`
  and `key.any.read`).

`policy.any.manage` can grant anything, so treat it as root. The portal
refuses a change that would take it from the admin making it, a group
anyone is still in, and a resource, action or field a set still uses.
Admins sign in through `/authorize`, so the portal needs `upstream.login`.
Their sessions last 30 minutes idle and 12 hours at most. The pages run no
JavaScript, every form is checked against the issuer's origin, and
deleting anything needs a ticked box.

**Reading a database's schema** for the catalog needs only a role that can
see it, and never a password in the config:

```yaml
schema_sources:
  app:
    postgres: postgresql://catalog_reader@db.internal/app   # PGPASSWORD or ~/.pgpass
    schema: public
  local:
    sqlite: ./app.db
```

Only table and column names are read, in a read-only transaction with a
5-second timeout; SQLite files are opened read-only.

**Access requests** are off by default, because they keep a little about
people who aren't members:

```yaml
admin_ui: true
access_requests: true
```

When someone the upstream signed in isn't a member, the issuer keeps their
upstream `iss` and `sub`, the `email`, `email_verified` and `name` their ID
token carries, and the app they tried, one entry per person, for 7 days
after they last tried, and at most 200 (the oldest seen goes first, and
`access_request_dropped` is audited). Approving creates the member
(`member_saved`, reason `approved from an access request`); dismissing
writes `access_request_dismissed`. With `membership: yaml`, the portal
shows the entry to paste into `members:` instead. The admin API has the
same: `GET /admin/access-requests`, `POST
/admin/access-requests/{id}/approve` (the body of `PUT /admin/members/{id}`,
plus `id`) and `DELETE /admin/access-requests/{id}`.

## Embed it in your own app

`gatehouse-issuer serve` is a few lines over the library. To run the issuer
in your own process, with hooks (here `agreement_v3`, from above) and an
audit sink in code:

```python
import logging
import uvicorn
from gatehouse_issuer.server import CallableSink, build_issuer, create_app, load_config

config = load_config("issuer.yaml")   # load_config("issuer.yaml", dev=True) for the dev upstream
issuer = build_issuer(config, hooks=[agreement_v3], audit=CallableSink(logging.getLogger("issuer.audit").info))
app = create_app(issuer)              # a Starlette app
uvicorn.run(app, host="127.0.0.1", port=8000, access_log=False, log_level="warning",
            proxy_headers=False, server_header=False)
```

`hooks=` adds to the hooks the config names. `audit=` replaces the config's
`audit.jsonl`: `CallableSink` hands each event to a function, and
`JsonlSink("issuer-audit.jsonl")` appends JSON lines to a file. `store=` and
`upstream=` take your own store and identity provider in the same way: the
protocols are exported from `gatehouse_issuer.server`, and
[`server/store.py`](src/gatehouse_issuer/server/store.py) says which parts of
a store each feature needs.

Those are the CLI's uvicorn settings. The access log is off because it
records URLs, and a token must never reach a log. Proxy headers are off
because the issuer reads `X-Forwarded-For` itself, and only from
`trusted_proxies`. And no `Server` header names the software.

Mounted under a path, `issuer:` includes the path (`https://example.com/auth`
for `Mount("/auth", app)`), and every endpoint is below it, the metadata at
`/auth/.well-known/oauth-authorization-server` included. RFC 8414 puts the
metadata at `/.well-known/oauth-authorization-server/auth`, outside the
mount, so the host app routes that path itself:

```python
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

async def issuer_metadata(request):
    return JSONResponse(issuer.metadata())

host = Starlette(routes=[Route("/.well-known/oauth-authorization-server/auth", issuer_metadata),
                         Mount("/auth", app=app)])
```

## Configuration

Everything has a secure default; this is the full list.

| Key | Default | |
|---|---|---|
| `issuer` | required | the public URL; https (http only to localhost, or with `--dev`) |
| `upstream` | required | `firebase: <project>`, `oidc: <url>` + `client_id`, or `dev: true` |
| `upstream.session_claims` | `[]` | upstream claims stored with the session, for admission hooks |
| `upstream.login` | off | how `/authorize` signs users in: `{private_key_file \| client_secret_file, client_id, scopes}` for OIDC, `{handoff: <url>}` for a page you host; the dev form with `--dev` |
| `scopes` | | OAuth scope → its permission ceiling |
| `client_metadata` | off | `audiences` (required to turn it on), `scopes`, `allow_hosts`, `tokens` for clients with a metadata document |
| `authorize.default_scopes` | `[]` | used when a client that isn't first-party asks for none |
| `authorize.consent_days` | 30 | how long a consent is remembered; 0 asks every time |
| `admission` | `[]` | hooks, as `module:function` |
| `audiences` | required | every service and MCP server tokens may be for: a URL, or `{url, perms_by_reference: true}` for one whose tokens may name their permission sets |
| `clients` | | `type: public` (sign-in, refresh; with `redirect_uris`, `/authorize`, plus `first_party`, `name`, `ceiling`, `tokens`) or `type: service` (`client_credentials`, with `jwk`/`jwks`/`jwks_url`, `groups`, `org`, `introspects`) |
| `agents` | | `audience`, `resources`, `ceiling`, `needs_user_pin` (patterns cut unless the user pinned the token), `scopes`, and the agent's public key |
| `groups`, `permission_sets`, `members` | | who may do what; members have `id`, `sub_from_upstream`, `groups`, `org`, `metadata`; a group is a list of sets, or `{sets: [...], assignable: true}` |
| `resources` | | the catalog: per resource `scopes`, `actions`, `fields`, `owner_field`, `org_field`, `description`; once it lists one, patterns must name what it has |
| `membership` | `yaml` | `store` keeps members in the store, for the admin API |
| `new_members` | off | with `membership: store`, users join at first sign-in: `groups` (assignable only), optional `email_domains` and `org_from_claim` |
| `policy` | `yaml` | `store` keeps `resources`, `groups` and `permission_sets` in the store, edited in the admin portal; needs `membership: store` |
| `schema_sources` | | databases whose schemas the portal and `policy schema` may read: `{postgres: <dsn>, schema}` or `{sqlite: <path>}` |
| `tokens.access_seconds` | 300 | access-token lifetime |
| `tokens.agent_seconds` | 300 | agent-token lifetime (never past the user's token) |
| `tokens.refresh_idle_seconds` | 3600 | a session ends this long after its last refresh |
| `tokens.session_max_seconds` | 2592000 | and after 30 days whatever happens |
| `tokens.refresh_grace_seconds` | 5 | concurrent refreshes inside this window share a rotation |
| `tokens.leeway_seconds` | 30 | clock skew |
| `tokens.max_bytes` | 8192 | the size budget; a bigger token is refused at issuance |
| `keys.file` | `<data_dir>/keys.json` | |
| `keys.gcp_kms` | | a Cloud KMS CryptoKey instead of the key file |
| `keys.jwks_cache_seconds` | 300 | JWKS `Cache-Control`, and the rotation lead time |
| `store.sqlite` | `<data_dir>/issuer.db` | |
| `store.postgres`, `store.schema` | | Postgres instead (no password in the DSN) |
| `cookies.clients`, `cookies.origins` | off | cookie mode's front ends, and the origins accepted without `Sec-Fetch-Site` |
| `revocations.enabled` | `false` | serve the revocation list at `/revocations`, for strict-mode validators |
| `admin_ui` | `false` | the admin console at `/admin/ui/`; needs `<issuer>/admin` in `audiences`, `upstream.login`, and an https issuer |
| `access_requests` | `false` | keep sign-ins refused for having no member entry, for an admin to approve; needs `admin_ui` |
| `data_dir` | `.gatehouse-issuer` beside the config, or `$GATEHOUSE_ISSUER_DATA_DIR` | with `--dev`, its `dev/` folder |
| `audit.jsonl` | `-` (stdout) | |
| `rate_limits.per_ip`, `.per_client` | 60 and 120 a minute | token buckets, per process |
| `trusted_proxies` | `[]` | whose `X-Forwarded-For` counts |

## Endpoints

| | |
|---|---|
| `GET /.well-known/oauth-authorization-server` | metadata (RFC 8414); also at `/.well-known/openid-configuration` |
| `GET /.well-known/jwks.json` | public keys |
| `POST /token` | token exchange (sign-in, agents), `refresh_token`, `client_credentials` |
| `POST /revoke` | RFC 7009: a refresh or access token ends its session |
| `POST /introspect` | RFC 7662, for strict-mode validators |
| `GET /authorize` | the authorization code flow, with `upstream.login` set; also `/authorize/callback`, `/authorize/complete`, `/authorize/continue`, `/authorize/consent`, `/authorize/dev` |
| `POST /cookie/sign-in`, `/cookie/refresh`, `/cookie/sign-out` | cookie mode |
| `/admin/members`, `/admin/sessions`, `/admin/consents`, `/admin/policy`, `/admin/access-requests` | the admin API, with `<issuer>/admin` in `audiences` |
| `GET /admin/ui/` | the admin console, with `admin_ui: true` |
| `GET /revocations` | the signed revocation list, with `revocations.enabled` |
| `GET /permission-sets/<v>` | a permission-set document by version, when an audience takes sets by reference |
| `GET /healthz` | signing key, store and directory |

## Not yet

Nothing is released yet. 0.1.0 publishes the Python and npm packages
together. Dynamic client registration isn't planned (the MCP spec
deprecated it). AWS KMS and Vault Transit fit the `KeyBackend` protocol
when they're wanted.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) sets up a dev environment, runs the
tests and the lint, and says where things are.

## Who built this

[Nick George](https://nickgeorgeai.com), who also builds mcp-gatehouse.

## License

[MIT](LICENSE)
