# gatehouse-issuer

[![CI](https://github.com/nickgeorgeseo/gatehouse-issuer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nickgeorgeseo/gatehouse-issuer/actions/workflows/ci.yml)

**A token issuer for [mcp-gatehouse](https://github.com/nickgeorgeseo/mcp-gatehouse),
and for any service that validates JWTs.** It mints short-lived, narrowly
scoped access tokens. Your services and MCP servers only validate them,
offline, from a public JWKS: none of them holds a key that could mint one.

<!-- PyPI doesn't resolve relative paths: make these two absolute URLs before 0.1.0 goes to PyPI. -->
<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/social/architecture.png">
  <img src="docs/social/simple.gif" alt="How gatehouse-issuer works: alice signs in to your app, whose token is good only at your agent backend. The agent backend trades it at the issuer for a token of its own: good only at one MCP server, limited to what alice and the agent both may do, and gone in 5 minutes. The MCP server checks it offline. The bullets below walk through it.">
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

**1. A config.**

```bash
gatehouse-issuer init
```

It writes `issuer.yaml`: an issuer at `http://localhost:8000`, the fake
IdP, one client (`web`), one MCP server (`http://localhost:9000/mcp`) and
one member, alice. It never overwrites a file.

**2. Run the issuer.**

```bash
gatehouse-issuer serve --dev
```

It generates a signing key, opens a SQLite store under `.gatehouse-issuer/dev/`
(dev mode's own, so nothing from it is used without `--dev`), and writes one
audit line per token to stdout. It runs in the foreground, so
run the next steps in a second terminal, in the same directory.

If port 8000 is taken, pick another and use it wherever 8000 appears:
`gatehouse-issuer init --port 8765` puts it in the config's `issuer:`,
`serve` takes the same `--port`, and the URLs below change too. They must
match, because validators fetch the keys from the `issuer:` URL. (`init`
won't write over the first `issuer.yaml`, so delete it first.) Without
`--config`, every command reads `$GATEHOUSE_ISSUER_CONFIG`, else
`issuer.yaml`.

**3. Sign alice in.**

```bash
export ACCESS_TOKEN=$(gatehouse-issuer dev token alice@dev --dev)
```

The fake IdP signs an ID token for alice, and the running issuer exchanges
it at `/token` for an access token, as it would for your front end. The
command prints the access token and nothing else. If nothing answers on
the issuer's port, or something else has it, it says so instead.

<details>
<summary>What these did</summary>

`init` wrote this `issuer.yaml`:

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

`dev token` got an ID token from the fake IdP, the one `dev id-token`
prints, and exchanged it at `/token` (RFC 8693), as this curl does:

```bash
ID_TOKEN=$(gatehouse-issuer dev id-token alice@dev --dev)
curl -s localhost:8000/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  -d client_id=web -d resource=http://localhost:9000/mcp \
  --data-urlencode "subject_token=$ID_TOKEN"
```

The issuer answers with a token pair, and `dev token` keeps the access
token:

```json
{"access_token": "eyJ0eXAiOiJhdCtqd3Qi…", "token_type": "Bearer", "expires_in": 300,
 "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "refresh_token": "gir_…"}
```

The session and the refresh token are real, and the issuer writes the
audit line. With more than one public client or audience in the config,
`--client` and `--resource` say which.

</details>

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
`pip install "gatehouse-issuer[gatehouse]"`. Save this as `server.py`. The
orders are a stand-in for your app's own records:

```python
from dataclasses import dataclass
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import AccessTier, AuditLog, ConditionalWrite, Gatehouse, Load, Policy, terminal_approver

from gatehouse_issuer.gatehouse import IssuerTokenVerifier, permits, redact


@dataclass
class Order:      # your app's own record
    id: str
    owner: str    # the member who owns it: the "own" in order.own.read
    status: str
    total: int
    cost: int     # what it cost you: buyers have -order.own.read.cost


ORDERS = {"4417": Order("4417", "alice", "open", 812, 530), "4420": Order("4420", "dana", "open", 99, 61)}


def load_order(order_id: str) -> Order | None:
    return ORDERS.get(order_id)


verifier = IssuerTokenVerifier("http://localhost:8000", "http://localhost:9000/mcp", dev=True)
mcp = MCPServer("orders", token_verifier=verifier, auth=verifier.auth_settings())
gatehouse = Gatehouse(mcp, policy=Policy(approver=terminal_approver),
                      audit=AuditLog(path="audit.jsonl"), consistency=ConditionalWrite())


@gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read", owner="owner"))
def lookup_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> dict:
    """Look up one of your orders."""
    return redact(order, None, "order", "read", owner="owner")   # drops cost


@gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=permits("order", "cancel", owner="owner"))
def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str:
    """Cancel one of your orders, once a person at this server's terminal says yes."""
    order.status = "cancelled"
    return f"{order.id} cancelled"


mcp.run(transport="streamable-http", port=9000)
```

Run it in a third terminal, with `python server.py`. Then, in the
terminal with `ACCESS_TOKEN`, save this as `call.py`. It calls the server
as alice, with her token from step 3:

```python
import asyncio
import os

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

CALLS = [("lookup_order", "4417"), ("lookup_order", "4420"), ("cancel_order", "4420")]


async def main() -> None:
    headers = {"Authorization": f"Bearer {os.environ['ACCESS_TOKEN']}"}   # alice's token, from step 3
    async with httpx2.AsyncClient(headers=headers) as http:
        async with Client(streamable_http_client("http://localhost:9000/mcp", http_client=http)) as client:
            for tool, order_id in CALLS:
                result = await client.call_tool(tool, {"order_id": order_id})
                print(f"{tool} {order_id}:", result.content[0].text)


asyncio.run(main())
```

`python call.py` prints:

```
lookup_order 4417: {
  "id": "4417",
  "owner": "alice",
  "status": "open",
  "total": 812
}
lookup_order 4420: Error executing tool lookup_order: 'lookup_order' is not permitted for this caller.
cancel_order 4420: Error executing tool cancel_order: 'cancel_order' is not permitted for this caller.
```

Alice reads her own order without `cost`, and dana's 4420 is refused both
ways. The caller hears only that it isn't permitted; the server's
`audit.jsonl` names the user and the client from the token, and says why:

```json
{"tool": "cancel_order", "outcome": "denied", "reason": "policy: has order.own.cancel; order 4420 belongs to someone else",
 "caller": {"client_id": "web", "subject": "alice", "issuer": "http://localhost:8000", "scopes": []}, …}
```

Change `CALLS` to `[("cancel_order", "4417")]` and run `call.py` again:
alice may cancel her own order, so the server's terminal asks you to
approve it first. Say yes and `call.py` prints `cancel_order 4417: 4417
cancelled`; with no one at that terminal, mcp-gatehouse refuses it. The token lasts 5 minutes; if a call says the token is
expired, step 3 gets a new one.
[`examples/order_desk_http`](examples/order_desk_http) is the same server
with an agent calling it on alice's behalf.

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

## Words used here

Two words mean one thing in a permission and another in OAuth: resource
and scope. The rest are this project's own.

| Word | Here |
|---|---|
| **member** | a person the issuer mints tokens for: an `id` (every token's `sub`), the subject at the upstream it maps from, groups, and an optional `org`. Signing in upstream isn't enough: a user must be a member, or join as one with `new_members`. |
| **upstream** | your identity provider: Firebase, Auth0, any OpenID Connect provider. It says who signed in; the issuer decides what they get. |
| **audience**, or **resource** in a request | the service or MCP server a token is for, by URL: its `aud`, asked for with `resource` (RFC 8707). Every other audience refuses it. |
| **resource** in a permission | the kind of record: `order` in `order.own.read`. Nothing to do with the URL above. |
| **scope** in a permission | whose records: `own`, `org` or `any`. `order.own.read` reads the caller's own orders. |
| **OAuth scope** | a word a client asks for at `/authorize`, such as `orders:read`. Each maps to a ceiling. Nothing to do with `own`, `org` and `any`. |
| **permission set**, **group** | a named list of permissions, and a named list of sets. A member's permissions are their groups' sets together, denials still winning. |
| **ceiling** | the most a token may hold, set on an agent, a client or an OAuth scope. An agent's token holds the user's permissions ∩ the agent's ceiling. |
| **pin** | `authorization_details` (RFC 9396) narrowing a token to named records and actions: cancel order 4418, and nothing else. |
| **`act`** | the claim naming who acts for the user: an agent, or a client that isn't first-party. `permits(..., agents=False)` refuses those tokens. |
| **first-party** | your own front end (`first_party: true`): at `/authorize` it gets the member's full permissions, no consent page and no `act`. |
| **session** | one sign-in: the refresh tokens it rotates through, and every agent token exchanged from its access tokens. Revoking it stops its refreshes and exchanges at once; tokens already out expire within 5 minutes. |
| **admission hook** | a function of yours that can refuse a user at sign-in and at every refresh. |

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

## Where to go next

| | |
|---|---|
| [Going to production](docs/production.md) | your identity provider, admission hooks, keys, Docker, Postgres, Cloud KMS, members and sign-up, strict mode, cookie mode |
| [Administering it](docs/admin.md) | policy in the store, the admin API, the admin portal, access requests |
| [Embed it in your own app](docs/embedding.md) | the issuer inside your own process, with hooks and an audit sink in code |
| [Reference](docs/reference.md) | every config key and every endpoint |
| [SECURITY.md](SECURITY.md) | what's checked, what's trusted, and the key and revocation runbooks |
| [`spec/`](spec) | the token format and the permission language, for a port to another language |
| [`docs/design.md`](docs/design.md) | the design, and every decision taken on it |

## Reviewing the code

The parts a token's safety rests on are about 2,900 of the package's
14,200 lines. Read [SECURITY.md](SECURITY.md) first, for what's checked and
what's trusted, then these:

| File | What it decides |
|---|---|
| [`validator.py`](src/gatehouse_issuer/validator.py) | every check a service makes on a token, in the order [`spec/tokens.md`](spec/tokens.md) lists them |
| [`permissions.py`](src/gatehouse_issuer/permissions.py) | the permission language: matching, denials, intersection |
| [`gatehouse.py`](src/gatehouse_issuer/gatehouse.py) | `permits()` and `redact()`: `own` and `org` decided from the record your loader returned |
| [`server/issuer.py`](src/gatehouse_issuer/server/issuer.py) | minting: what goes into a token, the size budget, the token response |
| [`server/grants/exchange.py`](src/gatehouse_issuer/server/grants/exchange.py), [`pins.py`](src/gatehouse_issuer/server/grants/pins.py) | sign-in and an agent's exchange: the audience, the ceiling, `act`, pins and `needs_user_pin` |
| [`server/grants/refresh.py`](src/gatehouse_issuer/server/grants/refresh.py), `rotate_refresh` in [`server/store.py`](src/gatehouse_issuer/server/store.py) | rotation, reuse detection, the grace window |
| [`server/client_auth.py`](src/gatehouse_issuer/server/client_auth.py) | `private_key_jwt`, how agents and services prove who they are |
| [`server/authorize/__init__.py`](src/gatehouse_issuer/server/authorize/__init__.py), [`server/joining.py`](src/gatehouse_issuer/server/joining.py) | `/authorize` (PKCE, the browser binding, consent), and who a sign-in is for |

[CONTRIBUTING.md](CONTRIBUTING.md#where-things-are) maps the rest.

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
