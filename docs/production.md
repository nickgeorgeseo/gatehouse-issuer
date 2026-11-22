# Going to production

What changes between the [quickstart](../README.md#five-minute-quickstart)
and a deployment: your identity provider, keys, where state lives, and the
optional modes. Every key is listed in the
[reference](reference.md#configuration); managing people and policy once it
runs is in [administering it](admin.md).

## The upstream identity provider

Firebase:

```yaml
upstream:
  firebase: my-firebase-project
  session_claims: [signup_complete, agreement_version]   # what admission hooks may read
```

Any OIDC provider: `oidc: https://login.example.com` with `client_id: …`
(the audience it puts in ID tokens). Discovery and JWKS are fetched and
cached; only asymmetric algorithms are accepted.

## Admission hooks

Admission hooks are Python callables, listed by import path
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

## Keys

Outside dev mode the issuer won't start without a key file:

```bash
gatehouse-issuer keys init --config issuer.yaml
```

Rotate on a schedule with `keys rotate` (the new key is published one JWKS
cache period before it signs) and `keys prune` (drops keys whose tokens have
all expired). The emergency runbook is in [SECURITY.md](../SECURITY.md#keys).

## Docker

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

## Sessions

`gatehouse-issuer sessions list`, `sessions revoke SID`, `sessions
revoke-member ID`. Revocation stops refreshes and agent exchanges at once;
access tokens already out expire within 5 minutes. The full table is in [SECURITY.md](../SECURITY.md#revocation-latency).

## Members and sign-up

Membership lives in the YAML (config as code), and the issuer re-reads it
when the file changes. A broken edit keeps the last good directory and says
so. With `membership: store`, members live in the store instead, for apps
where people sign up: seed it with `gatehouse-issuer members import
people.yaml`, then manage it with the [admin API](admin.md#the-admin-api).
Clients, agents, audiences and OAuth scopes stay in the YAML either way.

Without anything else, a user who signs in upstream but isn't a member is
refused. With `membership: store`, `new_members:` lets them join at their
first sign-in instead, on every sign-in path:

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

## Postgres

`store: {postgres: postgresql://issuer@db.internal/issuer}` (the password
comes from `PGPASSWORD`, `~/.pgpass` or IAM, never the config) shares
sessions, codes, consents and members across replicas.

## Keys in Cloud KMS

`keys: {gcp_kms: projects/P/locations/L/keyRings/R/cryptoKeys/K}`, a
CryptoKey that is `ASYMMETRIC_SIGN` with `EC_SIGN_P256_SHA256`. The
private key never leaves KMS; `keys init`, `rotate`, `revoke` and `prune`
work as with a key file.

## Strict mode

Strict mode is for a validator that can't wait up to five minutes for a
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

## Permission sets too big for a token

A token over `tokens.max_bytes`, or over a cookie's 3800 bytes in cookie
mode, is refused at issuance. Mark an audience `perms_by_reference` and its
tokens name their permission sets instead, with only the ceiling inline:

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

## Cookie mode

Cookie mode is for a browser front end that shouldn't hold tokens in
JavaScript. Route the issuer and your services under one host, list the
front end in `cookies.clients`, and use `/cookie/sign-in`,
`/cookie/refresh` and `/cookie/sign-out` instead of `/token`. The access
token travels in an `HttpOnly` `__Host-` cookie; the refresh token in a
`__Secure-` cookie only the issuer's `/cookie` path sees. Services wrap
their ASGI app in `gatehouse_issuer.csrf.CookieBearer`, which refuses a
cross-site write before turning the cookie into a bearer token.
