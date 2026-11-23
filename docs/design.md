# Open-source token issuer for mcp-gatehouse: design review

**Status:** Design, 2026-11-16. Open questions decided the same day (see [Decisions](#decisions)). Phases 1, 2 and 3 are built; see the [CHANGELOG](../CHANGELOG.md).
**Name:** `gatehouse-issuer` (MIT, Python), the GitHub repository's name. Check that the name is free on PyPI and npm before 0.1.0 is published.
**Based on:** `my_auth`, a private system built around Feb/Mar 2026, written down here from memory.

This document has four parts:

1. [The original system](#1-the-original-system-as-remembered), as remembered. It's kept so the reasoning can be traced.
2. [Gaps and problems](#2-gaps-and-problems-in-the-original) in that design, each with a recommendation.
3. [The proposed open-source design](#3-proposed-open-source-design), built so other people can adopt it easily.
4. [Decisions](#decisions) on the open questions, with the alternatives that were rejected.

---

## 1. The original system (as remembered)

### Core principle

The MCP server never issues tokens. One dedicated service issues them, and every other service, the MCP server included, only validates them.

### Architecture

- `my_auth` is a private library used across all services.
- Each endpoint is deployed as its own Google Cloud Run service.
- A single **issuer service** mints tokens. All other services only validate.
- Every protected service is wrapped in a parameterless decorator that runs `my_auth` validation.
- Each endpoint declares a `permissions` object, and `my_auth` checks it against the caller's token:

  ```json
  { "resource": [], "admin": [], "actions": [] }
  ```

```mermaid
flowchart TD
    FE[Frontend<br/>Checks custom claims] -->|Login| FB[Firebase Auth<br/>Issues ID token]
    FE --> PS[Protected service<br/>Decorator checks JWT]
    PS -->|Missing or expired| IS[Issuer service<br/>Mints and refreshes]
    IS -->|New tokens| PS
    IS -->|Lookup by user| MS[(Membership<br/>Groups, permission sets)]
    PS -->|my_auth token| MCP[Agent / MCP server<br/>Validates every call]
    SM[(Secret Manager<br/>Shared signing secret)] -.-> PS
    SM -.-> IS
    SM -.-> MCP
```

### Tokens

| Token | Format | Lifetime | Notes |
|---|---|---|---|
| Access token | JWT (HS256) | 5 minutes | Carries the user's fully resolved permission list. Validated on every request. |
| Refresh token | (not recorded) | 1 hour | Rotated: each refresh issues a new refresh token. |

- **Signing:** One shared secret in Google Secret Manager. The issuer uses it to sign, and every other service uses it to verify.
- **Key rotation:** Rotating the secret in Secret Manager propagates to all services.
- **Storage:** Tokens are kept in an httpOnly cookie, which frontend JavaScript can't read or modify.
- **Revocation:** Tokens can be revoked before they expire. The mechanism wasn't recorded.

### Auth flow

1. The user logs in with Firebase Auth and receives a Firebase ID token.
2. The frontend checks the token's custom claims to confirm the user has:
   - completed the signup flow
   - signed the current version of the buyer agreement
3. On the first call to a protected service, the issuer service:
   - rejects the request if the custom claims aren't valid (no `my_auth` token is issued),
   - looks up the user's membership using the Firebase identity,
   - resolves their effective permissions,
   - mints the access and refresh tokens, with the resolved permissions embedded in the access token.
4. On each request, the backend validates the access token when it reaches the endpoint. If the token has expired, the backend calls the refresh service itself, so the frontend never handles refresh.
5. If the refresh token has expired (after an hour without activity), the user re-authenticates with Firebase silently and a new token pair is issued.

### Agent chat sessions

- Opening a chat session with the agent is a call to a protected service.
- The `my_auth` token is validated on **every message and every tool call**, not only when the session starts.
- When the agent calls tools, the MCP server receives the user's `my_auth` token. It validates the token but never issues one.

### Permission model

Format: `resource.scope.action.field`

- **Scopes:** `own`, `org`, `any`
- **Wildcards** grant broadly: `order.own.read.*`
- **Explicit denials**, prefixed with `-`, carve out exceptions: `-order.own.read.cost`
- **Denial always wins**, whatever its specificity. `-order.own.read.*` blocks `order.own.read.status` even when `order.own.read.status` is granted explicitly.

| Entity | Contains |
|---|---|
| Permission set | Individual permissions (`resource.scope.action.field`) |
| Group | One or more permission sets |
| Membership | `user_id`, groups, company, other metadata |

Effective permissions are the union of every permission set across the user's groups, with any denial overriding any grant. The resolved list is embedded in the access token when it's minted.

---

## 2. Gaps and problems in the original

Ordered by how much they matter for an open-source release. Each one ends with a recommendation, and section 3 adopts all of them.

### Security

<a id="g1"></a>**G1. A shared HS256 secret lets every validator mint tokens.**
Every service that verifies holds the signing secret, the MCP server included. So "only the issuer mints" is a convention, not something the cryptography enforces. An MCP server is the service most exposed to prompt injection and untrusted tool output, so it's the worst place to hold a key that can mint a token for any user with any permissions. An open-source project can't ask strangers to trust that convention.
→ **Recommendation:** Sign asymmetrically (ES256 by default, with RS256 available). Only the issuer holds the private key. Validators fetch public keys from `/.well-known/jwks.json`, so they have nothing to configure and nothing secret to hold.

<a id="g2"></a>**G2. Key rotation breaks tokens that are in flight.**
If rotating replaces the one secret, every token signed with the old secret fails at once, and services that cache the secret disagree until their caches refresh.
→ **Recommendation:** Give every key a `kid`, and publish the current key and the next one in the JWKS. Rotate on a schedule: add the new key, wait one JWKS cache period, start signing with it, then drop the old key once the longest-lived access token signed with it has expired. Document a separate runbook for an emergency rotation after a key compromise.

<a id="g3"></a>**G3. There's no audience, so a token is valid at every service.**
A token sent to one service, logged by it, or stolen from it can be replayed against any other service, the MCP server included. The MCP authorization spec requires MCP servers to accept only tokens issued for them (RFC 8707 resource indicators) and forbids passing a token through to a downstream service. Forwarding "the user's `my_auth` token" to the MCP server is exactly that passthrough.
→ **Recommendation:** Every token carries `aud`, and every validator checks it. The agent never forwards the user's token. It exchanges it for a separate token whose audience is the MCP server ([G9](#g9)).

<a id="g4"></a>**G4. Revocation is undefined.**
Access tokens last 5 minutes and are validated offline, so they can't be revoked one at a time without a lookup. That's acceptable if it's a stated decision. What's missing is everything around it: revoking a refresh token, detecting a stolen one, and deciding what "log out everywhere" means.
→ **Recommendation:**
- Refresh tokens are opaque random strings, stored hashed, and grouped into a **session** (`sid`).
- Rotating a refresh token retires the old one. If a retired token is presented again outside a short grace window, that's treated as theft, and the whole session is revoked (refresh token reuse detection, from the OAuth 2.1 security BCP).
- Revoking a session or a user kills all their refresh tokens. Their access tokens die within 5 minutes.
- Optional strict mode for high-risk validators: a small revoked-`sid` list that validators poll or receive by push. This is off by default.

<a id="g5"></a>**G5. Permission changes don't take effect immediately.**
Permissions are baked into the access token, so a change applies at the next refresh, up to 5 minutes later. That's a reasonable default, but it has to be written down.
→ **Recommendation:** Document "permission changes apply within one access-token lifetime." When a change must apply now (offboarding, a security incident), revoke the user's sessions ([G4](#g4)). mcp-gatehouse helps on its own here: it loads the record on every call, so ownership and record state are always current, even when the permission list in the token is up to 5 minutes old.

<a id="g6"></a>**G6. Cookies have unstated requirements.**
- **CSRF:** A cookie is sent automatically, so every state-changing endpoint needs `SameSite=Lax` or `Strict` plus a CSRF defence (a double-submit token or an Origin check).
- **Domains:** Each Cloud Run service has its own `*.run.app` hostname, and browsers won't send a cookie to a different hostname. The original setup presumably sat behind a custom domain or load balancer, but that wasn't recorded.
- **Size:** Browsers cap a cookie at about 4 KB. A fully resolved, field-level permission list can exceed that ([G11](#g11)).
- **MCP clients aren't browsers.** Claude Code, Cursor and other MCP clients send `Authorization: Bearer`. They don't send cookies.
→ **Recommendation:** Make the bearer header the primary transport. Cookies become an optional mode for browser front ends, with `__Host-` prefixed cookies, CSRF protection built in, and a refresh cookie scoped to the issuer's refresh path so it isn't sent to every service.

<a id="g7"></a>**G7. Admission checks run in the frontend.**
The frontend checks custom claims for signup completion and the buyer agreement. That check is only UX: the issuer has to enforce it too, and the original design says it does. What's unclear is what happens to an existing session when the agreement version changes.
→ **Recommendation:** Run admission checks in the issuer, at login **and at every refresh**. Make them pluggable hooks ([section 3.4](#34-pluggable-pieces)), so "signed agreement v3" is one deployer's rule and not hard-coded.

### Flow and design

<a id="g8"></a>**G8. The refresh flow is ambiguous, and it races.**
"The backend calls the refresh service itself" means every protected service needs the refresh token, the issuer's address and logic to set cookies. When a page fires several requests at an expired token, each service refreshes in parallel, and with rotation all but one of them present a retired refresh token. That trips reuse detection ([G4](#g4)) or produces a set of competing new tokens. Step 3, where the issuer is invoked "on the first call to a protected service," is also unclear about who calls it and with what.
→ **Recommendation:** Clients talk to the issuer directly, and services only validate:
- To log in, the client exchanges its upstream ID token at the issuer's `/token` endpoint (RFC 8693 token exchange).
- When an access token expires, the service returns 401, and the client SDK refreshes once and retries. A grace window of a few seconds lets concurrent requests share one rotation.
- If the goal is that frontend code never handles refresh, a small client SDK (or an optional backend-for-frontend) hides it. Services stay pure validators.

<a id="g9"></a>**G9. The agent acts with the user's full power.**
The agent carries the user's own token, so a prompt-injected agent can do anything the user can do, for as long as the session lasts. mcp-gatehouse's documentation describes this threat ("allowed isn't the same as wanted") and expects narrow, short-lived tokens issued per task. This issuer is where those tokens come from.
→ **Recommendation:** Add a token-exchange grant for agents. The agent backend presents the user's access token as `subject_token` and its own credential as `actor_token`, and asks for `resource=<MCP server URL>` and, optionally, a subset of permissions. The issuer returns a token that:
- has the MCP server as its audience,
- carries an `act` claim naming the agent (RFC 8693), so policies and audit logs can tell "the agent acting for alice" from "alice",
- holds permissions equal to the *intersection* of the user's permissions and the agent's configured ceiling,
- can optionally carry `authorization_details` (RFC 9396) naming one record, so a token minted for "cancel order 4417" can't cancel order 4418,
- lives no longer than the user's token, and by default 5 minutes.

<a id="g10"></a>**G10. MCP clients can't connect directly.**
The original design supports only its own frontend and agent. To let a user add the MCP server to Claude Code, Cursor or VS Code, the issuer has to act as an OAuth 2.1 authorization server, as the MCP authorization spec requires: authorization code with PKCE, authorization server metadata (RFC 8414), and client registration (Client ID Metadata Documents, or dynamic client registration). The MCP server also has to publish protected resource metadata (RFC 9728) that points to the issuer.
→ **Recommendation:** Do this in phase 2. Design the claims and endpoints now so phase 2 adds grants without changing the token format.

<a id="g11"></a>**G11. Embedding fully resolved permissions doesn't scale.**
If "resolved" means wildcards are expanded into every field, the token grows with your schema. Even without expansion, a user in many groups can carry hundreds of strings.
→ **Recommendation:** Resolve without expanding. The token carries the merged grant and deny patterns, wildcards intact and duplicates removed, and validators evaluate them with the shared matcher ([3.3](#33-token-format-claims-spec)). Add a size budget (for example 8 KB per token), and fail at issuance with a clear error rather than issuing a token that some proxy will truncate. If a deployment exceeds the budget, the fallback is to carry permission-set IDs plus a version and have validators resolve them from a cached copy. That fallback is phase 2 at the earliest.

<a id="g12"></a>**G12. The permission language's semantics are underspecified.** Questions that a cross-language implementation must answer identically:
- Do scopes nest? Does `order.any.read` imply `org` and `own`? (Decided: yes, `any` ⊇ `org` ⊇ `own`. See [3.3](#33-token-format-claims-spec) for how denials interact with nesting.)
- Does `*` match only one segment, or the rest of the string? Is `order.*` valid? Is `*.own.read.*`?
- Does a permission with no field, such as `order.own.read`, mean every field, or the action itself without field access?
- What do "own" and "org" mean? The token can't know who owns a record. Only the server that loads the record can decide that, which is exactly what mcp-gatehouse's `Load` and policy do ([3.5](#35-mcp-gatehouse-integration)).
- Which org? Membership has a single "company." Can a user belong to several orgs and switch between them? (Recommended: one active org per token, carried as an `org` claim. Switching org means a new token.)
- Who enforces field-level permissions on output? A validator can say whether a call is allowed. Stripping `cost` from a response is a separate step that something has to run.
- Is `-` allowed in the middle of a pattern? Are segments case-sensitive? Which characters are allowed?
→ **Recommendation:** Write a short formal spec plus a shared **JSON file of test vectors** (pattern set, request, expected result), so every implementation, in any language, proves it agrees.

<a id="g13"></a>**G13. The endpoint `permissions` object is unexplained.**
`{ resource, admin, actions }` overlaps with the permission strings, and its semantics weren't recorded.
→ **Recommendation:** Drop it. Each endpoint or tool declares the permission it needs in the same language, for example `require("order", "cancel")`, and the scope is resolved against the record ([3.5](#35-mcp-gatehouse-integration)). Admin is a permission like any other (`member.org.manage`), not a separate axis.

<a id="g14"></a>**G14. Session lifetime is unclear.**
Firebase refresh tokens are long-lived and refresh silently, so step 5 means a session effectively never ends while the browser has Firebase state. "One hour of inactivity" then only means "go back to Firebase silently."
→ **Recommendation:** Make the policy explicit and configurable: an idle timeout (refresh-token lifetime), an absolute session maximum (for example 30 days), and re-login behaviour that depends on the upstream identity provider.

### Adoption

<a id="g15"></a>**G15. Everything is tied to one vendor:** Firebase for identity, Firestore-style membership storage, GCP Secret Manager and Cloud Run.
→ **Recommendation:** Every one of these becomes a pluggable piece with a sensible default ([3.4](#34-pluggable-pieces)).

<a id="g16"></a>**G16. A private library is the only way to validate.**
Other people's services might be written in Go, TypeScript or Rust.
→ **Recommendation:** Use only standards on the wire (a JWT, a JWKS, OAuth metadata), so any JWT library can validate a token. Ship a Python validator first, with first-class mcp-gatehouse support. Other languages need only a port of the permission matcher, and the test vectors ([G12](#g12)) make that safe.

<a id="g17"></a>**G17. Things that were never mentioned:** clock-skew leeway, `jti` for audit correlation, an audit log of issuance and revocation, rate limiting on `/token`, the issuer as a single point of failure (validation keeps working offline from a cached JWKS, but nobody can log in or refresh while the issuer is down), machine-to-machine callers (client credentials grant), and how to administer groups and permission sets.
→ **Recommendation:** Each of these is covered in section 3.

---

## 3. Proposed open-source design

### 3.1 Goals

1. **Five minutes to a working token.** One container, one config file, SQLite by default. `docker run`, point it at an OIDC provider, and get a token mcp-gatehouse accepts.
2. **Standards only on the wire.** Any JWT library validates its tokens. There's no proprietary protocol.
3. **Validators hold no secrets.** They need only the issuer's URL.
4. **mcp-gatehouse support out of the box.** A `TokenVerifier` and policy helpers that are one import away.
5. **Least privilege for agents** through token exchange, `act`, an agent permission ceiling, and optionally `authorization_details`.
6. **Fail closed**, like mcp-gatehouse: unknown claims, missing audiences, an unknown `kid` or a malformed permission all deny.
7. **Ready for hosting, without building it.** It ships self-host only, but nothing in it assumes one deployment per process: no global singletons, and keys, config and stores are scoped to an issuer instance. That keeps a hosted, multi-tenant version possible later without a rewrite.

**Non-goals:** It isn't an identity provider (no passwords or MFA; it delegates login upstream), not a policy engine for business rules (mcp-gatehouse policies decide on records), and not a user directory.

### 3.2 Components

```mermaid
flowchart LR
    U[User] -->|Login| IDP[Upstream OIDC IdP<br/>Firebase, Auth0, Google, Keycloak...]
    U --> APP[Frontend / client SDK]
    APP -->|Exchange ID token| ISS[Issuer<br/>token, JWKS, revoke, admin]
    ISS -->|Admission hooks| H[Deployer rules<br/>signup done, agreement signed]
    ISS --> ST[(Store<br/>members, groups, sets, sessions)]
    ISS --> KS[Key backend<br/>local file, GCP KMS, AWS KMS, Vault]
    APP -->|Bearer access token| SVC[Your services<br/>validate via JWKS]
    APP --> AG[Agent backend]
    AG -->|Token exchange<br/>subject_token + actor_token| ISS
    AG -->|MCP-audience token| MCP[MCP server<br/>mcp-gatehouse + verifier]
    SVC -.->|Fetch and cache JWKS| ISS
    MCP -.->|Fetch and cache JWKS| ISS
```

| Component | Ships as | Notes |
|---|---|---|
| Issuer server | Container image plus a Python package | Stateless apart from the store. Scales horizontally. |
| Validator library | `pip install gatehouse-issuer` | JWKS caching, claim checks, the permission matcher |
| mcp-gatehouse adapter | `pip install gatehouse-issuer[gatehouse]` | `TokenVerifier`, `permits()` policy, a `Scope` helper |
| Admin CLI | `gatehouse-issuer sessions`, `members` and `policy` | List and revoke sessions; import and list members, and import, export and replace the policy, when they live in the store. Config as code by default. |
| Permission spec plus test vectors | `spec/permissions.md` and `spec/vectors.json` | The contract any port has to pass |
| Client helper (optional) | A small JavaScript snippet or package | Refresh once on 401 and retry. Handles cookie mode. |

### 3.3 Token format (claims spec)

Access token: a JWT signed ES256, with header `typ: at+jwt` (RFC 9068) and a `kid`.

| Claim | Meaning | Required |
|---|---|---|
| `iss` | Issuer URL | yes |
| `sub` | User ID, stable and unique per issuer (not an email address) | yes |
| `aud` | The service or MCP server the token is for (its resource URL) | yes |
| `exp`, `iat`, `nbf` | Lifetime, 5 minutes by default | yes |
| `jti` | Unique token ID, for the audit trail | yes |
| `client_id` | The application the token was issued to | yes |
| `sid` | Session ID, used for revocation | yes |
| `scope` | Coarse OAuth scopes, space-separated (for gateways and mcp-gatehouse's `scopes=`) | optional |
| `org` | The active organisation or tenant | when multi-tenant |
| `perms` | Merged grant and deny patterns, unexpanded | yes (can be empty) |
| `perms_v` | Version of the permission language, starting at `1` | yes |
| `act` | `{ "sub": "agent:support-bot" }` when an agent acts for the user (RFC 8693) | exchange grant only |
| `authorization_details` | RFC 9396 objects that pin a token to specific records or actions | optional |

**Mapping to mcp-gatehouse**, whose `Caller` and `AuthorizationRequest` read these through the SDK's `AccessToken`: `client_id` → `client_id`, `sub` → `subject`, `scope` → `scopes`, `aud` → `resource`, and the full claim set (with `iss`, `act`, `perms`, `org`, `authorization_details`) → `claims`. With these, the audit log names the user, the client and the agent with no extra work.

**Permission language spec** (decided, 2026-11-16, designed fresh rather than copied from `my_auth`):

- Grammar: `[-]resource.scope.action[.field]`, segments `[a-z0-9_]+` or `*`, case-sensitive.
- `*` in the middle of a pattern matches exactly one segment. A `*` as the last segment matches that segment and everything below it, so `order.*` means everything on orders and `order.own.*` means every action and field on your own orders.
- Leaving out `field` grants the action on every field: `order.own.read` is the same as `order.own.read.*`. Field-level rules are opt-in, through denials such as `-order.own.read.cost`.
- Scopes nest: `any` ⊇ `org` ⊇ `own`.
- **The request's scope** is the narrowest scope the record falls into for this caller: `own` if the caller owns it, else `org` if it's in the caller's active org, else `any`.
- A grant matches when its scope covers the request's scope. So does a denial. That means `-order.own.cancel` blocks cancelling your own orders even if you hold `order.any.cancel`, and `-order.any.cancel` blocks cancelling every order. Denial always wins, as in the original design.
- Evaluation: a request is allowed if at least one grant matches **and no denial matches**. Specificity is ignored.
- A pattern that doesn't parse is a validation error for the whole token (fail closed), not a skipped line.

### 3.4 Pluggable pieces

Each one is a small Python protocol with a default implementation and one or two alternatives, so nobody has to fork the project:

| Piece | Default | Alternatives |
|---|---|---|
| Upstream identity | Any OIDC provider (discovery URL, client ID) | Firebase preset, Google, Auth0, Keycloak, a dev-mode fake for tests |
| Admission hooks | None | Python callables: `(upstream_claims, member) -> Admit \| Reject(reason)`. Run at login and at every refresh. |
| Membership store | SQLite | Postgres, Firestore. Read-only YAML for config as code. |
| Session store | Same as the membership store | Redis for high volume |
| Signing keys | A local key file, auto-generated in dev mode | GCP KMS, AWS KMS, Vault Transit. Secret Manager holds a private key, not a shared secret. |
| Audit sink | JSONL on stdout | OpenTelemetry, a callable. Same spirit as mcp-gatehouse's audit log. |

Example config for a first run:

```yaml
issuer: https://auth.example.com
upstream:
  oidc: https://securetoken.google.com/my-firebase-project
  client_id: my-firebase-project
audiences:
  - https://api.example.com
  - https://mcp.example.com
agents:
  support-bot:
    ceiling: ["order.own.read.*", "order.own.cancel"]
groups:
  buyers: [buyer-basic]
permission_sets:
  buyer-basic: ["order.own.read.*", "-order.own.read.cost", "order.own.cancel"]
members:
  - sub_from_upstream: "firebase-uid-123"
    groups: [buyers]
    org: acme
```

### 3.5 mcp-gatehouse integration

This is where the design pays off. The token says what kind of thing the user may do. mcp-gatehouse loads the record and decides whether this particular record falls inside that permission. Together they cover the scope check that the original design couldn't make from the token alone.

```python
from mcp_gatehouse import Gatehouse, AccessTier, Load
from gatehouse_issuer.gatehouse import IssuerTokenVerifier, permits, visible_scope

verifier = IssuerTokenVerifier(issuer="https://auth.example.com",
                               audience="https://mcp.example.com")

# "own" resolves to record.owner == caller.subject, and "org" to record.org == the org claim.
can_cancel = permits("order", "cancel", owner=lambda o: o.owner, org=lambda o: o.org_id)

@gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=can_cancel)
def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str: ...
```

- `IssuerTokenVerifier` implements the MCP SDK's `TokenVerifier`. It checks the signature against the JWKS, plus `iss`, `aud`, `exp` and `nbf` with leeway, and `typ`. It fills `AccessToken.subject`, `resource` and `claims`, so mcp-gatehouse's `Caller` and audit log are complete.
- `permits(resource, action, ...)` returns a mcp-gatehouse policy. It reads `request.claims["perms"]`, finds the scopes the caller holds for that action, and checks them against the loaded record. Its `Deny` reasons are specific ("has order.own.cancel; order 4418 belongs to someone else"), so the audit log explains each refusal.
- `visible_scope("order", "read")` returns a mcp-gatehouse `Scope` function for list tools: `own` → filter by subject, `org` → filter by org, `any` → no filter. Pair it with `authorize_items=permits(...)`.
- `fields_allowed("order", "read", record)` returns the fields the caller may see, and `redact(record, request, "order", "read")` strips the rest, so a tool can drop `cost` before it returns. mcp-gatehouse doesn't filter fields, so this is the tool's job, made a one-liner. It's opt-in per tool, so a tool that forgets leaks the field. Say so in the docs. If the helper proves useful, propose a generic output hook to mcp-gatehouse later so the gate can enforce it.
- If `authorization_details` is present, `permits()` also requires that it names the loaded record.
- `act` passes through to `request.claims`, so a policy can refuse destructive actions to agents while allowing them to the user directly.

### 3.6 Endpoints

Phase 1:

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` | Metadata (RFC 8414) |
| `GET /.well-known/jwks.json` | Public keys |
| `POST /token`, grant `urn:ietf:params:oauth:grant-type:token-exchange` | Upstream ID token → token pair. User token plus agent credential → MCP-audience token. |
| `POST /token`, grant `refresh_token` | Rotate with reuse detection |
| `POST /token`, grant `client_credentials` | Service-to-service callers |
| `POST /revoke` (RFC 7009) | Revoke a refresh token or a session |
| `GET /healthz` | Liveness and readiness |

Phase 2: `/authorize` (authorization code + PKCE, delegating login upstream), client registration, introspection (RFC 7662) for strict mode, and an admin API. The minimal admin UI moved to phase 3 (B22, B41).

### 3.7 Phases

1. **Phase 1, the core:** keys and JWKS, the claims spec, the permission spec and test vectors, the token-exchange and refresh grants, sessions and revocation, the SQLite and YAML stores, the OIDC upstream with a Firebase preset, admission hooks, the Python validator and mcp-gatehouse adapter, an end-to-end example running the mcp-gatehouse demo order desk on issuer tokens, a Docker image and docs.
2. **Phase 2, direct MCP clients:** the authorization code + PKCE flow, client registration, protected resource metadata helpers for mcp-gatehouse servers, Postgres, KMS backends, cookie mode with CSRF, the admin API.
3. **Phase 3:** a JavaScript or TypeScript validator port, strict-mode revocation push, the admin UI, and the fallback for permission sets that are too big for a token.

### 3.8 Security defaults (all on, out of the box)

- ES256, with `alg` pinned on the validator side (no `none`, no algorithm confusion).
- `aud` is required, and a validator configured with no audience refuses to start.
- Access tokens last 5 minutes. Refresh tokens last 1 hour idle and 30 days absolute, rotated with reuse detection.
- Dev mode (auto-generated keys, the fake upstream) refuses to start unless `--dev` is set, and marks every token it issues with `"dev": true`. Validators reject that claim unless they're also in dev mode.
- Every issuance, refresh, exchange, revocation and rejected admission is written to the audit sink with `jti`, `sid`, `sub`, `client_id` and `act`. Tokens are never logged.
- `/token` is rate-limited per client and per IP.

---

## Decisions

Decided on 2026-11-16. Each row gives the choice, the main alternative that was rejected, and the cost being accepted.

| # | Question | Decision | Rejected alternatives | Cost accepted |
|---|---|---|---|---|
| Q1 | Name and brand | **`gatehouse-issuer`**, a sibling of mcp-gatehouse that also works without it | A standalone name (no discovery). Shipping inside mcp-gatehouse (breaks its two-dependency promise, and its docs say it doesn't issue tokens). | Non-MCP users may assume it's MCP-only. The two projects' reputations are linked. |
| Q2 | Stack | **Python, Starlette or FastAPI** | Go or TypeScript, which would mean two implementations of the permission matcher from day one | A larger image and slower per request, neither of which matters at token-issuing volumes |
| Q3 | License | **MIT**, matching mcp-gatehouse | Apache-2.0 (an explicit patent grant). AGPL (blocks adoption of an auth component). | No patent grant. Anyone can host it commercially. |
| Q4 | v1 scope | **Token exchange only.** Direct MCP-client login (authorization code + PKCE) comes in phase 2. | Including `/authorize` in v1, which roughly doubles phase 1 | No "add it to Claude Code and sign in" demo at launch |
| Q5a | Scope nesting | **Nest:** `any` ⊇ `org` ⊇ `own`. Denials nest the same way, so denial always wins. | Independent scopes (verbose, and surprising for admins) | The nesting rule needs clear docs and test vectors |
| Q5b | Wildcard reach | **A trailing `*` reaches below.** A `*` in the middle matches one segment. | `*` always matching exactly one segment (`order.*` would silently match nothing) | Two rules for `*` to document and test |
| Q5c | Omitted field | **All fields:** `order.own.read` is the same as `order.own.read.*` | Action only, with fields granted separately (verbose) | A sensitive field added later is exposed unless someone adds a denial |
| Q6 | Multi-org users | **One active org per token** (`org` claim). Switching org means a new token. | Every org in one token (cross-tenant bugs, large tokens) | Cross-org views need one token per org |
| Q7 | Field filtering | **A helper in gatehouse-issuer** (`fields_allowed`, `redact`). Propose a generic output hook to mcp-gatehouse later if it proves useful. | Making it an mcp-gatehouse feature now, or doing both at once | It's opt-in per tool, so a tool that forgets leaks the field |
| Q8 | Cookies | **Bearer only in v1.** Cookie mode with CSRF defence in phase 2. | Cookies in v1, or never supporting them | In v1, browser apps hold tokens in JS memory or run their own backend-for-frontend |
| Q9 | Original `my_auth` code | **Not used.** The permission spec is designed fresh, so there are no IP questions. | Reading the old code first | Edge cases the old system had already solved are lost |
| Q10 | Admin | **YAML config as code, plus a CLI** for runtime tasks such as revoking sessions. Admin API in phase 2. | An admin API in v1 | Membership changes need a reload. Doesn't suit self-signup apps yet. |
| Q11 | Hosting | **Self-host only, but ready for hosting:** no global singletons, and keys, config and stores scoped per issuer instance | Self-host forever (a refactor later). Hosted first (slows launch, big liability). | A little extra care in v1 |

## Phase 1 build decisions

Decided on 2026-11-16, before phase 1 was built. These settle points the sections above left open, and they're as binding as the table above.

| # | Question | Decision |
|---|---|---|
| B1 | Call-level checks (no field) | A call needs a grant that covers every field (`order.own.read` or `order.own.read.*`). A field-only grant such as `order.own.read.status` counts only where the request names a field (`fields_allowed`, a per-field write check). Only a denial that covers every field blocks a call; `-order.own.read.cost` removes that field and nothing else. A tool that forgets `redact()` can then leak only fields someone denied on purpose (the Q7 cost), never fields nobody granted. |
| B2 | `sub` | An issuer-assigned member `id` from the YAML, mapped from `sub_from_upstream`. Switching upstream IdP doesn't change anyone's `sub`. |
| B3 | Signed in upstream, no member entry | Refused with `access_denied`, and audited. |
| B4 | Membership store in phase 1 | YAML only, reloaded when the file changes. SQLite holds sessions, refresh tokens and spent assertion `jti`s. The `MembershipStore` protocol is the extension point for SQLite, Postgres and Firestore membership in phase 2. |
| B5 | Admission hooks at refresh | Hooks get the upstream claims stored at login, limited to the ones `upstream.session_claims` lists (plus the upstream `iss` and `sub`), the member re-read on every refresh, and the stage (`login` or `refresh`). A rejection at refresh revokes the session. |
| B6 | How agents and service clients authenticate | `private_key_jwt` (RFC 7523): a short JWT the client signs with its own key; the issuer holds only public keys. It's the `actor_token` (type `urn:ietf:params:oauth:token-type:jwt`) in the agent exchange and the `client_assertion` for `client_credentials`. Each is single-use by `jti`. No shared secrets. |
| B7 | Which user tokens an agent may exchange | Only a token whose `aud` is that agent's registered `audience`, for a `resource` on the agent's allow-list, carrying no `act` (no delegation chains in v1). |
| B8 | Refresh grace window | A second use of a just-rotated refresh token inside the window (default 5 s) gets a sibling refresh token in the same session. A retired token presented after the window revokes the whole session. Nothing is stored in recoverable form. |
| B9 | `client_credentials` tokens | `sub` is the `client_id` (RFC 9068), each token gets a fresh `sid`, `perms` come from the groups named on the client, `org` from the client's entry. No refresh token. |
| B10 | Naming the agent in mcp-gatehouse's audit log | The exchanged token's `client_id` is the agent's (RFC 8693 §4.3), so gatehouse lines read "alice via support-bot". The issuer's audit line for the exchange ties the user, the frontend client, the agent and the new `jti` together. (mcp-gatehouse's audit `caller` can't carry `act`; adding it would be a change in that project.) |
| B11 | The demo order desk over HTTP | The example imports the demo's `Order`, `OrderDesk` and `describe` and registers the same four tools over streamable HTTP with `IssuerTokenVerifier` and `permits()`. mcp-gatehouse is unchanged. The agent never answers an approval form. |
| B12 | Narrowing and pinning an agent token | The agent sends RFC 9396 `authorization_details` with the exchange, such as `[{"type": "order", "identifier": "4417", "actions": ["cancel"]}]`. Each entry narrows `perms` to those actions on that resource (`order.*.cancel`), on top of user ∩ ceiling, and is copied into the token. `permits()` then needs an entry matching the resource, the action and, when given, the record's id. A pinned token is denied anything no entry names. Other RFC 9396 fields (`locations`, `datatypes`, `privileges`) are refused. |

Defaults taken from the sections above and the RFCs they cite, unless a later decision changes them:

- Patterns normalise to four segments. `*` alone means everything; `order.*` is valid; `order.own` (no action, no trailing `*`), five or more segments and partial wildcards such as `ord*` are malformed. The scope segment is `own`, `org`, `any` or `*` (which means `any`). One malformed entry, or a `perms_v` other than 1, rejects the whole token.
- A denial covers its own scope and the narrower ones, so `order.any.cancel` with `-order.own.cancel` still allows cancelling a colleague's order (request scope `org`).
- With no `org` claim, the org scope never applies.
- The login exchange must name a `resource` from the client's allowed list; there's no default. A refresh may name another allowed one (RFC 8707). `scope` is what was requested, cut down to what the client may have.
- An exchanged token keeps the subject token's `sid`, and expires at the earlier of the subject token's `exp` and the agent lifetime (5 minutes). The session must still be live.
- `/revoke` with a refresh token or an access token revokes its whole session. Unknown tokens get 200 (RFC 7009).
- Keys move through next, signing, retiring and removed on timestamps, so replicas agree without coordinating. A new key is published at least one JWKS cache period (5 minutes) before it signs; a retired key stays published until the longest access-token lifetime plus leeway has passed. ES256 only in phase 1.
- Validators allow 30 s of leeway, refetch the JWKS on an unknown `kid` at most every 30 s, and keep using cached keys for up to 24 h while the issuer is unreachable.
- Rate limits are counted per process, by `client_id` and by peer IP. `X-Forwarded-For` is read only from configured trusted proxies.
- `--dev` adds a local fake OIDC upstream; `gatehouse-issuer dev id-token <upstream-sub>` prints an ID token that goes through the normal exchange.

## Phase 2 build decisions

Decided by Nick while phase 2 was being prepared, and as binding as the tables above. The numbering continues from B12.

| # | Question | Decision |
|---|---|---|
| B13 | Dependency floors that CI can't install (2026-11-16) | Raise them rather than loosen the floor job. `[server]` needs `uvicorn>=0.31.1`, because mcp 2.3.0 (the `[gatehouse]` floor) requires it, and `pyyaml>=6.0.1`, because 6.0 has no wheel for Python 3.12+ and its sdist no longer builds. CI's `floor` job (Python 3.12) installs pyjwt 2.10.1, mcp-gatehouse 0.6.0, mcp 2.3.0, starlette 0.40.0, uvicorn 0.31.1 and PyYAML 6.0.1 together, runs every test, and fails if its pins and `pyproject.toml` disagree. anyio isn't pinned there: mcp 2.3.0 needs anyio>=4.9, above `[server]`'s 4.1. |
| B14 | How `/authorize` signs the user in (2026-11-16) | **OIDC upstreams:** the issuer is the upstream's OIDC client (authorization code with PKCE, `state` and `nonce`), with its callback at `/authorize/callback`. The ID token gets the phase 1 checks plus `nonce`, then the member mapping and the `login` admission hooks. The issuer authenticates to the upstream with `private_key_jwt` where the upstream supports it, otherwise with a client secret read from a file. **Firebase**, and any upstream without an authorize endpoint: the issuer hands off to a sign-in page the deployer hosts (`login_url`), which POSTs the ID token to `/authorize/complete` with the pending request's handle; the issuer checks it as it does the phase 1 exchange. An example page ships in `examples/`. **Dev:** a sign-in form that exists only with `--dev`. **No persistent issuer session:** a 10-minute `__Host-` transaction cookie binds each pending request to the browser that started it, and the upstream's own session keeps repeat sign-ins quick. **Consent** for every client not marked `first_party: true`: the client's name, the host of its `client_id`, the redirect host (an MCP requirement for CIMD clients), a warning when every redirect URI is loopback, and the resource and permissions asked for. The answer is remembered for 30 days per member, client, resource and scope set, and can be revoked. The pages are escaped HTML rendered with the standard library, with no JavaScript. Rejected: an issuer-hosted Firebase page (third-party JS on the issuer's origin); an issuer single-sign-on cookie (more state, its own logout); asking every time. |
| B15 | What a token from `/authorize` carries | OAuth scopes map to permission ceilings in the YAML. A client not marked first-party gets the user's permissions ∩ the union of the granted scopes' ceilings, and `act: {"sub": "client:<client_id>"}`, so `permits(..., agents=False)` refuses it the way it refuses an agent. Rejected: the user's full permissions and no `act`, which would let Claude Code pass `agents=False` checks. |
| B16 | Client registration and redirect URIs | Client ID Metadata Documents (CIMD) and pre-registered YAML clients. No dynamic client registration (RFC 7591), which the MCP spec deprecated on 2026-07-28. Fetching a metadata document: https only, no redirects, private, loopback and link-local addresses refused after DNS resolution, 5 KB at most, a 5 s timeout, cached per `Cache-Control` clamped to between 5 minutes and 24 hours, and an optional domain allow-list (open by default, since the consent page shows the host). CIMD clients authenticate with `none` or with `private_key_jwt` against the document's keys. Redirect URIs: https matched exactly; `http://127.0.0.1`, `http://[::1]` and `http://localhost` matched on everything but the port (RFC 8252 §7.3); no custom schemes, no other http. Rejected: DCR as an opt-in; refusing `localhost`. |
| B17 | Refresh lifetime for MCP clients | Per-client `tokens:` overrides in the YAML, and a default for CIMD clients of 24 hours idle. Reuse detection and the grace window are unchanged. Rejected: one global setting, which means a browser sign-in after every idle hour. |
| B18 | Cookie mode | One host, routed by path behind the deployer's load balancer. The access cookie is `__Host-`, `HttpOnly`, `Secure`, `SameSite=Lax`. The refresh cookie is `__Secure-` and host-only, `SameSite=Strict`, scoped to the issuer's refresh path (a `__Host-` cookie must have `Path=/`, so it can't be). **CSRF:** an unsafe request carrying the cookie needs `Sec-Fetch-Site: same-origin` or an `Origin` on a configured list; one with neither header is refused. A token that won't fit a 4 KB cookie is refused in cookie mode. Rejected: a backend-for-frontend; a signed double-submit token. |
| B19 | The admin API | Called with the issuer's own access tokens, audience `<issuer>/admin`, with permissions in the same language (`member.org.manage`, `session.org.revoke`), so an org admin reaches only their own org. The first admin comes from the YAML. Policy (audiences, clients, agents, groups, permission sets) stays read-only YAML. Members move to a writable store when one is configured, and the API writes only members, sessions and consents. An admin may hand out only groups marked `assignable`. Signing keys stay CLI-only. Rejected: service clients only; one source of truth per deployment. |
| B20 | KMS and Postgres | GCP Cloud KMS first, through its REST API with `google-auth`, not the gRPC client. Key timestamps (activation, revocation) live in the store, so replicas still agree without coordinating. Postgres through psycopg 3 with its pool: the store protocols stay synchronous and keep running in worker threads. Rejected: Vault Transit first; asyncpg. |
| B21 | Protected resource metadata | No runtime helper. `IssuerTokenVerifier.auth_settings()` already makes the MCP SDK serve RFC 9728 metadata pointing at the issuer, and put `resource_metadata=` in every 401. Phase 2 adds tests that pin that document, `auth_settings(scopes=...)` to fill `scopes_supported`, and `gatehouse-issuer check-resource <url>`, which checks the server's document against the issuer's metadata. Rejected: a helper for services that aren't MCP servers. |
| B22 | Section 3.6 against 3.7 | The admin UI is phase 3 (3.7). RFC 7662 introspection is phase 2 (3.6), with an opt-in `introspect=True` on the validators. Push-based strict mode stays phase 3. Rejected: neither in phase 2. |
| B23 | First-party clients at `/authorize` | A YAML client marked `first_party: true` gets what the phase 1 sign-in gives: the user's full permissions, no `act`, no consent screen, and scopes cut only by the client's allowed scopes. A YAML client that isn't first-party may carry its own `ceiling`, intersected like an agent's, on top of the scope ceilings. A CIMD client is never first-party. Rejected: scope ceilings for first-party clients too. |
| B24 | Which resources a CIMD client may reach | Only those listed under `client_metadata.audiences`. The list is empty by default, so CIMD is off until a deployer lists one (fail closed). Rejected: every configured audience. |
| B25 | Cookie mode on the wire | `/token` stays standard (RFC 6749 §5.1 requires `access_token` in its responses). Cookie mode has its own endpoints, `POST /cookie/sign-in` (with the upstream ID token), `/cookie/refresh` and `/cookie/sign-out`, whose responses set cookies and carry no tokens. Rejected: a `delivery: cookie` flag on `/token`. |

Defaults the RFCs and the MCP spec set for phase 2, named on 2026-11-16 so they can be objected to:

- PKCE with `S256` only (`plain` refused), required of every client.
- Authorization codes are single-use, live 60 s, and are bound to the client, the redirect URI, the code challenge and the resource. A code used twice revokes the session it started (OAuth 2.1).
- `resource` is required at `/authorize` and at `/token`, and the two must match (RFC 8707). One resource per request, as in phase 1.
- `iss` goes on every authorization response, errors included, and the metadata says `authorization_response_iss_parameter_supported: true` (RFC 9207).
- An unknown client or an unregistered redirect URI gets an error page and is never redirected to. Every other error goes back to the client as `error=` (RFC 6749 §4.1.2.1).
- A request with no `scope` fails with `invalid_scope`, unless the deployer configures default scopes (RFC 6749 §3.3 allows either).
- The metadata gains `authorization_endpoint`, `response_types_supported: ["code"]`, `response_modes_supported: ["query"]`, `code_challenge_methods_supported: ["S256"]`, the `authorization_code` grant and `client_id_metadata_document_supported: true`.
- `state` goes back untouched. `nonce` is used only towards the upstream.
- Introspection callers authenticate (RFC 7662 §2.1), as `type: service` clients with `private_key_jwt`, and see only tokens for their own audiences. Anything unknown, expired or revoked is `{"active": false}`.
- A session that `/authorize` started for a client that isn't first-party refreshes only for the resource the user consented to. This narrows phase 1's "a refresh may name another allowed resource" (RFC 8707), which first-party clients keep, because consent is per resource (B14).
- A hand-off sign-in is continued only by the browser that both started it (the binding cookie) and posted the ID token (a one-time proof in the redirect back), so a hand-off link sent to someone else can't be finished by the sender.
- In the admin API, a member's destination (a new member, or a move to another org) is checked as `org` or `any` from its org alone, never as `own`, so `member.org.manage` can't move its holder into another org.

## Phase 3 build decisions

Decided by Nick on 2026-11-16, before phase 3 was built, and as binding as the tables above. The numbering continues from B25.

| # | Question | Decision |
|---|---|---|
| B26 | Where the JavaScript port lives, and how it ships | In this repo, under `js/`, so it reads `spec/` directly and one pull request changes the format and every implementation together. The npm package is `gatehouse-issuer`, the PyPI name. It isn't published in phase 3: there's no publish workflow, its version is 0.1.0 and moves in step with the Python package, and publishing is decided with the 0.1.0 release. Rejected: a repo of its own; a scoped name. |
| B27 | Which runtimes the port targets | Node 22.12+, 24 and 26, tested in CI. Any runtime with WebCrypto and `fetch` (Workers, Deno, Bun) is supported but not tested. Browsers aren't a target: nothing in a browser should be trusting an access token. ESM only; Node 22.12+ can `require()` it. Rejected: ESM and CommonJS builds. |
| B28 | JOSE library | WebCrypto alone, and no runtime dependency. ES256 is the only algorithm, and a JWS ES256 signature is already the 64-byte R‖S that WebCrypto verifies; every other check is the port's own code either way. Dev dependencies only: `typescript`, pinned exactly, and `@types/node`. Tests run on `node:test`, and `tsc --strict` is the lint. Rejected: `jose`. |
| B29 | What the port covers | The validator (`TokenValidator` and the JWKS cache), the permission matcher, `fieldsAllowed` and `redact`, the permission-set resolver (B37) and the revocation-list client (B32), plus an adapter for the MCP TypeScript SDK's bearer-token verifier on the `gatehouse-issuer/mcp` subpath, with the SDK an optional peer dependency. Not `permits()` or `visible_scope()`, which are mcp-gatehouse policies (mcp-gatehouse is Python), and not the `Introspector`, which would make the service hold a key. |
| B30 | Proving the port makes the same checks | `spec/tokens.md` specifies the token format and the validator's checks, in order, and `spec/token-vectors.json` holds a fixed JWKS, clock and validator settings with signed tokens to accept or refuse. Python and JavaScript pass every case, and a refusal's reason must match exactly: the reasons are stable and safe to log. `scripts/make_token_vectors.py` generates the vectors with a throwaway key, and the output is committed. Rejected: reason codes; agreeing on accept or refuse only. |
| B31 | Tokens the issuer never mints | Both validators parse strictly, which tightens the Python validator: base64url exactly as RFC 7515 has it, JSON as I-JSON (RFC 7493) with integer-only numbers, and `scope` exactly as RFC 6749 writes it (the defaults below). Python used to accept `+`, `/` and stray characters in base64url, `NaN`, and duplicate names; JavaScript can't tell `1.0` from `1`. Neither let a token be forged, since the signature covers the raw text, but the two validators would have disagreed. Rejected: documenting the differences. |
| B32 | Revocation push: the transport | A signed list that validators poll. `GET /revocations` returns a JWT signed with the issuer's signing key, which validators check against the JWKS they already fetch. It lists every session revoked, and every client and agent removed, within the longest token lifetime plus leeway (older entries can't matter), so it stays small and a missed poll loses nothing. It is shaped so that Security Event Tokens (RFC 8417, CAEP `session-revoked`) could carry it later. Rejected: server-sent events (fan-out across replicas, long-lived connections); SETs over RFC 8935 or RFC 8936 now (streams, receiver registration, acknowledgements). |
| B33 | Authenticating the list, and a stale one | Public and signed, like the JWKS, so validators hold no secret. One list for everyone, not filtered by audience. A validator refuses every token once its newest good list is older than `max_stale` (30 s by default, at most 60), until the issuer answers again: fail closed, the same price introspection pays. There's no fallback to introspection. |
| B34 | What the list covers | What introspection refuses, so strict mode means the same either way: revoked sessions; members removed from the YAML, whose live sessions the issuer now revokes when it loads the change; clients whose metadata document the `client_metadata` policy no longer accepts, whose sessions are revoked the same way; and YAML clients and agents removed from the config, listed by ID with the time they went, so a token issued to one before then is refused. (An agent's token carries the user's session, and a `client_credentials` token has none, so revoking sessions can't reach them.) Rejected: revoked sessions only; removed members only. |
| B35 | The list beside the `Introspector` | Its own validator option, `TokenValidator(..., revocations=RevocationList(...))`, which may be combined with `introspect=`; the list is checked first. The issuer serves it only with `revocations: {enabled: true}`. |
| B36 | The claim for permission sets too big for a token | A new optional claim, `perms_ref: {"sets": [...], "v": "<version>"}`. `perms` stays required, and with `perms_ref` present it is a ceiling: a request is allowed only when both the named sets (at version `v`) and `perms` allow it, which is their intersection. A first-party token carries `perms: ["*"]`; agent and client tokens carry their ceilings inline, as `perms`. `perms_v` stays 1. A validator that doesn't know `perms_ref` refuses the token, because the claim set is closed. |
| B37 | Where validators get the sets | `GET /permission-sets/<v>`, public like the JWKS: one document holding the whole `permission_sets` map, where `v` is the SHA-256 of the document's bytes, base64url. The signed token names the hash, so a validator checks the document's integrity with no other signature and can cache each version for as long as it lives. The issuer keeps every version in the store for at least the longest token lifetime after it's replaced, so replicas and tokens in flight agree. A fetch that fails, or a document that doesn't hash to `v`, refuses the token. Rejected: only the named sets per request; authenticated fetches. Cost: anyone can read every permission set. |
| B38 | When the issuer uses references | Per audience: an `audiences:` entry may be `{url: ..., perms_by_reference: true}`. For such an audience, a token whose inline form would be over `tokens.max_bytes`, or over the cookie limit in cookie mode, carries `perms_ref` instead. Everywhere else the token is inline, or refused as today. Rejected: references always, for an audience that opts in; switching automatically for every audience. |
| B39 | The version | One hash of the whole `permission_sets` map: any edit is a new version, and one fetch per validator. Rejected: a hash per set. |
| B40 | What mcp-gatehouse sees | `IssuerTokenVerifier` hands mcp-gatehouse claims whose `perms` is the effective set (the named sets ∩ the inline ceiling), with `perms_ref` kept beside it, so `permits()` and the field helpers work unchanged. These claims differ from the raw token. Rejected: the raw `perms`, with the effective set under another key. |
| B41 | The admin UI | Rendered by the issuer at `/admin/ui/`, in the style of the phase 2 pages: escaped HTML from the standard library, no JavaScript, a strict CSP, no framing, no caching, and every form checked by `Sec-Fetch-Site` or `Origin`. Off unless `admin_ui: true`. Rejected: a separate app over `/admin`. |
| B42 | How an admin signs in to the UI | The UI is a built-in first-party client of the issuer, with a reserved client ID. An admin signs in through `/authorize` with `upstream.login` (an OIDC provider, the hand-off page, or the dev form) and gets an `<issuer>/admin` access token and a refresh token. Both sit in `HttpOnly`, `Secure`, `SameSite=Strict` cookies scoped to `/admin/ui` (`__Secure-`, since a `__Host-` cookie must have `Path=/`), and the server refreshes them. The UI needs `upstream.login`. Rejected: a UI session kept in the store. |
| B43 | What the admin UI shows | Members, sessions and consents, with the writes the admin API allows. Read-only: the policy (groups, permission sets, clients, agents, scopes and audiences), a token preview for a member (their resolved permissions, and the token's size against the budget and the cookie limit), and the signing keys' states. Keys still change only through the CLI. |
| B44 | Phase 2 defaults, and the Docker image | Confirmed as built: `store.postgres` refuses a DSN that holds a password; a service client's `introspects:` lists the audiences whose tokens it may introspect, and empty means none; cookie mode's refresh cookie has `Path=<issuer path>/cookie`. The Docker image still installs only `[server]`, and a build argument adds others: `--build-arg EXTRAS=server,postgres,gcp-kms`. |
| B45 | Pull requests | One `phase-3` branch and one pull request, with commits per item. |
| B46 | Which MCP TypeScript SDK the `gatehouse-issuer/mcp` adapter targets (2026-11-17) | The v2 line: an `OAuthTokenVerifier` for `requireBearerAuth`, from `@modelcontextprotocol/express` or, on `fetch(request)` hosts, from `@modelcontextprotocol/server`. The interface and the `OAuthError` a refusal must be both come from `@modelcontextprotocol/server`, so that is the optional peer dependency. The same generation as the Python adapter's `mcp` 2.x. Rejected: v1 (`@modelcontextprotocol/sdk` 1.x); both. |
| B47 | Testing that adapter (2026-11-17) | Against the SDK's real `requireBearerAuth`, so a refused token is shown to come back as 401: the SDK packages the test needs are `devDependencies`, pinned exactly, used by that test only. Nothing changes for people who install `gatehouse-issuer`. This widens B28's dev dependencies. Rejected: a stand-in for the SDK. |
| B48 | What opens the admin UI's read-only views (2026-11-17) | Two new permissions in the same language: `policy.any.read` for the policy (groups, permission sets, clients, agents, scopes, audiences) and `key.any.read` for the signing keys' states. Members, sessions and consents keep the admin API's permissions. An admin who may manage members sees the assignable groups the member form needs without `policy.any.read`. Rejected: any admin token sees both; one permission for both. |
| B49 | How long the admin UI's sessions last (2026-11-17) | 30 minutes idle and 12 hours at most, for its built-in first-party client `gatehouse-issuer-admin`, a client ID the YAML can't define. Rejected: the issuer's defaults (1 hour, 30 days); a setting. |

Defaults the RFCs set for phase 3, named on 2026-11-16 so they can be objected to:

- Every token segment is base64url as RFC 7515 §2 has it: the URL-safe alphabet, no padding, and canonical, with the unused bits zero (RFC 4648 §3.5).
- The header and claims are I-JSON (RFC 7493): UTF-8, no lone surrogates, and no duplicate member names (RFC 7519 §4 lets a parser refuse duplicates or keep the last; both refuse). Every number is an integer written without a fraction or exponent, within ±(2^53 − 1), the range I-JSON says interoperates. Nesting goes at most 16 deep; no claim needs more than 4.
- An ES256 signature is exactly 64 bytes, R‖S (RFC 7518 §3.4).
- `scope` is scope tokens (`%x21 / %x23-5B / %x5D-7E`) separated by single spaces (RFC 6749 §3.3), which is what the config already allows.
- String lengths (an `authorization_details` identifier, at most 256) are counted in Unicode code points.
- The revocation list is a JWT with `typ: revocations+jwt`, so it can't pass as an access token or the reverse (explicit typing, RFC 8725 §3.11).
- The revocation list carries `since`, where it begins (the longest token lifetime plus the issuer's leeway ago), and a strict-mode validator refuses a token issued before it. Added after the security review (2026-11-17): without it, a validator with more leeway than the issuer's, or a clock behind it, could accept a revoked token once the revocation left the list. Rejected: widening the window by the validators' largest leeway, which still leaves clock skew uncovered.
- A JWKS key's coordinates must be less than P-256's field prime, as WebCrypto requires (security review, 2026-11-17).
- Permission-set documents are served with `Cache-Control: public, max-age=31536000, immutable` (RFC 8246), since a version never changes.

## Maintenance decisions

Decided by Nick on 2026-11-17, during a pass for modularity and simplicity before 0.1.0, and as binding as the tables above. The numbering continues from B49.

| # | Question | Decision |
|---|---|---|
| B50 | Dev-mode state outside dev mode | Dev mode keeps its default key file and SQLite store under `<data_dir>/dev/`. Found by a walkthrough: after `serve --dev`, a production config in the same folder signed with the key dev mode generated and refreshed sessions the fake identity provider had started, and the refreshed tokens carried no `dev` mark. A key file or store named explicitly in the config is used as named. Rejected: marking dev-generated keys and refusing them outside dev; a warning in the docs only. |
| B51 | The store's names and module | `server/store.py` holds the store protocols, the records, the shared SQL and `SqliteStore` (formerly `SqliteSessionStore` in `server/sessions.py`, though it held every table). `PostgresStore` stays in `server/postgres.py`. A store is one object, and `member_store` is that object. Rejected: renaming the class only; keeping the names. |
| B52 | SQLite and Postgres SQL | Written once, in `SqlStore`: each backend supplies its connections, schema and migrations, and three dialect words (`FOR UPDATE`, `MAX`/`GREATEST`, the members-table lock). Queries use forms both run (no `RETURNING`). `sessions()` orders by `created_at, sid` in both. Rejected: sharing only the row converters and constants. |
| B53 | Small public-API cleanups | `PermissionSet.parse` (an alias of `from_claim`) and `hash_refresh_token` (of `hash_secret`) go. `TokenRequest.client_ip`, never filled at `/token`, goes. A `RevocationList` given no keys checks its signature with the keys of the validator it's given to, so the two share one JWKS cache. The JavaScript package drops the unused `Permissions` interface and the `Malformed` export. |


## Admin portal decisions

Decided by Nick on 2026-11-17, when the admin portal grew a policy editor, and as binding as the tables above. The numbering continues from B53. They widen B19, B43 and B48, which kept policy read-only YAML.

| # | Question | Decision |
|---|---|---|
| B54 | Where policy edited in the portal lives | **`policy: store`**, opt-in like `membership: store`. The resource catalog, the permission sets and the groups (with `assignable`) live in the store, and `gatehouse-issuer policy import FILE` seeds them. Audiences, clients, agents, OAuth scopes and keys stay in the YAML. Each save is a new revision that records who made it, when and what changed, and is audited as `policy_saved`. A change to the sets is a new permission-set version (B37), so tokens by reference keep working. Editing needs a new permission, `policy.any.manage`. A save is in force at once on the replica that made it, and on the others within 2 s. Rejected: writing back to the YAML (needs a writable file, loses comments, breaks with replicas); a catalog-only editor. |
| B55 | Scopes | They stay `own` ⊆ `org` ⊆ `any` (Q5a); the token format and the validators don't change. For each resource, the catalog says which of the three apply (a table with no owner gets only `any`) and, optionally, which field decides `own` and which decides `org`, so the portal can show the matching `permits()` call. Rejected: custom scopes (a new `perms_v`, both validators, the vectors and `permits()`, and code in every MCP server for each scope). |
| B56 | Reading a database's schema | Databases named in the YAML under `schema_sources:`, Postgres or SQLite, with a DSN that holds no password (libpq's sources supply it, as for `store.postgres`). The portal reads only the schema, in a read-only transaction, and shows a preview to accept or trim; `gatehouse-issuer policy schema SOURCE` prints the same as YAML. Rejected: a DSN typed into the portal (a password through the browser, and anyone with the permission could point the issuer at any host on its network); the CLI only. |
| B57 | A pattern naming something the catalog doesn't have | Once the catalog lists at least one resource, a pattern naming an unknown resource, action or field, or a scope that resource doesn't have, is refused, like an unknown YAML key. `*` still matches anything. With no catalog, any pattern that parses is accepted, as before. Rejected: a warning only. A typo in a denial (`-ordr.own.read.cost`) silently denies nothing, so it widens access. |

Defaults set on 2026-11-17 to build B54 to B57, named so they can be objected to:

- `policy: store` needs `membership: store`, because members name groups and the groups are no longer in the file. The YAML's `resources`, `permission_sets` and `groups` must then be empty. A service client's `groups:` are looked up in the store when the client is used. One that doesn't exist grants nothing and the portal flags it, and a group a service client names can't be deleted.
- `policy.any.manage` can grant anything, including to the admin who holds it, so it is root in all but name. A save that would take `policy.any.manage` away from the admin making it is refused, so nobody locks themselves out from the portal; `policy import` from the CLI still can.
- The catalog always contains the issuer's own resources, which can't be edited or removed: `member` (read, manage), `session` (read, revoke), `consent` (read, revoke), `policy` (read, manage, `any` only) and `key` (read, `any` only).
- With `policy: yaml`, a catalog in the YAML (`resources:`) checks every pattern in the file: permission sets, agent and client ceilings, and scope ceilings. With `policy: store`, the store's catalog checks the store's sets on every save, and a save that would leave a YAML ceiling naming something the catalog no longer has is refused. A YAML edit that does the same is flagged in the portal, not refused, since the issuer can't stop a file it doesn't write.
- Removing a resource, action, field or scope from the catalog is refused while a permission set still uses it, and the refusal says which set. A group can't be deleted while a member is in it.
- Revisions are compare-and-swap. A save names the revision it started from, and if another replica saved first it is refused: the JSON API answers 409, and so does a portal form that sends a whole object (a resource, a set's patterns, a group), which carries the revision it was rendered from. A one-change form (add or remove a pattern, delete something) applies the change again to the newest revision. The newest 200 revisions are kept. Restoring one saves it again as a new revision. Replicas check the store's revision at most every 2 s, and the replica that saved sees its change at once.
- A stored revision that won't parse (written by a newer version before a rollback, say, or with a section this version doesn't know) is passed over: every replica, restarted or not, puts the newest revision before it that parses in force, and with none, the policy is empty. The next save, from the portal, the API or `policy replace` / `import`, supersedes it.
- The admin API and portal check what a caller's token allows *and* what their groups grant now (the intersection), so a demoted admin loses admin rights at once rather than when their token expires. Without it, an admin moved out of a group could use a token minted before the move to grant themselves `policy.any.manage` back. This tightens B19's checks for members, sessions and consents too.
- Where members and policy live (`membership:`, `policy:`) is chosen when the issuer starts. A reload that changes either is refused, keeping the last good directory, with a message to restart.
- Group pages list only the members the admin may read (`member.<scope>.read`), as the member list does.
- Schema import: each table or view becomes a resource. Its name is lower-cased, CamelCase is split with `_`, and a plural ending is made singular (`orders` → `order`, `categories` → `category`), which the preview lets the admin change. Columns become fields. Tables get `read`, `create`, `update` and `delete`; views get only `read`. The `own` and `org` fields are guessed from column names (`owner_id`, `user_id`, `created_by`, ...; `org_id`, `tenant_id`, ...), and the scopes follow from what was found. An existing resource gains only the fields and actions it lacks; nothing is removed. An import also keeps the actions, fields and scopes the permission sets and the YAML's ceilings already name on that resource, so the first import doesn't refuse sets that work today. At most 500 tables are read, with a 5 s statement timeout, and SQLite files are opened read-only. Reading a schema needs `policy.any.read`; saving the import needs `policy.any.manage`, and with `policy: yaml` the portal prints the YAML to paste instead.
- The JSON API gains `GET /admin/policy` (`policy.any.read`), `PUT /admin/policy` (`policy.any.manage`: the whole policy, plus the revision it replaces) and `GET /admin/policy/revisions` (`policy.any.read`).
- The CLI gains `policy import FILE` (adds or replaces what the file names), `policy replace FILE` (the file becomes the whole policy), `policy export`, `policy history` and `policy schema SOURCE`. They write as `cli` and skip the lock-out check, so an operator can always recover. Under `policy: store`, `members import` checks members' groups against the store's groups.
- The portal keeps B41's rules: no JavaScript, a strict CSP, and same-origin form posts. Destructive forms (deleting a member, set, group or resource, or restoring a revision) need a ticked confirmation box, which the server checks too.

## Access request decisions

Decided by Nick on 2026-11-18, when the admin portal gained access requests, and as binding as the tables above. The numbering continues from B57. B3 stands: a sign-in the upstream accepted but no member entry matches is still refused with `access_denied` and audited. These decisions add what an admin can do about it afterwards, so they no longer need to find the person's upstream subject (a Firebase UID, say) by hand.

| # | Question | Decision |
|---|---|---|
| B58 | Whether to keep refused people, and what | Yes, when the deployer turns it on (B64). A sign-in refused under B3 is kept as an access request: the upstream `iss` and `sub`, and `email`, `email_verified` and `name` when the ID token has them, each cut to a fixed length. Nothing else from the token. The portal marks an email the provider didn't verify, since some providers let anyone type one. Rejected: `sub` only (an admin can't tell who a bare Firebase UID is); everything `upstream.session_claims` lists. |
| B59 | Retention and the cap | One entry per upstream subject: signing in again updates its last-seen time and a count. An entry goes 7 days after the person last tried, and the store holds at most 200: at the cap, the entry seen least recently is dropped to make room. Both are fixed, not settings. Rejected: settable values; 30 days and 1000. |
| B60 | Flooding | No new limiter. Anyone who can sign in upstream can add entries (Firebase lets anyone make an account). What bounds them is the per-IP rate limits already on `/token` and `/authorize`, one entry per subject, and the cap. A flood can push out real requests, which come back when that person signs in again, and every drop is audited, so a flood shows. Rejected: a cap on new entries per hour (a flood would then hide new real requests instead); a per-IP count of new entries. |
| B61 | Who sees, approves and dismisses | A request belongs to no org, so listing requests needs `member.any.read` and dismissing one needs `member.any.manage`. Approving creates a member with the ID, groups, org and metadata the admin picks, checked exactly as `PUT /admin/members/{id}` is: `member.org.manage` or `member.any.manage`, judged by the chosen org (never `own`), and only groups marked `assignable`. Rejected: any `member.*.manage` (every org admin would see every refused stranger's email); a new built-in `access_request` resource (it would change B54's fixed list). |
| B62 | What the refused person sees | Nothing new: the same `access_denied` and "this user isn't a member" at `/token`, `/cookie/sign-in` and `/authorize`, as B3 says. Deployers tell people another way that an admin can approve them, and nothing tells someone probing that their attempts are kept. Rejected: an `error_description` that mentions approval. |
| B63 | The audit trail | B3's refusal line stays as it is. Approving writes `member_saved` (reason `approved from an access request`, with `by` and `sub`, like any member save), dismissing writes `access_request_dismissed`, and the cap pushing entries out writes `access_request_dropped` with a `count`. No line carries the email, the name or the upstream subject. Rejected: a line for each new request; a separate `access_request_approved` beside `member_saved`. |
| B64 | Turning it on, members in the YAML, and the API | Off unless `access_requests: true`, so non-members' personal data is kept only when a deployer asks for it. It needs `admin_ui: true`. With `membership: store`, Approve creates the member. With `membership: yaml`, the portal shows the member entry to paste into the YAML (as schema import does with `policy: yaml`), and the request stays until the file has that member. The JSON admin API has the same operations, through the same `AdminService` methods: `GET /admin/access-requests`, `POST /admin/access-requests/{id}/approve` (the body of `PUT /admin/members/{id}`, plus `id`) and `DELETE /admin/access-requests/{id}`. Rejected: refusing to start with `membership: yaml`; on whenever the UI and the store are; the portal only. |

Defaults set on 2026-11-18 to build B58 to B64, named so they can be objected to:

- Where a request is recorded: at the two B3 refusals, which are the sign-in exchange at `/token` (so `/cookie/sign-in` too) and the sign-in at `/authorize` (the OIDC callback, the hand-off page and the dev form all end there). Only after the upstream ID token has passed every check, so a forged or expired token records nothing. A member deleted between sign-in and the consent page isn't recorded, and nor is anything at refresh.
- What is kept, and how long each field may be: `sub` up to 255 characters, the limit on a member's `sub_from_upstream` (a longer one is never recorded, since it couldn't become a member); `iss` up to 512; `email` up to 254; `name` up to 200; and `email_verified` only when the claim is `true` (or the string `"true"`, which some providers send). Also kept is the client the person tried to sign in to, up to 256 characters. It isn't from the token, and the refusal's audit line already names it. A repeat sign-in replaces the email, name and client with the latest.
- Each request gets a random ID (`gia_` and 22 characters), and the portal's and the API's URLs use that, so the upstream subject never appears in a URL.
- A request expires 7 days after it was last seen. Expired entries aren't listed, and each new recording deletes them. Expiring isn't audited; only a cap drop is. The cap is kept by each write in its own transaction, so replicas recording at the same moment can overshoot it briefly, and the next write trims the excess.
- A request whose upstream subject now belongs to a member (added by hand, through the API or in the YAML) isn't listed and can't be approved. Saving a member through the API or the portal deletes any request for their subject.
- The approve form starts with the member ID set to the email's local part when that is a valid ID, and the metadata set to the `name` and `email` the provider sent, so the member list shows them. No group is ticked and there's no org until the admin picks them. Approving only ever adds a member: the store checks that the ID is free in the same transaction as the write, so it can't replace one, nor re-point a member's upstream subject. Approve isn't destructive, so it needs no confirmation box. Dismiss deletes the entry and needs one.
- With `membership: yaml`, the API's approve answers 409, as `PUT /admin/members` does, and the portal prints the entry to paste. Printing it makes the same checks as approving would, but writes nothing.
- `access_requests: true` needs a store that keeps them (an `AccessRequestStore`, which both built-in stores are). An issuer given a custom store without one refuses to start, as `revocations: enabled` does. Like the store's other settings, turning it on or off needs a restart.
- The store's schema becomes 5, with one new table, `access_requests`. SQLite upgrades from 1 to 4, and Postgres from 2 to 4, in place.
- The portal lists requests under People, newest first, for an admin with `member.any.read`, and the overview shows a count. With the feature off, neither appears.

## Agent intent decisions

Decided by Nick on 2026-11-21, after a review found that only the agent could pin its own token, and as binding as the tables above. The numbering continues from B64. They widen B12, under which an agent's `authorization_details` came from the agent alone: in an agent a model drives, that pin is whatever the model decided, a prompt-injected one included.

| # | Question | Decision |
|---|---|---|
| B65 | Where the user sets a pin | **On the `refresh_token` grant.** The front end sends `authorization_details` with its refresh token when the user picks a task ("cancel order 4418"), and gets an access token pinned to it, which it hands to the agent. Only the front end holds the refresh token, so the agent can't pass a pin of its own off as the user's. RFC 9396 §6.1 lets a client ask for fewer permissions at refresh. Cost accepted: each pinned request rotates the refresh token. Rejected: an exchange that narrows the user's access token, which the agent backend holds too, so it could pin its own. |
| B66 | Actions an agent may take only under a user's pin | **Per agent, in the permission language:** `needs_user_pin: ["order.*.cancel"]`. When the user's token carries no `authorization_details`, those patterns are cut from the agent's ceiling, so the agent still reads and writes what else its ceiling allows. Pins the agent sends itself don't lift it. Rejected: refusing the whole exchange (the agent couldn't get a token for reads either); no requirement (every front end would have to remember to pin). |
| B67 | Pins in cookie mode | **Not yet.** `/cookie/refresh` refuses `authorization_details`: a pinned access cookie would replace the front end's own, and B25 keeps tokens out of cookie-mode responses. It needs its own design. |
| B68 | The example | The order-desk example shows it: alice's front end pins "cancel 4418" at refresh, the agent has `needs_user_pin`, and the run shows a cancel under a pin only the agent chose refused, and the user-pinned one allowed. |

Defaults set on 2026-11-21 to build B65 to B68, named so they can be objected to:

- A refresh with `authorization_details` narrows only the access token it returns: the session, its refresh token and later refreshes are unchanged (RFC 9396 §6.1). The token's `perms` are the user's ∩ the entries' patterns, as B12 does for agents, and it carries the entries. An unparseable or unsupported entry is `invalid_authorization_details` (RFC 9396 §5).
- An agent's exchange of a user token that carries `authorization_details` keeps them: the agent's token carries the user's entries, or narrower ones the agent sends. Each entry the agent sends must fit inside one of the user's: the same `type`; its `actions` among that entry's (or that entry names none); its `identifier` the same (or that entry names none). Anything else is `invalid_authorization_details`.
- A user's entry with no `identifier` ("cancel any of my orders") satisfies `needs_user_pin` for that action on every record: it's the user's choice.
- `needs_user_pin` patterns are grants, never denials (`-...`), and the resource catalog (B57) checks them as it checks ceilings.
- The cut is a denial added to the ceiling. Minting simplifies `perms`, which drops the grants a denial covers and then the denial itself, so the agent's token just lacks those patterns, and `permits()` says there's no grant. The issuer's audit line is where the cut is named.
- A token response that carries `authorization_details`, from a refresh or an agent's exchange, returns them as granted (RFC 9396 §7).
- The issuer's audit line for a refresh records the entries; the line for an agent's exchange records them, with `pinned_by` `user` or `agent`, and names the patterns `needs_user_pin` cut.

## Sign-up decisions

Decided by Nick on 2026-11-21, after a review found that admitting each user by hand was the biggest step in fitting the issuer to an app with self-signup, and as binding as the tables above. The numbering continues from B68. They widen B3: a user signed in upstream with no member entry is still refused, unless `new_members:` is set.

| # | Question | Decision |
|---|---|---|
| B69 | Who may become a member at first sign-in | **Anyone the upstream signs in, once the admission hooks admit them**, with `membership: store` and a `new_members:` section. Nothing is stored when a hook rejects. An optional `email_domains:` list narrows it to users whose upstream says `email_verified: true` for an email in one of those domains. Rejected: requiring a domain list (it rules out consumer sign-up). |
| B70 | The member ID of someone who joined | **Random, from the issuer:** `m-` and 12 lower-case base32 characters (60 bits). B2 holds: switching identity providers doesn't change their `sub`. Rejected: the upstream `sub` as-is (breaks B2); their email (emails change, and it would put personal data in every token and log line). |
| B71 | Which groups a member who joined gets | **`new_members.groups`, and only groups marked `assignable`**, the admin API's rule (B19), so a typo can't make every stranger who signs up an admin. With `policy: yaml` it's checked when the config loads. With `policy: store` it's checked at every join: a group that's gone or no longer assignable refuses every join until it's fixed (fail closed), and the portal flags it. Rejected: any group. |
| B72 | Where their `org` comes from | **A claim the deployer names**, `new_members.org_from_claim: org_id`, which must be one the identity provider controls (an Auth0 Organizations `org_id`, a Firebase custom claim set by your backend, Entra's `tid`). With the claim missing, the member has no org. Rejected: a map of email domains to orgs; no org until an admin sets one. |

Defaults set on 2026-11-21 to build B69 to B72, named so they can be objected to:

- `new_members:` needs `membership: store`, since a member who joins is written to the store. `groups:` is required and may be empty, for a member who gets no permissions until an admin adds groups.
- Joining happens on every sign-in path: the sign-in exchange, `/cookie/sign-in` and `/authorize`. It never happens at the admin UI's sign-in (`gatehouse-issuer-admin`): admins are added by hand.
- The hooks run with stage `login` and the member about to be created (its ID, groups and org). The `admission_rejected` line for one they reject has no `sub`, since that ID never existed.
- A verified email (`email_verified` is the boolean `true`) is copied into the member's `metadata` as `email`, so the portal shows who a random ID belongs to. Nothing else from the upstream is stored with the member.
- `email_domains` matches the part after the last `@`, lower-cased, exactly: a subdomain needs its own entry.
- `org_from_claim`: a value that isn't a non-empty string of at most 128 characters refuses the join, rather than joining with no org.
- Two first sign-ins at once for one upstream subject make one member: the store creates a member only when no member has that subject, and both sign-ins get the one that won. The store protocol gains `join_member` for it.
- A join is audited as `member_joined`, with the new `sub`, the client and the grant.
- A refused join looks the same to the client as before ("this user isn't a member"); the audit line says why (a hook, an unverified email, a domain, a group).
- With `access_requests: true` as well (B58 to B64), joining comes first (decided by Nick on 2026-11-23, when the two were merged). A sign-in that neither matches a member nor joins (no `new_members:`, or a join refused for its email, domain, org claim or groups) is B3's refusal, and is kept as an access request. One the hooks reject isn't kept, so an admin can't approve someone past a hook. A join deletes any request kept for that upstream subject, as saving a member through the API or the portal does.

## Release decisions

Decided by Nick on 2026-11-22, preparing 0.1.0, and as binding as the tables above. The numbering continues from B72.

| # | Question | Decision |
|---|---|---|
| B73 | The README's links and images on PyPI, which can't follow a relative one | **Made absolute at build, pointing at `main`.** README.md keeps its relative links, which work on GitHub, on a branch and in a clone. `hatch-fancy-pypi-readme`, a build-only dependency, rewrites them in the description PyPI shows: images to `raw.githubusercontent.com/…/main/`, other files to `github.com/…/blob/main/`, with `#anchors` left alone. CI fails a wheel whose description still has a relative link or image. They resolve once the repository is public. Rejected: a build hook of our own (code to keep for what the plugin does); absolute links in README.md (on GitHub they'd open `main` even from a branch or a fork); links to the release tag (they'd 404 until it's pushed, and every release would have to be tagged `v<version>`). |
| B74 | A member ID that's also a service client's ID | **Refused, in both directions.** A `client_credentials` token carries its client ID as `sub` (B9), so a member with that ID would be the same subject to every API: "own" rules would let one act for the other, and the admin API would read them as one admin. The config won't load, and a reload is refused, when a YAML member has a service client's ID, or when a service client is given the ID of a member in the store (checked at startup and at every reload). The admin API and portal refuse to create one, by hand or by approving an access request, with "that member ID is taken", the words a taken member ID gets, so an org admin learns nothing about clients; a random ID drawn for a member who joins (B70) is drawn again. Public clients' IDs stay free, since their tokens carry the user's `sub`. Rejected: prefixing a service client's `sub` (`client:ci-bot`), which changes B9 and every API that matches a bot's `sub`; a warning in `SECURITY.md` and nothing else. |
| B75 | Where the Python and JavaScript validators disagreed | **Each takes the stricter side, and the shared vectors hold them to it.** A key source, permission-set source or fetcher of the deployer's own that fails with an error the library doesn't define refuses the token (`unknown kid`, `permission sets unavailable`, or a revocation list never received), with the original error kept as the cause; Python let it escape. An empty URL option (`jwks_url`/`jwksUrl`, a revocation list's `url`, `base_url`/`baseUrl`) is a configuration error, and only leaving it out means the issuer's own URL; JS threw an unclear `TypeError` and Python used the default. Python's `dev` must be exactly `True` or `False`, and its `leeway` an int, never a bool, as JS's already were. The vectors gain a `source_error` setting for the first. Left as they are, since none changes what is accepted: JS reading `127.1` as loopback, as the WHATWG URL parser does; which error type a field getter's failure becomes; the order and quoting of messages when several parts of a request are wrong; small API-shape differences. Rejected: letting unexpected errors escape (a crash, not a refusal, and the ports disagree); treating `""` as the default (an unset environment variable then fetches keys from a URL nobody chose); making JS refuse a non-boolean `dev` (its type says boolean, and `=== true` can't switch dev mode on by accident). |
| B76 | The runtimes js/README.md names | **Tested in CI**, not inferred from "only WebCrypto and `fetch`": the built package runs both vector files and validates one ES256 token end to end, its JWKS fetched by the validator's own fetcher from a stubbed `fetch`, on Node 22.12, 24 and 26, Deno 2, Bun 1, and workerd through Miniflare (a dev dependency only). One script, `js/smoke/smoke.mjs`, runs on all of them. The first run proved the point: Deno's `importKey` accepts a P-256 point off the curve, so `parseJwks` now checks the curve equation itself. The `/mcp` adapter is tested on Node only. Rejected: dropping the claim to Node; the full `node:test` suite on each runtime (it reads files with `node:fs`, which Workers lacks); wrangler (far heavier than Miniflare for one request); deploying to real Workers (an account and secrets in CI). |
| B77 | Tables schema import can't name | **Listed, with why**, on the portal's import page and in `policy schema`'s output: a table whose name has no a-z or 0-9 to make a resource name from (`注文`), and one whose name and both fallbacks (`order`, `orders`, `orders_record`) are taken. The admin adds them by hand. Columns left out were already listed on their table. Rejected: making up a name (`table_1`), which nobody could tell apart; leaving them out silently, which reads as the whole database. |
| B78 | How strictly `rate_limits` is read | **As strictly as the rest of the config.** An entry under `per_ip` or `per_client` needs both `per_minute`, a positive number (a fraction is allowed, for less than one a minute), and `burst`, a whole number of at least 1. A string (`"5"`), `true`, `2.7` or `2.0` as a burst, NaN or infinity is refused, and each error names the field (`rate_limits.per_ip.burst is required`). A key left out keeps its default. Rejected: reading `"5"` as 5 and cutting `2.7` to 2, as before, which hid typos in the one setting that stops a flood. |
| B79 | The quickstart's first step, a YAML file to paste | **`gatehouse-issuer init` writes it:** the README's dev-mode `issuer.yaml`, byte for byte (a test keeps the two the same), never over an existing file, with `--port` changing only `issuer:`. It prints the `serve` command to run next. The README still shows the YAML, so there's one example and the reader still sees the config. Rejected: an interactive wizard (more to maintain, and it hides the config); `--force` (a file is one `rm` away); a template per upstream (only dev mode needs no sign-up). |
| B80 | The quickstart's token step, a curl and a Python one-liner | **`gatehouse-issuer dev token SUB --dev`** mints an ID token from the fake IdP and exchanges it at the running issuer's `/token` (RFC 8693, through `TokenClient.sign_in`), printing the access token alone, so `export ACCESS_TOKEN=$(...)` works. It uses the config's only public client and that client's only audience unless `--client` or `--resource` says otherwise, and refuses to guess among several. Going through the real endpoint keeps the session, refresh token and audit line real. Errors are one line naming the likely cause: nothing listening, the issuer's OAuth error, or something else on the port. The README keeps the curl under "What these did". Rejected: minting the access token locally from the signing key (no session or audit, and it skips the checks it's there to show); printing the whole token response (breaks `$(...)`). |
