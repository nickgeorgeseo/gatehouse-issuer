# Security

`gatehouse-issuer` mints the tokens other services trust, so it's held to the
standard it asks of them: fail closed, say what's trusted, and never put a
token in a log.

## Reporting a vulnerability

Email **nick@nickgeorgeai.com** with the details. You'll get a reply within
72 hours. Please don't open a public issue for anything exploitable; give me
a chance to ship the fix first.

## The shape of it

One issuer mints tokens. Every other service, MCP servers included, only
validates them. Tokens are ES256 JWTs. Only the issuer holds the private
key; validators fetch the public keys from `/.well-known/jwks.json` and hold
no secret at all, so no service can mint a token, however compromised it is.
That's the difference from a shared-secret (HS256) setup, where every
validator can also forge.

## What's verified

**By every validator** (`TokenValidator` and `IssuerTokenVerifier` in Python,
`TokenValidator` in [`js/`](js)), on every token, in the order and with
the reasons [`spec/tokens.md`](spec/tokens.md) gives. Both languages pass
[`spec/token-vectors.json`](spec/token-vectors.json):

| Check | Refused when |
|---|---|
| Algorithm | `alg` is anything but `ES256`: no `none`, no HMAC, no algorithm confusion |
| Type | `typ` isn't `at+jwt` (RFC 9068), so an ID token can't pass as an access token |
| Header | there's no `kid`, or there's `crit`, `jwk`, `jku`, `x5u` or `x5c` (keys come from the JWKS only) |
| Signature | the published key for that `kid` doesn't verify it, or the `kid` isn't published |
| Issuer and audience | `iss` isn't the configured issuer, or `aud` isn't this service. A validator with no audience refuses to start |
| Lifetime | `exp` passed, `nbf` or `iat` are in the future (30 s leeway), or the times are inconsistent |
| Claim set | a claim outside the format, a required claim missing or mistyped, `perms_v` other than 1, one permission that doesn't parse, or a nested `act` |
| Dev mode | the token carries `"dev": true` and the validator isn't in dev mode |
| Parsing | a segment isn't strict base64url (RFC 7515: no padding, no `+` or `/`, canonical bits), or the header or claims aren't I-JSON (RFC 7493) with integer-only numbers: no duplicate names, no `NaN`, no `1.0`, no lone surrogates |
| Permission sets by reference | with `perms_ref`: the document for its version can't be fetched, doesn't hash to the version, or doesn't name every set the token does. The token then allows only what both the named sets and its inline `perms` allow |
| Strict mode, by revocation list | the list names the token's session, or its client as removed at or after the token was issued; the token was issued before the list begins (`since`), so a revocation older than the list can't be missed whatever the validator's leeway or clock; or the newest good list is older than `max_stale` (30 s, at most 60) |

**By the issuer**, on every request to `/token`:

- **Sign-in:** the upstream ID token's signature against the provider's
  JWKS (asymmetric algorithms only), `iss`, `aud` (and `azp`), `exp`,
  `iat`, a usable `sub`, and for Firebase a past `auth_time`. Then that
  `sub` must map to a member, and every admission hook must admit. With
  `new_members:`, a `sub` that maps to no member may join instead: only
  with a verified email in `email_domains` when that's set, only into
  groups still marked `assignable`, and only once the hooks admit the
  member about to be made. Two first sign-ins at once make one member.
  The admin UI's sign-in never makes one.
- **Refresh:** the refresh token exists, belongs to the client presenting
  it, its session is live, and it hasn't been used before (see
  [refresh tokens](#refresh-tokens)). The member must still exist, and the
  admission hooks run again. `authorization_details`, when sent, must
  parse, and is checked before the refresh token is spent; it narrows only
  the access token returned, never the session.
- **An agent's exchange:** the agent's `actor_token` is a JWT signed by the
  agent's registered key, for the token endpoint, living at most five
  minutes, and never seen before. The user's token must be this issuer's,
  issued for that agent's own audience, carrying no `act`, with a live
  session. The new token's permissions are the user's intersected with the
  agent's ceiling (and with any `authorization_details`), and it expires no
  later than the user's token. If the user's token is pinned, the agent's
  token keeps those pins, and an entry the agent sends must fit inside one
  of them. If it isn't, the agent's `needs_user_pin` patterns are cut from
  its ceiling, whatever the agent pins itself.
- **`client_credentials`:** a `private_key_jwt` assertion, checked the same way.
- **Every grant:** the `resource` is one the client (or agent) may have,
  scopes are only ones it may have, and the token fits the 8 KB budget.
- **A refresh** of a session that `/authorize` started for a client that
  isn't first-party stays on the resource the user consented to.
- **`authorization_code`:** the code exists, is unused and under 60 s old,
  and was issued to this client for this `redirect_uri` and `resource`;
  the PKCE `code_verifier` hashes to its challenge (S256 only); the member
  still exists. A code used twice revokes the session its first use
  started.

**At `/authorize`**, before the user sees anything:

- The client is a registered public client with redirect URIs, or one whose
  Client ID Metadata Document checks out (below), and the `redirect_uri` is
  one of its own: https compared exactly, loopback compared on everything but
  the port. Until both are known good, an error is a page on the issuer,
  never a redirect anywhere.
- `response_type=code`, PKCE with S256, exactly one `resource` the client
  may reach, and scopes it may ask for. A client that isn't first-party must
  end up with at least one scope.
- The pending request is bound to the browser that started it with a
  `__Host-` cookie, lives ten minutes, and is used once. The consent form
  and the dev form must be posted from the issuer's own pages
  (`Sec-Fetch-Site: same-origin`, or the issuer's `Origin`). The hand-off
  page's post must carry that page's `Origin`, and its answer is a one-time
  proof that only the posting browser sees: going on needs that proof and
  the binding cookie together, so the browser that signed in and the one
  that started must be the same.
- Sign-in at an OIDC provider uses the issuer's own PKCE, `state` and
  `nonce`, and checks `iss` on the callback (RFC 9207). The ID token gets
  the sign-in checks above, plus its `nonce`.
- Every answer to the client carries `state` untouched and `iss`. Pages
  can't be framed, run no JavaScript, and are never cached.

**Client ID Metadata Documents** are fetched from a URL the client chose,
so the fetch is guarded: https only; DNS resolved by the issuer and every
address public (no private, loopback, link-local, shared, reserved or
multicast address, IPv4-mapped and NAT64 forms included); the connection
pinned to the address that was checked, so DNS can't be rebound between
the check and the connection; TLS verified; no redirects; 5 KB and JSON
only; 5 seconds for the whole fetch, enforced by shutting the socket down at
the deadline, so a server that drips bytes can't stretch it. At most 8
fetches run at once and none waits on another, so a slow client's site
can't tie up the threads the store's calls share. The document's `client_id` must be its own URL, its
redirect URIs must pass the rules above, and it may not carry a client
secret.

**At `/introspect`:** the caller is a service client with `private_key_jwt`
and sees only tokens for the audiences it `introspects`. A token is active
only if this issuer signed it, it hasn't expired (no leeway: the issuer is
the authority), its session is live, and its member, client and agent
still exist. A client known by its metadata document must still be accepted
by `client_metadata` for that audience.

**At `/revocations`:** the list is signed with the issuer's own key and
`typ: revocations+jwt`, so a list can't pass as an access token or the
reverse. It names sessions by their random `sid` and clients and agents by
ID, and nothing else; it's public, and the same for everyone. It says
where it begins (`since`), and a validator refuses tokens issued before
then. A validator
checks its signature, issuer and age, and treats a list that doesn't check
out as one it never got.

**At `/permission-sets/<v>`:** served only when an audience is marked
`perms_by_reference`, and public then. A version is the SHA-256 of its
document, and the signed token names it, so a validator needs no other
signature to know the document is the issuer's.

**At `/admin/ui/`:** the same checks as the admin API, made by the same
code (`AdminService`). Its built-in client, `gatehouse-issuer-admin`, gets
tokens only through `/authorize` with PKCE (the ID-token exchange refuses
it), and no YAML client, agent or cookie-mode client can take its ID. The
policy view needs `policy.any.read` and the keys view `key.any.read`. The token and refresh token sit in
`HttpOnly`, `Secure`, `SameSite=Strict` cookies scoped to `/admin/ui`. The
pending sign-in is bound to the browser that started it by a `SameSite=Lax`
cookie holding its `state` and PKCE verifier, and the callback checks
`state` and `iss` (RFC 9207). Every form post needs `Sec-Fetch-Site:
same-origin` or the issuer's `Origin`. Pages run no JavaScript, can't be
framed, and escape every value.

**At `/cookie/*` and in `CookieBearer`:** a request that can change
anything needs `Sec-Fetch-Site: same-origin`, or an `Origin` on the list.
A request with neither header is refused.

**At `/admin/*`:** an access token for `<issuer>/admin` whose session is
still live, with no `act` (no agent and no third-party client). The
permission is checked against the member the request is about, so `org`
reaches only the caller's own org. Where a member lands (created, or moved
to another org) is checked against that org alone, never as `own`, so an
org admin can't move themselves into another org. A member can be put only in groups
marked `assignable`. Policy is written there only with `policy: store`, and
only by a caller holding `policy.any.manage`, a whole document at a time
against the revision it read (409 if another save got in first).

**Policy edits** (`policy: store`, from the API, the portal or the CLI):
every save is parsed in full before it's stored, as the YAML is, so a
pattern that doesn't parse, or names something the catalog lacks, is
refused rather than saved. A change is also refused if it would take
`policy.any.manage` from the admin making it, remove a group someone is
still in or a service client names, or remove a catalog entry a
permission set or a YAML ceiling uses. A form that sends a whole object
carries the revision it was rendered from, so it can't undo a change saved
after it was opened. A stored revision that fails to parse (one written by
another version, say) is never used: every replica puts the newest one
before it that parses in force, with none nobody may do anything, and the
next save supersedes it.

**Admin rights follow the caller's groups now:** the admin API and portal
allow only what both the admin token and the caller's current groups
allow, so moving an admin out of a group ends those rights at their next
request, not when their token expires.

**Access requests** (`access_requests: true`, off by default): a sign-in
is recorded only at the two places B3 refuses it, after the upstream ID
token has passed every check, so a forged or expired token adds nothing.
What's kept is fixed (the upstream `iss` and `sub`, `email`,
`email_verified`, `name`, and the client), each cut to a set length and
stripped of control characters, and the refused person sees exactly what
they saw before. Anyone who can sign in upstream can add entries, so the
store is bounded: one per upstream subject, 7 days after they last tried,
and 200 at most, with each drop audited (`access_request_dropped`), on top
of the per-IP rate limits. Requests are named in URLs by a random ID,
never by the upstream subject. Listing them needs `member.any.read`,
because a request belongs to no org; approving makes the same checks as
creating a member (by the org chosen, assignable groups only) and only ever
creates one, so it can't re-point an existing member's upstream subject;
dismissing needs `member.any.manage` and a ticked box.

**Schema import:** only databases the config names under `schema_sources`
are read, never a connection string from a request. Postgres is read with
one parameterised query on `information_schema`, in a read-only
transaction with a 5 s statement timeout; a SQLite file is opened with
`mode=ro` and `query_only`. Table and column names are only ever shown
(escaped) and turned into names that must match `[a-z0-9_]+`.

## What's trusted

| Trusted | What the issuer relies on | When that isn't acceptable |
|---|---|---|
| **The upstream identity provider** | Whoever it says signed in, signed in. The issuer adds no passwords and no MFA. | Choose a provider whose sign-in you trust, enforce MFA there, and use admission hooks for the rules your app adds. |
| **A user's upstream ID token** | A public client has no secret, so anyone who holds a user's valid ID token can exchange it for a token pair, as any registered public client. The ID token is the credential. | Keep ID tokens short-lived at the provider. Use `/authorize`, where PKCE binds sign-in to the client that started it. |
| **The issuer's own credential at the provider** | `upstream.login`'s private key or client secret lets the issuer swap the provider's codes. Whoever holds it can act as the issuer at the provider. | Prefer `private_key_jwt`. Keep the file mode 0600 (others' access is refused), and register exactly `<issuer>/authorize/callback` as its redirect URI. |
| **A client's metadata document** | A metadata-document client is whoever controls that URL. Its name and redirect URIs are what its document says. | The consent page shows the document's host and where the client returns to, and warns when every redirect URI is loopback (anything on the user's machine could claim one). Narrow `client_metadata.allow_hosts`, `audiences` and `scopes`. |
| **The hand-off sign-in page** | With Firebase, your page signs the user in and posts the ID token back. The issuer checks the token fully, but trusts the page to post to the issuer and nowhere else. | Use `examples/firebase_login`'s rules: the issuer URL fixed in the page, never taken from the link; `no-referrer`; a top-level form post. |
| **The user's consent** | A user who allows a client lets it act for them within its scopes. The issuer shows who the client is; the user decides. | Keep scope ceilings narrow, give each client a `ceiling`, and let services refuse `act` tokens for what only the user may do (`permits(..., agents=False)`). |
| **Cookie mode's one host** | The access cookie is sent to every path on the host, so every service there sees it. | Route only services that validate it under that host, and wrap each in `CookieBearer` (or the same `check_csrf`). |
| **A strict-mode validator's key** | A validator with an `Introspector` signs `private_key_jwt` assertions, so it holds a key, which plain validators don't. Whoever holds the key can ask about tokens for its audiences. | Only where strict mode is worth it; keep `introspects` to that validator's own audience. Or use the revocation list, which needs no key. |
| **The revocation list's freshness** | A validator in strict mode by list trusts the issuer to list what it revoked, and refuses everything when it can't get a list younger than `max_stale`. The issuer becomes a dependency of that validator's availability, as with introspection. | Run the issuer with replicas; keep `max_stale` short. A validator that must keep working through an issuer outage shouldn't run in strict mode. |
| **Public permission sets** | With an audience marked `perms_by_reference`, anyone can read every permission set's patterns at `/permission-sets/<v>`. Tokens already show the patterns they carry; the document shows them all. | Name sets and resources nothing sensitive, or keep tokens inline and trim the sets. |
| **`policy.any.manage`** | With `policy: store`, whoever holds it can change any permission set and group, their own included, so it is root in all but name. Changes are audited (`policy_saved`) and kept as revisions, which can be restored. | Give it to few admins, review the history, and keep a copy of the policy outside the store (`gatehouse-issuer policy export`). |
| **A schema source's role** | The portal and `policy schema` read a `schema_sources` database's table and column names with the role its DSN names. | Give that role access to the schema and nothing more; it never needs to read a row. |
| **An access request's name and email** | They are what the person's ID token says. Some providers let anyone sign up and type any name or email, so "ceo@yourcompany.com" may be no one of the kind. The portal marks an email the provider didn't verify. | Approve only people you can place by other means; prefer providers that verify email; give approved members the smallest groups that work. |
| **The admin UI's browser** | An admin signed in to `/admin/ui/` holds an admin token in a cookie on the issuer's host for up to 12 hours (30 minutes idle). Anything that can act in that browser on the issuer's origin can act as that admin. | Sign out when done; give admins only the permissions they use; host nothing else that runs untrusted script on the issuer's origin. |
| **The store's credentials** | Whoever can write to the store (the SQLite file, or the Postgres database) can end sessions, add members (with `membership: store`), and change key timestamps (with KMS keys). | Give the issuer's database user only its schema. The DSN never holds the password; libpq's `PGPASSWORD`, `~/.pgpass` or IAM does. |
| **Cloud KMS IAM** | With `keys.gcp_kms`, whoever may sign with the CryptoKey can mint tokens. | Give the serving account `cloudkms.signerVerifier` and `publicKeyViewer` on that one key only; run `keys init`, `rotate`, `revoke` and `prune` as an operator with `cloudkms.admin`. |
| **The config file** | Members, groups, permission sets, clients, agents and ceilings are exactly what it says, and admission hooks are the code it names. Whoever can edit it can grant anything. | Keep it in version control with review, mount it read-only, and give the issuer's host no wider access than it needs. |
| **The key file and its host** | The private signing key is in `keys.json` (mode 0600, refused if others can read it). Whoever reads it can mint any token. | Mount it as a secret, or keep the key in Cloud KMS (`keys.gcp_kms`), where it never leaves the KMS. Other KMSs fit the `KeyBackend` protocol. |
| **An agent's or service's private key** | Whoever holds it can act as that client, within its ceiling or groups. | Keep it in the agent's own secret store, rotate it by changing the JWK in the config, and keep ceilings narrow. |
| **A pin the agent chooses** | An agent's own `authorization_details` say what the agent decided; in an agent a model drives, a prompt-injected decision included. Such a pin limits a token that leaks, not the agent. | Put what the user must choose under the agent's `needs_user_pin`, so it needs a pin the user's front end made at refresh, and keep mcp-gatehouse's approval on destructive tools. |
| **Who may join** (`new_members:`) | Whoever the upstream signs in becomes a member with `new_members.groups`: with open sign-up at the provider, anyone. Their `org` is whatever the provider puts in `org_from_claim`, and `org` scope reaches every record in that org. | Give those groups `own`-scoped permissions only; add `email_domains` (verified emails only) for a B2B app; name an org claim the provider sets and the user can't (never a profile field); add the rules your app needs as admission hooks. |
| **The front end's refresh token** | A user's pin is whatever the holder of the session's refresh token asks for at refresh. The agent never holds it, so it can't make one. | Keep the refresh token in the front end only, never with the task you hand the agent; pin from what the user actually picked. |
| **The validator's own code** | `permits()` decides "own" and "org" from the record your loader returned. A loader that reads the wrong row is enforced faithfully. | Load through the database's own access control, as mcp-gatehouse's `examples/orders_postgres.py` does. |
| **Field filtering** | `fields_allowed` and `redact` remove fields only where a tool calls them. A tool that forgets shows every field the token didn't explicitly deny (a field nobody granted never opens a call, though: a call needs a grant covering every field). | Return records through `redact()` in every tool that returns one, and test it. |
| **The clock** | Lifetimes, rotation and key states read the system clock, with 30 s leeway. | Run NTP on the issuer and on validators. |
| **Rate limits** | Counted per process. With N replicas the effective limit is N times the configured one. | Rate-limit at the load balancer too. Shared limits come with a shared store. |

## Revocation latency

Access tokens are validated offline, so revoking something can't recall a
token already issued. What revocation does, and how long until it bites:

| You do | Takes effect at the issuer | Tokens already issued |
|---|---|---|
| Revoke a session (`/revoke`, or `gatehouse-issuer sessions revoke SID`) | At once: no refresh, no agent exchange | Live until they expire: at most `tokens.access_seconds` (300 s) plus the validators' 30 s leeway |
| Revoke every session of a member (`sessions revoke-member ID`) | At once | The same: at most 330 s |
| Remove a member from the config | At the issuer's next `/token` or `/revocations` request after the file reloads (checked every 2 s): their live sessions are revoked | At most one access-token lifetime; at a strict-mode validator, within seconds |
| Change a member's permissions in the config | At their next refresh, once the file reloads | At most one access-token lifetime |
| Change a permission set or group in the store (`policy: store`) | At their next refresh: at once on the replica that saved it, within 2 s on the others | At most one access-token lifetime |
| Remove an agent or a client from the config | At once, once the file reloads: no new tokens | At most one access-token lifetime; at a validator with a revocation list, refused within seconds, as the list names it |
| An admission rule changes (a new agreement version) | At the session's next refresh, which revokes it | At most one access-token lifetime |
| A refresh token is reused after the grace window | At once: the whole session is revoked | At most 330 s |
| Revoke a signing key (`keys revoke --kid=KID`) | At once: it leaves the JWKS | Accepted by validators until they refetch the JWKS: at most `keys.jwks_cache_seconds` (300 s) |
| Any of the above, at a strict-mode validator (`introspect=`) | At once | Refused at that validator within its `cache_seconds` (10 s by default, at most 60) |
| Any of the above, at a validator with a revocation list (`revocations=`) | At once | Refused within the poll interval (5 s) plus the issuer's 5 s reuse of the list it signed; every token is refused if the list is older than `max_stale` (30 s) |

An agent token lives no longer than the user's token it came from, and at
most `tokens.agent_seconds` (300 s). A validator that can't wait can run
in strict mode: polling the issuer's signed revocation list, or asking
the issuer about each token (RFC 7662).

## Refresh tokens

Refresh tokens are 256-bit random strings, stored only as SHA-256 hashes,
grouped into a session, and rotated on every use. A retired token presented
again more than `tokens.refresh_grace_seconds` (5 s) after it was rotated is
treated as stolen: the whole session is revoked and the event is audited.
Inside the window it gets a sibling token in the same session, so a page
that fires several requests at once doesn't log its user out. The cost: a
thief who replays a stolen token within 5 s of the real client's refresh
gets a sibling too, undetected. Set the window to 0 to refuse that, at the
price of the race.

Sessions end after `tokens.refresh_idle_seconds` (1 hour) without a refresh,
and after `tokens.session_max_seconds` (30 days) whatever happens.

## Keys

Every key has a `kid` (its RFC 7638 thumbprint). Scheduled rotation
(`gatehouse-issuer keys rotate`) publishes the new key one JWKS cache period
before it signs, so every validator has it before the first token arrives,
and keeps the old key published until the last token it signed has expired.
Then `keys prune` deletes it.

### Emergency rotation, after a key is exposed

1. `gatehouse-issuer keys rotate --now`: a new key signs at once. Validators
   that haven't refetched the JWKS refuse new tokens until they do (they
   refetch on an unknown `kid`, at most every 30 s).
2. `gatehouse-issuer keys revoke --kid=<the exposed kid>`: it leaves the
   JWKS at once. Validators drop it at their next refetch, within
   `keys.jwks_cache_seconds`. (Keep the `=`: a kid can start with `-`.)
3. Revoke every session (`sessions revoke-member` per member, or delete the
   session store) if the attacker could have minted tokens with live
   sessions behind them.
4. Find what the key signed: every token is in the audit log by `jti`, with
   its `sid`, `sub` and `client_id`.

Revoking the signing key without a newer one leaves the issuer with nothing
to sign with. It then refuses to issue (`/healthz` says why) rather than
fall back to an older key.

## Dev mode

`--dev` turns on generated keys and the fake upstream identity provider, and
nothing else turns them on: a config naming the dev upstream refuses to load
without the flag. Every token a dev issuer mints carries `"dev": true`, and
every validator refuses it unless that validator was started in dev mode
too. A dev token can't be mistaken for a real one by a production service.

Dev mode also keeps its own state: its generated signing key, its SQLite
store and the fake provider's key live under `<data_dir>/dev/` (decision
B50). A production run from the same folder never signs with the dev key or
refreshes a session the fake provider started; without its own key file it
refuses to start. A key file or store you name in the config is used as
named, so don't point a production config at dev's.

## Logs

No token, ID token, refresh token or client assertion is ever logged, and
nor are authorization codes, PKCE verifiers, `state`, `nonce` or pending
request handles. Codes, refresh tokens, browser bindings and upstream
`state` are stored only as SHA-256 hashes. Audit events are built from a
fixed list of fields (`jti`, `sid`, `sub`, `client_id`, `act`, `aud`,
scopes, reasons). Refusal messages never echo
token material. `/token` refuses parameters in the URL, so a token can't
land in an access log, and the server runs with uvicorn's access log off.
`sub` is a member ID you chose, and `sid`/`jti` are random, but the audit
log is still a record of who did what. Keep its retention in line with that.

With `access_requests: true`, the store keeps the email and name of people
who aren't members, for 7 days after they last tried to sign in (a
dismissal or an approval removes them sooner). The audit trail never
carries them, nor their upstream subject.
