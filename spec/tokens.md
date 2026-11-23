# The gatehouse-issuer access token, and how to validate it

This is the contract every validator of gatehouse-issuer tokens has to meet,
in any language (design decision B30). [`token-vectors.json`](token-vectors.json)
holds the test cases: an implementation that passes every one of them, with
the same reasons, makes the same checks as this document. The permission
language inside the token has its own spec, [`permissions.md`](permissions.md),
and its own vectors.

Words in capitals (MUST, MUST NOT) are as in RFC 2119.

## 1. The token

An access token is a JWS in compact serialisation (RFC 7515), signed ES256,
with the claims of an RFC 9068 access token. Its header carries:

| Header | Value |
|---|---|
| `alg` | `ES256`, always |
| `typ` | `at+jwt` (RFC 9068) |
| `kid` | the RFC 7638 thumbprint of the signing key, as published in the issuer's JWKS |

Its claims are exactly these, and no others:

| Claim | Type | Meaning | Required |
|---|---|---|---|
| `iss` | string | the issuer URL | yes |
| `sub` | non-empty string | the member ID; for `client_credentials`, the client ID | yes |
| `aud` | string, or array of strings | the service or MCP server the token is for | yes |
| `exp`, `iat`, `nbf` | integer seconds | lifetime; 5 minutes by default | yes |
| `jti` | non-empty string | unique token ID, for the audit trail | yes |
| `client_id` | non-empty string | the application the token was issued to | yes |
| `sid` | non-empty string | the session, for revocation | yes |
| `perms` | array of permission patterns | merged grants and denials ([`permissions.md`](permissions.md)); with `perms_ref`, a ceiling on the named sets | yes, may be empty |
| `perms_v` | integer `1` | the permission language's version | yes |
| `perms_ref` | `{"sets": [...], "v": <version>}` | permission sets by reference, for a token too big to carry them; see section 4.5 | no |
| `scope` | string | OAuth scopes (RFC 6749 §3.3), separated by single spaces | no |
| `org` | non-empty string | the active organisation | no |
| `act` | `{"sub": <non-empty string>}` | `agent:<id>` on an agent's token, `client:<id>` on a token `/authorize` gave a client that isn't first-party | no |
| `authorization_details` | array of RFC 9396 entries | pins the token to records; see section 4.4 | no |
| `dev` | `true` | on every token a `--dev` issuer mints | no |

## 2. Strict parsing

Every validator MUST parse exactly as below (decision B31), so that two
implementations never disagree on a token, even one the issuer would never
mint.

**base64url.** Each of the three segments is base64url as RFC 7515 §2 has
it: only `A`–`Z`, `a`–`z`, `0`–`9`, `-` and `_`; no padding; a length that
isn't 1 more than a multiple of 4; and canonical, with the unused bits of the
last character zero (RFC 4648 §3.5). Anything else is malformed. In
particular, `+`, `/`, `=` and whitespace are malformed, not skipped.

**JSON.** The header and the claims are each a JSON object (RFC 8259) that
is also I-JSON (RFC 7493), with these rules on top:

- the bytes are UTF-8, with no byte-order mark;
- no string, member name included, holds a lone surrogate, whether written
  as an escape or encoded;
- no object has two members with the same name, compared after escapes are
  decoded;
- every number is an integer written as `-?(0|[1-9][0-9]*)`, with no
  fraction and no exponent, between −(2^53 − 1) and 2^53 − 1;
- objects and arrays nest at most 16 deep, counting the outer object as 1;
- `NaN`, `Infinity` and anything else outside RFC 8259 are malformed.

**Lengths.** Where this document limits the length of a string, it counts
Unicode code points.

**Case.** `typ` is compared case-insensitively in ASCII only: a `typ` with a
non-ASCII character is never `at+jwt`.

## 3. The JWKS

A validator fetches the issuer's keys from `<issuer>/.well-known/jwks.json`
(or a URL it is given), over https only (plain http to a loopback host for
development), without following redirects. The document is strict JSON
(section 2), an object with a `keys` array. A key is used only if all of
these hold; any other entry is skipped, never an error:

1. it is an object, with a non-empty string `kid`;
2. it has no `d` (no private material), and its `use`, if present, is `sig`;
3. its `alg`, if present and not null, is `ES256`;
4. its `kty` is `EC` and its `crv` is `P-256`;
5. its `x` and `y` are each exactly 32 bytes of strict base64url, each less
   than the field prime p = 2^256 − 2^224 + 2^192 + 2^96 − 1 (WebCrypto
   refuses a coordinate that names a point only after reduction), and the
   point they name is on the curve.

If two usable keys share a `kid`, both are skipped: which one a token meant
would be a guess.

**Caching** (not covered by the vectors, but expected of every
implementation): keys younger than 300 s are used without a request; an
unknown `kid` triggers a refetch at most every 30 s; if a refetch fails, the
last good keys keep working until 24 h after they were fetched, and then
every token is refused with `issuer keys unavailable`.

## 4. Validation

### 4.1 Configuration

A validator is configured with:

| Setting | Default | Rule |
|---|---|---|
| `issuer` | required | an https URL; http only to a loopback host, or in dev mode |
| `audience` | required | one string, or a list of them, none empty or blank. **A validator configured with no audience MUST refuse to start**: a token valid everywhere is what the audience is there to prevent. |
| `leeway` | 30 | whole seconds, from 0 to 300 (a number: `true` isn't 1) |
| `dev` | false | accept tokens marked `"dev": true` |
| `max_token_bytes` | 16384 | |
| revocation list | off | strict mode without a key (section 4.6), with `max_stale` (30 s, more than 0 and at most 60) and `poll_seconds` (5 s, less than `max_stale`) |

A setting that breaks its rule is a configuration error: the validator
doesn't start. Where the JWKS, the revocation list or the permission-set
documents are fetched from defaults to the issuer's own URL when it's left
out; set to an empty string, it's a configuration error, never the default.

### 4.2 The checks, in order

A validator makes these checks in this order, and the first that fails
refuses the token with the reason shown, exactly. `now` is the current time
in whole seconds, rounded down. A reason never contains the token or any
value taken from it.

| # | Check | Reason when it fails |
|---|---|---|
| 1 | The token is a non-empty string | `not a token` |
| 2 | Every character is ASCII | `malformed token` |
| 3 | It is at most `max_token_bytes` characters long | `token too large` |
| 4 | It has exactly two `.` | `malformed token` |
| 5 | The header segment is strict base64url of a strict JSON object (section 2) | `malformed header` |
| 6 | `alg` is the string `ES256` | `algorithm not allowed` |
| 7 | `typ` is a string equal, ignoring ASCII case, to `at+jwt` or `application/at+jwt` | `not an access token (typ)` |
| 8 | The header has none of `crit`, `jwk`, `jku`, `x5u`, `x5c` | `forbidden header parameter` |
| 9 | `kid` is a non-empty string | `no kid` |
| 10 | The JWKS has a usable key with that `kid` | `unknown kid` (or `issuer keys unavailable`, section 3) |
| 11 | The signature segment is strict base64url of exactly 64 bytes, and is a valid ES256 signature (R‖S, RFC 7518 §3.4) by that key over the ASCII bytes of `<header segment>.<payload segment>` | `bad signature` |
| 12 | The payload segment is strict base64url of a strict JSON object | `malformed token` |
| 13 | Every claim is one of those in section 1 | `unknown claim` |
| 14 | Each required claim is present, checked in the order `iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, `sid`, `perms`, `perms_v` | `missing claim <name>` |
| 15 | `exp`, `iat` and `nbf`, in that order, are integers (not booleans) | `claim <name> must be an integer` |
| 16 | `sub`, `jti`, `client_id` and `sid`, in that order, are non-empty strings | `claim <name> must be a non-empty string` |
| 17 | `iss` equals the configured issuer exactly | `wrong issuer` |
| 18 | `aud` is a string or an array of strings, and one of them equals a configured audience | `wrong audience` |
| 19 | `nbf` ≤ `now` + `leeway` | `not yet valid` |
| 20 | `exp` > `now` − `leeway` | `expired` |
| 21 | `iat` ≤ `now` + `leeway` | `issued in the future` |
| 22 | `exp` > `iat`, and `nbf` ≤ `exp` | `inconsistent lifetime` |
| 23 | `perms_v` is the integer 1 | `unsupported perms_v` |
| 24 | `perms` is an array and every entry parses ([`permissions.md`](permissions.md) section 6) | `malformed permission` |
| 25 | `perms_ref`, if present, is as section 4.5 says | `malformed perms_ref` |
| 26 | `scope`, if present and not null, is a string of scope tokens (`%x21 / %x23-5B / %x5D-7E`, one or more each) separated by single spaces | `malformed scope` |
| 27 | `org`, if present and not null, is a non-empty string | `malformed org` |
| 28 | `act`, if present and not null, is an object whose only member is `sub`, a non-empty string. A nested `act` (a delegation chain) is refused. | `malformed act` |
| 29 | `authorization_details`, if present, is as section 4.4 says | `malformed authorization_details` |
| 30 | `dev`, if present, is `true` | `malformed dev claim` |
| 31 | `dev` is absent, or the validator is in dev mode | `dev-mode token refused outside dev mode` |
| 32 | With `perms_ref`: the document for its `v` can be had, and checks out (section 4.5) | `permission sets unavailable` |
| 33 | With `perms_ref`: the document has every set the token names | `unknown permission set` |
| 34 | With a revocation list (section 4.6): the validator holds one that checked out and is no older than `max_stale` | `revocation list unavailable` |
| 35 | With a revocation list: the token's `iat` is at or after the list's `since` | `older than the revocation list` |
| 36 | With a revocation list: it doesn't name the token's `sid` | `session revoked` |
| 37 | With a revocation list: it doesn't name the token's `client_id` as removed at or after the token's `iat` | `client removed` |

### 4.3 What a verified token gives

| Field | Value |
|---|---|
| `subject`, `client_id`, `session_id`, `token_id`, `issuer` | `sub`, `client_id`, `sid`, `jti`, `iss` |
| `audience` | the first configured audience that `aud` names |
| `expires_at` | `exp` |
| `scopes` | `scope` split on single spaces, or none |
| `org`, `act` | the claims, or none |
| `agent` | `act.sub`, or none |
| `authorization_details` | the parsed entries, or none |
| `perms` | what the token allows: `perms`, or with `perms_ref` the named sets ∩ `perms` (section 4.5) |
| `perms_ref` | the parsed claim, or none |
| `dev` | whether `dev` was present |

### 4.4 `authorization_details`

A non-empty array of at most 16 entries. Each entry is an object with only
these members:

| Member | Rule |
|---|---|
| `type` | required; a resource name, `[a-z0-9_]+` |
| `identifier` | optional; a non-empty string of at most 256 code points |
| `actions` | optional; a non-empty array of action names, `[a-z0-9_]+`, with no duplicates |

Any other member (`locations`, `datatypes`, `privileges`, ...) makes the
claim malformed: a field the issuer can't enforce is refused, never passed
along as if it were enforced. An `identifier` or `actions` that is null
counts as absent, as an optional claim that is null does (checks 26 to 28).

### 4.5 Permission sets by reference

A token whose permissions won't fit (design decisions B36 to B39) names
permission sets instead of spelling them out:

```json
"perms_ref": {"sets": ["buyer-basic", "ops"], "v": "Zm9v...43 characters"},
"perms": ["*"]
```

**The claim.** An object with exactly two members: `sets`, an array of 1
to 256 distinct strings, each 1 to 128 code points long; and `v`, exactly
43 characters of canonical base64url that decode to 32 bytes (a SHA-256).
Anything else is `malformed perms_ref`.

**What it allows.** A request is allowed only when the union of the named
sets allows it **and** `perms` allows it, each as
[`permissions.md`](permissions.md) decides. This is their intersection:
`perms` is a ceiling, `["*"]` when nothing narrows the sets (a first-party
token), and an agent's or client's ceiling otherwise.

**The document.** The validator gets the document for `v` from
`<issuer>/permission-sets/<v>`, fetched like the JWKS (https only, plain
http to a loopback host for development, no redirects), at most 512 KiB.
It checks out only if all of these hold, and otherwise the token is refused
with `permission sets unavailable`:

1. the SHA-256 of the exact bytes received, in base64url, is `v`;
2. the bytes are strict JSON (section 2): an object with exactly
   `perms_v`, the integer 1, and `permission_sets`, an object;
3. every member of `permission_sets` is a permission set: an array of
   patterns that parses.

A version is the hash of its document, so a document that checked out
never changes: a validator keeps it as long as it likes. A fetch that
failed is not retried for the same version for 5 seconds.

### 4.6 The revocation list

A validator in strict mode (design decisions B32 to B35) polls the issuer's
list of what was revoked recently, and refuses any token on it. The list is
public and signed with the issuer's own key, so the validator holds no
secret.

**Fetching.** From `<issuer>/revocations`, fetched like the JWKS (https
only, plain http to a loopback host for development, no redirects), at
most 2 MiB. While the validator holds a usable list it fetches a new one
every `poll_seconds`; while it doesn't, at most once a second.

**The list** is a JWS in compact serialisation. It checks out only if all
of these hold; a list that doesn't is treated as one never received:

1. it is ASCII with exactly two `.`, and each segment is strict base64url
   (section 2); the header and payload are strict JSON objects;
2. the header's `alg` is `ES256`, its `typ` is exactly `revocations+jwt`,
   its `kid` is a non-empty string, and it has none of `crit`, `jwk`,
   `jku`, `x5u`, `x5c`;
3. the signature is a valid ES256 signature, as in check 11, by the
   issuer's key with that `kid` (section 3);
4. the payload has exactly these members: `iss`, equal to the configured
   issuer; `iat`, an integer no later than `now` + 30; `since`, an integer
   no later than `iat`; `sids`, an array of distinct non-empty strings; and
   `clients`, an object whose every member is a non-empty string naming an
   integer.

**Using it.** A list is usable while `now` − `iat` ≤ `max_stale`; of two
lists that checked out, the one with the later `iat` is kept. A token is
refused if its `iat` is before `since`, if its `sid` is in `sids`, or if
`clients` names its `client_id` with a time at or after the token's
`iat`: a client or agent removed from the issuer's config, whose tokens
from before then are refused, while tokens issued after it was put back
are not.

The list names every session revoked, and every client and agent removed,
at or after `since`, which the issuer sets to the longest token lifetime
plus its leeway ago. A token issued before `since` could have been revoked
before the list begins, so the list can't clear it. A validator with the
default leeway has refused such a token as expired already; one with more
leeway, or a clock running behind the issuer's, refuses it here instead
of trusting a list that no longer reaches it.

### 4.7 A source that fails

A validator may be given a key source, a permission-set source, or a
fetcher of the deployer's own. When one fails with an error that isn't one
the implementation defines (no such key, keys unavailable, a document
unavailable), the token is refused all the same, never let through and
never left to crash the caller: a key source's failure is `unknown kid`,
a permission-set source's is `permission sets unavailable`, and a failed
revocation-list fetch, or a key source failing while the list is checked,
is a list never received (`revocation list unavailable` once there's no
usable list). An implementation should keep the original error with the
refusal, for whoever debugs the source, and should let an interrupt or a
cancellation through rather than turn it into a refusal.

## 5. Test vectors

[`token-vectors.json`](token-vectors.json) is an object with:

| Field | Meaning |
|---|---|
| `version` | `1` |
| `jwks` | the key set every case is checked against, including entries section 3 says to skip |
| `validator` | the settings every case uses, unless the case overrides some: `issuer`, `audience`, `leeway`, `dev`, `max_token_bytes`, and `now`, the clock |
| `permission_sets` | the documents a validator can fetch, by version: each is the document's exact text, and a document that doesn't check out is one the validator can't use |

A case's `validator` may also set `revocation_list`: the text the issuer's
`/revocations` returns for the case, or `null` for a fetch that fails. The
validator is then in strict mode (section 4.6), with `max_stale` 30 unless
the case sets `revocation_max_stale`, and its first poll happens at `now`.
A case's `validator` may also set `source_error` (section 4.7) to make one
source fail with an error the implementation doesn't define: `keys` (the
validator's key source), `permission_sets`, `revocation_fetch` (fetching
the list), or `revocation_keys` (the key source the list is checked with).
| `cases` | the cases |

Each case has:

| Field | Meaning |
|---|---|
| `id` | a short, unique name |
| `token` | the token, exactly as a client would send it |
| `validator` | optional: settings that replace the defaults for this case |
| `expect` | `"accept"` or `"refuse"` |
| `reason` | for `"refuse"`, the reason, exactly as section 4.2 gives it |
| `verified` | for `"accept"`: the fields of section 4.3 the case pins, with `perms` as the token's `perms` claim, and `requests`, an object of requests and whether the verified token's permissions `"allow"` or `"deny"` each |
| `note` | why, in a sentence |

An implementation passes when every case is accepted or refused as its
`expect` says, a refusal's reason is exactly `reason`, and every field in
`verified` matches. `scripts/make_token_vectors.py` writes the file; ES256
signatures are randomised, so the file is committed rather than rebuilt.
