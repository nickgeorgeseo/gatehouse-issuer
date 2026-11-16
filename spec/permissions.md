# The gatehouse-issuer permission language, version 1

This is the contract every implementation of the permission matcher has to
meet, in any language. [`vectors.json`](vectors.json) holds the test cases.
An implementation that passes every one of them agrees with this document.

Words in capitals (MUST, MUST NOT) are as in RFC 2119.

## 1. What a permission says

A permission names a resource, a scope, an action and, optionally, a field:

```
order.own.read.status
│     │   │    └ field: which part of the record
│     │   └ action: what the caller does
│     └ scope: whose records: own, org or any
└ resource: what kind of record
```

A token carries a list of permissions in its `perms` claim, with the
language version (`1`) in `perms_v`. A permission that starts with `-` is a
**denial**; every other permission is a **grant**.

## 2. Grammar

```abnf
pattern  = [ "-" ] segment *3( "." segment )   ; one to four segments
segment  = name / "*"
name     = 1*( %x61-7A / %x30-39 / "_" )       ; a-z, 0-9 and _
```

Positions, left to right: 1 resource, 2 scope, 3 action, 4 field.

On top of the grammar, a pattern is valid only if all of these hold:

1. **The scope segment**, when it's a name, is `own`, `org` or `any`.
2. **A pattern of one or two segments ends in `*`.** `order.*` and `*` are
   valid; `order` and `order.own` are not.
3. **Nothing else is allowed.** No whitespace anywhere (implementations
   MUST NOT trim), no empty segments, no upper-case letters, no `-` except
   as the first character, and `*` only as a whole segment (`ord*` is
   malformed). Characters outside ASCII are malformed.

Segments are case-sensitive, which with rule 3 means that any upper-case
letter makes a pattern malformed.

### 2.1 Normal form

Before matching, every pattern is padded to four segments with `*`:

| Written | Normal form | Why |
|---|---|---|
| `order.own.read.status` | `order.own.read.status` | already four |
| `order.own.read` | `order.own.read.*` | a missing field means every field |
| `order.own.*` | `order.own.*.*` | a trailing `*` reaches below |
| `order.*` | `order.*.*.*` | a trailing `*` reaches below |
| `*` | `*.*.*.*` | everything |

So a `*` in the middle of a pattern matches exactly one segment, and a `*`
at the end matches that segment and every segment below it. In the normal
form the two rules are the same thing: every `*` matches one segment.

## 3. Requests

A request is what the caller is trying to do. It's written like a pattern
but with names only: no `*`, no `-`, and a scope that is exactly `own`,
`org` or `any`.

- A **field request** has four segments: `order.own.read.cost` asks "may the
  caller read the `cost` field of this record?"
- An **action request** has three: `order.own.cancel` asks "may the caller
  cancel this record?"

A request that doesn't fit this is an error, not a denial (section 6).

### 3.1 The request's scope

The scope of a request is the narrowest scope the record falls into for
this caller:

- `own` if the caller owns the record,
- else `org` if the record is in the caller's active organisation (the
  token's `org` claim),
- else `any`.

A token without an `org` claim has no active organisation, so its requests
are `own` or `any`. Working out the scope is the job of the code that loads
the record (in Python, `gatehouse_issuer.gatehouse.permits`). The matcher
is given it as part of the request.

## 4. Matching

Scopes nest: `any` ⊇ `org` ⊇ `own`. Give them ranks `own` = 0, `org` = 1,
`any` = 2, and treat a `*` in the scope position as `any`.

A normalised pattern **matches** a request when, position by position:

| Position | Matches when |
|---|---|
| resource, action, field | the pattern segment is `*`, or equals the request segment |
| scope | rank(pattern scope) ≥ rank(request scope) |

The scope rule applies to grants and to denials alike. `order.any.cancel`
matches a request at `own`, `org` or `any`; `-order.own.cancel` matches only
a request at `own`; `-order.any.cancel` matches every request.

### 4.1 Field requests

A field request is **allowed** when at least one grant matches it **and no
denial matches it**.

### 4.2 Action requests

An action request is decided by the patterns that cover **every field**:
those whose normalised field segment is `*`.

An action request is **allowed** when at least one grant whose field is `*`
matches its resource, scope and action, **and no denial whose field is `*`**
matches them.

So:

- `order.own.read` (or `order.own.read.*`) lets the caller make a read call.
  `order.own.read.status` on its own does not; it only answers the field
  request `order.own.read.status`.
- `-order.own.read.cost` doesn't block a read call. It only takes the `cost`
  field out.
- `-order.own.read` (or `-order.own.read.*`, or `-order.own.*`) blocks the
  read call, and every field with it.

This keeps field rules fail-closed: code that makes the call-level check
and forgets to filter fields can show only fields someone denied on
purpose, never fields nobody granted.

### 4.3 Denial always wins

Evaluation ignores specificity and order. A denial that matches beats every
grant that matches, however specific the grant and however broad the
denial: with `order.own.read.status` and `-order.own.read.*`, the field
request `order.own.read.status` is denied.

Because denials nest the same way grants do, a denial at a scope blocks
every request at that scope and below, whatever wider grant the caller also
holds: `-order.own.cancel` with `order.any.cancel` denies `order.own.cancel`.
It doesn't block a request at a wider scope: `order.org.cancel` (a
colleague's order) is still allowed by `order.any.cancel`.

## 5. Pattern sets

A token's `perms` is a JSON array of strings. The set it describes is the
union of its grants and the union of its denials. Order doesn't matter, and
duplicates have no effect. An empty array allows nothing.

## 6. Failing closed

- **One malformed pattern rejects the whole set.** It is never skipped. A
  validator that meets one rejects the token.
- An entry that isn't a string, or a `perms` that isn't an array, is
  malformed in the same way.
- A malformed request is an error. Callers MUST treat an error as a denial.
- A `perms_v` other than `1` is a different language: reject the token.

## 7. Test vectors

[`vectors.json`](vectors.json) is an object with a `cases` array. Each case
has:

| Field | Meaning |
|---|---|
| `id` | a short, unique name |
| `perms` | the pattern set, exactly as a token would carry it |
| `request` | the request string |
| `expect` | `"allow"`, `"deny"` or `"error"` |
| `note` | why, in a sentence |

`"error"` means the pattern set or the request is malformed (section 6).
An implementation passes when, for every case, it returns the expected
result. Any error counts as `"error"` whatever its message.

## 8. What the matcher doesn't decide

- **Whose record it is.** The token can't know who owns a record; the server
  that loads it does (section 3.1).
- **Which fields leave the server.** The matcher says which fields the
  caller may see. Removing the rest from a response is the job of the tool
  (in Python, `fields_allowed` and `redact`).
- **Business rules.** Whether an order can still be cancelled is the
  server's policy, run after the permission check.
