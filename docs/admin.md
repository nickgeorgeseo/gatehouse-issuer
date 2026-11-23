# Administering it

Once the issuer runs: members, sessions and policy, from the admin API,
the admin portal or the command line. Members in the store, and sign-up,
are in [going to production](production.md#members-and-sign-up).

## Policy in the store

With `policy: store`, which needs `membership: store`, the resource
catalog, groups and permission sets live in the store, and admins edit
them in the portal. Every save is a revision that records who made it and
what changed, any revision can be restored, and replicas pick a save up
within 2 seconds. Seed it, and back it up, from the command line:

```bash
gatehouse-issuer policy import policy.yaml     # add or replace what the file names
gatehouse-issuer policy export > policy.yaml   # the newest revision, as YAML
gatehouse-issuer policy replace policy.yaml    # the file becomes the whole policy
gatehouse-issuer policy history
```

## The admin API

Add `https://auth.example.com/admin` to `audiences` and call
`/admin/members`, `/admin/sessions`, `/admin/consents` and `/admin/policy`
with an access token for it. What a caller may do is a
permission like any other: `member.org.manage` lets an org admin manage
the members of their own org, and nobody else's. Members can be put only
in groups marked `assignable: true`. `PUT /admin/policy` takes the whole
policy and the revision it replaces, and answers 409 if someone saved
first, so automation can keep the policy in git.

## The admin portal

`admin_ui: true` serves it at `/admin/ui/`:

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

## Reading a database's schema

Reading a database's schema for the catalog needs only a role that can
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

With [`new_members:`](production.md#members-and-sign-up) as well, joining comes first. Someone who
can't join (their email's domain isn't listed, say) is kept as a request;
someone your admission hooks reject isn't, so approving can't get round a
hook. Joining clears any request kept for that person.
