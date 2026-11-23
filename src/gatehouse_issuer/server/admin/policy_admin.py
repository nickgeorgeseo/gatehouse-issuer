"""Editing policy from the admin API and portal (decisions B54 to B57).

Reading needs ``policy.any.read``, and any change ``policy.any.manage``,
which can grant anything (it is root in all but name). Changes need
``policy: store``; with ``policy: yaml`` the policy is read-only here.

Every change is made the same way: read the newest revision, apply the
change to its document, check the result, and save it as the next revision
(compare-and-swap, so a save another replica made first is never lost: a
one-change edit is applied again to the newer revision, and a whole-policy
``PUT`` is refused with 409). The checks, on top of :func:`parse_policy`'s:

- a YAML ceiling (agent, client or scope) mustn't come to name something
  the catalog no longer has;
- a group can't go while a member is in it or a service client names it;
- the admin making the change must keep ``policy.any.manage``, so nobody
  locks themselves out from the portal.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Mapping, Sequence

from ...permissions import SCOPES, MalformedPermission, Pattern, PermissionSet
from ..membership import ServiceClient
from ..policy import Catalog, Policy, Resource, describe_changes, edited, parse_policy, summarise
from ..store import PolicyConflict, PolicyRevision
from ..values import ConfigError
from .caller import Caller, Refused

if TYPE_CHECKING:
    from ..issuer import Issuer
    from ..policy import PolicySource

__all__ = ["PolicyAdmin", "PolicyView"]

#: How many times a one-change edit is applied again after another save got in first.
RETRIES = 3


@dataclass(frozen=True)
class PolicyView:
    revision: int
    """The store's revision, or 0 with ``policy: yaml``."""
    policy: Policy
    in_store: bool
    warnings: tuple[str, ...]
    """What in the YAML the policy doesn't back: ceilings naming things the
    catalog lacks, service clients naming groups it lacks."""


class PolicyAdmin:
    def __init__(self, issuer: Issuer) -> None:
        self.issuer = issuer

    # --- reading -------------------------------------------------------------------------------

    def view(self, caller: Caller) -> PolicyView:
        caller.need("policy", "any", "read")
        return self.snapshot()

    def snapshot(self) -> PolicyView:
        issuer = self.issuer
        directory = issuer.directory
        warnings = directory.catalog.problems(directory.ceilings())
        warnings += [f"service client {c} names group {g!r}, which the policy doesn't have: it grants nothing"
                     for c, g in directory.missing_groups()]
        warnings += [f"{problem}: nobody can join at sign-in until it's fixed"
                     for problem in directory.new_member_problems()]
        revision = issuer.policy.current()[0] if issuer.policy is not None else 0
        return PolicyView(revision, directory.policy, issuer.policy is not None, tuple(warnings))

    def may_manage(self, caller: Caller) -> bool:
        return self.issuer.policy is not None and caller.may("policy", "any", "manage")

    async def revisions(self, caller: Caller, *, limit: int = 50) -> list[PolicyRevision]:
        caller.need("policy", "any", "read")
        source = self.editable()
        return await self.issuer.db(source.store.policy_revisions, limit=limit)

    async def revision(self, caller: Caller, revision: int) -> tuple[PolicyRevision, PolicyRevision | None]:
        """A revision, and the one before it (``None`` if it's gone or there's none)."""
        caller.need("policy", "any", "read")
        store = self.editable().store
        found = await self.issuer.db(store.policy, revision)
        if found is None:
            raise Refused(404, "not_found", "no such revision (the store keeps the newest 200)")
        before = await self.issuer.db(store.policy, revision - 1) if revision > 1 else None
        return found, before

    def editable(self) -> PolicySource:
        if self.issuer.policy is None:
            raise Refused(409, "invalid_request",
                          "the policy lives in the YAML (config as code); set policy: store to edit it here")
        return self.issuer.policy

    # --- changing ------------------------------------------------------------------------------

    async def change(self, caller: Caller, apply: Callable[[dict[str, Any]], None], *, summary: str | None = None,
                     expected: int | None = None) -> int:
        """Apply ``apply`` to the policy in force and save the result: the new
        revision, or the same one if nothing changed. With ``expected`` (the
        revision a form or document was made from), refuse if the policy in
        force isn't that one any more. The save follows the store's newest
        revision, so one that doesn't parse is superseded."""
        caller.need("policy", "any", "manage")
        issuer = self.issuer
        source = self.editable()
        for _ in range(RETRIES):
            revision, current = await issuer.db(source.current, fresh=True)
            head = source.head
            if expected is not None and revision != expected:
                raise Refused(409, "conflict", f"the policy is at revision {revision} now, not {expected}: "
                                               "reload it and make the change again")
            document = edited(current, apply)
            new = self.check(caller, current, document)
            lines = describe_changes(current.to_document(), new.to_document())
            if not lines:
                return revision
            text = summary or summarise(lines)
            try:
                saved = await issuer.db(source.store.save_policy, new.to_document(), expected=head,
                                        now=issuer.now(), by=caller.by, summary=text)
            except PolicyConflict as exc:
                if expected is not None:
                    raise Refused(409, "conflict", f"another change was saved first (revision {exc.current}): "
                                                   "reload the policy and make the change again") from None
                continue
            source.saved(saved, new)
            issuer.record("policy_saved", outcome="ok", by=caller.by, revision=saved, reason=text)
            return saved
        raise Refused(409, "conflict", "the policy kept changing while this was being saved; try again")

    def check(self, caller: Caller, old: Policy, document: Mapping[str, Any]) -> Policy:
        """The policy ``document`` describes, if it may replace ``old``."""
        try:
            new = parse_policy(document)
        except ConfigError as exc:
            hint = ""
            if new_catalog_enabled(document) and not old.catalog.enabled:
                hint = (" (the first resource in the catalog turns on its checks, B57: add the resources your "
                        "permission sets already name, or import them from a database)")
            raise Refused(400, "invalid_request", f"{exc}{hint}") from None
        directory = self.issuer.base_directory
        before = set(old.catalog.problems(directory.ceilings()))
        for problem in new.catalog.problems(directory.ceilings()):
            if problem not in before:
                raise Refused(409, "conflict", f"the YAML depends on what this would remove: {problem}")
        gone = set(old.groups) - set(new.groups)
        if gone:
            members = self.issuer.members
            holders = [m.id for m in (members.members() if members is not None else []) if gone & set(m.groups)]
            if holders:
                shown = ", ".join(holders[:5]) + (f" and {len(holders) - 5} more" if len(holders) > 5 else "")
                raise Refused(409, "conflict", f"members are still in {', '.join(sorted(gone))}: {shown}; "
                                               "take them out of it first")
            for cid, client in sorted(directory.clients.items()):
                if isinstance(client, ServiceClient) and gone & set(client.groups):
                    raise Refused(409, "conflict", f"service client {cid} names {', '.join(sorted(gone))} in the YAML")
        self._keeps_manage(caller, new)
        return new

    def _keeps_manage(self, caller: Caller, new: Policy) -> None:
        """Refuse a change that takes ``policy.any.manage`` from the admin making it."""
        directory = self.issuer.directory
        member = directory.member(caller.sub)
        if member is not None:
            groups: Sequence[str] = member.groups
        else:
            client = directory.client(caller.sub)
            groups = client.groups if isinstance(client, ServiceClient) else ()
        if not new.permissions_for(groups).allows_action("policy", "any", "manage"):
            raise Refused(409, "conflict", "this would take policy.any.manage from you, and you couldn't change it "
                                           "back; have another admin make it, or use gatehouse-issuer policy import")

    async def replace(self, caller: Caller, document: Mapping[str, Any], *, expected: int) -> int:
        """The whole policy, as the JSON API's ``PUT /admin/policy`` sends it."""
        extra = set(document) - {"resources", "permission_sets", "groups"}
        if extra:
            raise Refused(400, "invalid_request", f"unknown field {sorted(extra)[0]!r}")

        def apply(doc: dict[str, Any]) -> None:
            doc.clear()
            doc.update(copy.deepcopy(dict(document)))

        return await self.change(caller, apply, expected=expected)

    async def restore(self, caller: Caller, revision: int) -> int:
        found, _ = await self.revision(caller, revision)

        def apply(doc: dict[str, Any]) -> None:
            doc.clear()
            doc.update(copy.deepcopy(dict(found.body)))

        return await self.change(caller, apply, summary=f"restored revision {revision}")

    # --- the catalog ---------------------------------------------------------------------------

    # A form that sends a whole object (a resource, a set's patterns, a group)
    # names the revision it was made from, so it can't undo a change someone
    # saved after it was opened; a one-change form (add or remove a pattern)
    # is applied again to whatever is newest.

    async def put_resource(self, caller: Caller, resource: Resource, *, create: bool,
                           expected: int | None = None) -> int:
        def apply(doc: dict[str, Any]) -> None:
            resources = doc.setdefault("resources", {})
            if create and resource.name in resources:
                raise Refused(409, "conflict", f"there's already a resource named {resource.name!r}")
            if not create and resource.name not in resources:
                raise Refused(404, "not_found", "no such resource")
            if not create:
                old = resources[resource.name]
                self._still_used(doc, resource.name, old, resource)
            resources[resource.name] = resource.to_document()

        return await self.change(caller, apply, summary=f"added resource {resource.name}" if create else None,
                                 expected=expected)

    def _still_used(self, doc: Mapping[str, Any], name: str, old: Mapping[str, Any], new: Resource) -> None:
        """Refuse taking away an action, field or scope a set still uses, naming the set."""
        removed_actions = set(old.get("actions", [])) - set(new.actions)
        removed_fields = set(old.get("fields", [])) - set(new.fields)
        removed_scopes = set(old.get("scopes", SCOPES)) - set(new.scopes)
        for set_name, patterns in sorted(doc.get("permission_sets", {}).items()):
            for text in patterns:
                p = Pattern.parse(text)
                if p.resource != name:
                    continue
                for what, value, removed in (("action", p.action, removed_actions), ("field", p.field, removed_fields),
                                             ("scope", p.scope, removed_scopes)):
                    if value in removed:
                        raise Refused(409, "conflict", f"permission set {set_name} still uses the {what} {value!r} "
                                                       f"({text}); change that first")

    async def delete_resource(self, caller: Caller, name: str) -> int:
        def apply(doc: dict[str, Any]) -> None:
            resources = doc.get("resources", {})
            if name not in resources:
                raise Refused(404, "not_found", "no such resource")
            users = [s for s, patterns in sorted(doc.get("permission_sets", {}).items())
                     if any(Pattern.parse(t).resource == name for t in patterns)]
            if users:
                raise Refused(409, "conflict", f"permission sets still use {name}: {', '.join(users)}; change them first")
            del resources[name]

        return await self.change(caller, apply, summary=f"removed resource {name}")

    async def import_resources(self, caller: Caller, resources: Sequence[Resource], *, source: str,
                               expected: int | None = None) -> int:
        def apply(doc: dict[str, Any]) -> None:
            existing = doc.setdefault("resources", {})
            for resource in resources:
                existing[resource.name] = resource.to_document()

        return await self.change(caller, apply, summary=f"imported {len(resources)} resource(s) from {source}",
                                 expected=expected)

    # --- permission sets --------------------------------------------------------------------------

    async def put_set(self, caller: Caller, name: str, patterns: Sequence[str], *, create: bool,
                      expected: int | None = None) -> int:
        def apply(doc: dict[str, Any]) -> None:
            sets = doc.setdefault("permission_sets", {})
            if create and name in sets:
                raise Refused(409, "conflict", f"there's already a permission set named {name!r}")
            if not create and name not in sets:
                raise Refused(404, "not_found", "no such permission set")
            sets[name] = list(patterns)

        return await self.change(caller, apply, summary=f"added permission set {name}" if create else None,
                                 expected=expected)

    async def add_pattern(self, caller: Caller, name: str, pattern: str) -> int:
        try:
            canonical = str(Pattern.parse(pattern))
        except MalformedPermission as exc:
            raise Refused(400, "invalid_request", str(exc)) from None

        def apply(doc: dict[str, Any]) -> None:
            sets = doc.get("permission_sets", {})
            if name not in sets:
                raise Refused(404, "not_found", "no such permission set")
            if canonical not in sets[name]:
                sets[name].append(canonical)

        return await self.change(caller, apply)

    async def remove_pattern(self, caller: Caller, name: str, pattern: str) -> int:
        def apply(doc: dict[str, Any]) -> None:
            sets = doc.get("permission_sets", {})
            if name not in sets:
                raise Refused(404, "not_found", "no such permission set")
            if pattern not in sets[name]:
                raise Refused(404, "not_found", f"{name} doesn't have {pattern}")
            sets[name].remove(pattern)

        return await self.change(caller, apply)

    async def delete_set(self, caller: Caller, name: str) -> int:
        def apply(doc: dict[str, Any]) -> None:
            sets = doc.get("permission_sets", {})
            if name not in sets:
                raise Refused(404, "not_found", "no such permission set")
            users = [g for g, entry in sorted(doc.get("groups", {}).items()) if name in entry.get("sets", [])]
            if users:
                raise Refused(409, "conflict", f"groups still use {name}: {', '.join(users)}; take it out of them first")
            del sets[name]

        return await self.change(caller, apply, summary=f"removed permission set {name}")

    # --- groups ----------------------------------------------------------------------------------

    async def put_group(self, caller: Caller, name: str, sets: Sequence[str], *, assignable: bool, create: bool,
                        expected: int | None = None) -> int:
        def apply(doc: dict[str, Any]) -> None:
            groups = doc.setdefault("groups", {})
            if create and name in groups:
                raise Refused(409, "conflict", f"there's already a group named {name!r}")
            if not create and name not in groups:
                raise Refused(404, "not_found", "no such group")
            groups[name] = {"sets": list(sets), "assignable": assignable}

        return await self.change(caller, apply, summary=f"added group {name}" if create else None,
                                 expected=expected)

    async def delete_group(self, caller: Caller, name: str) -> int:
        def apply(doc: dict[str, Any]) -> None:
            groups = doc.get("groups", {})
            if name not in groups:
                raise Refused(404, "not_found", "no such group")
            del groups[name]

        return await self.change(caller, apply, summary=f"removed group {name}")


def new_catalog_enabled(document: Mapping[str, Any]) -> bool:
    resources = document.get("resources")
    return isinstance(resources, dict) and bool(resources)


def matrix(perms: PermissionSet, catalog: Catalog) -> list[tuple[Resource, str, tuple[str, ...], list[str]]]:
    """What ``perms`` allows on every resource in the catalog: for each
    resource and action, the scopes it's allowed at and the catalog fields
    it hides there (``cost``, or ``cost (own)`` when hidden at some of those
    scopes only). Rows that allow nothing are left out."""
    rows = []
    for resource in catalog.every.values():
        for action in resource.actions:
            scopes = tuple(s for s in perms.scopes_for(resource.name, action) if s in resource.scopes)
            if not scopes:
                continue
            hidden = []
            for f in resource.fields:
                where = [s for s in scopes if not perms.allows_field(resource.name, s, action, f)]
                if where:
                    hidden.append(f if len(where) == len(scopes) else f"{f} ({', '.join(where)})")
            rows.append((resource, action, scopes, hidden))
    return rows
