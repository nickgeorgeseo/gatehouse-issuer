"""Policy: the resource catalog, the permission sets and the groups
(decisions B54 to B57).

It comes from the YAML (``policy: yaml``, the default) or, with ``policy:
store``, from the store, where the admin portal edits it. Either way it is
one document, parsed by :func:`parse_policy`::

    resources:
      order:
        description: Customer orders
        scopes: [own, org, any]      # which apply; all three by default
        owner_field: owner_id        # what decides "own", for permits(owner=...)
        org_field: org_id            # what decides "org", for permits(org=...)
        actions: [read, create, update, delete, cancel]
        fields: [id, status, total, cost, owner_id, org_id]
    permission_sets:
      buyer-basic: [order.own.read, -order.own.read.cost, order.own.cancel]
    groups:
      buyers: {sets: [buyer-basic], assignable: true}
      admins: [everything]

**The catalog** (``resources``) names what permissions may be about. Once it
lists one resource, a pattern naming a resource, action or field it doesn't
have, or a scope that resource doesn't have, is refused (B57), so a typo
can't quietly deny nothing. ``*`` still matches anything. The issuer's own
resources (``member``, ``session``, ``consent``, ``policy``, ``key``) are
always in it. Scopes stay ``own`` ⊆ ``org`` ⊆ ``any`` (B55).

**In the store**, every save is a revision (:class:`PolicySource` reads the
newest), so the history says who changed what, and any revision can be
restored.
"""

from __future__ import annotations

import copy
import dataclasses
import re
import threading
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence

from ..permissions import SCOPES, MalformedPermission, Pattern, PermissionSet, is_name
from .values import ConfigError, identifier, mapping, only, strings

if TYPE_CHECKING:
    from .membership import Directory
    from .store import PolicyStore

__all__ = [
    "BUILTIN_RESOURCES",
    "Catalog",
    "EMPTY_POLICY",
    "Policy",
    "PolicySource",
    "Resource",
    "describe_changes",
    "parse_policy",
    "shown",
    "summarise",
]

#: Limits on what one policy may hold, so a document stays small enough to
#: load on every replica and to show on one page.
MAX_RESOURCES = 500
MAX_ACTIONS = 100
MAX_FIELDS = 500
MAX_SETS = 1000
MAX_PATTERNS = 1000
MAX_GROUPS = 1000
MAX_DESCRIPTION = 200

_RESOURCE_KEYS = {"description", "scopes", "owner_field", "org_field", "actions", "fields"}


@dataclass(frozen=True)
class Resource:
    """One kind of record permissions can be about: a table, an API object."""

    name: str
    description: str = ""
    scopes: tuple[str, ...] = SCOPES
    """The scopes that apply, narrowest first. A resource nobody owns has no ``own``."""
    actions: tuple[str, ...] = ()
    fields: tuple[str, ...] = ()
    owner_field: str | None = None
    """The field holding the record's owner: what ``permits(owner=...)`` reads."""
    org_field: str | None = None
    """The field holding the record's org: what ``permits(org=...)`` reads."""
    builtin: bool = False
    """One of the issuer's own resources, which can't be edited (B54)."""

    def to_document(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.description:
            out["description"] = self.description
        if self.scopes != SCOPES:
            out["scopes"] = list(self.scopes)
        if self.owner_field:
            out["owner_field"] = self.owner_field
        if self.org_field:
            out["org_field"] = self.org_field
        out["actions"] = list(self.actions)
        out["fields"] = list(self.fields)
        return out

    def permits_call(self, action: str) -> str:
        """The mcp-gatehouse policy that checks ``action`` on this resource."""
        args = [repr(self.name), repr(action)]
        if self.owner_field and "own" in self.scopes:
            args.append(f"owner=lambda r: r.{self.owner_field}")
        if self.org_field and "org" in self.scopes:
            args.append(f"org=lambda r: r.{self.org_field}")
        return f"permits({', '.join(args)})"


#: The issuer's own resources: what the admin API and portal check (B19, B48, B54).
BUILTIN_RESOURCES: Mapping[str, Resource] = MappingProxyType({
    "member": Resource("member", "The issuer's members (the admin API and portal)", SCOPES, ("read", "manage"),
                       builtin=True),
    "session": Resource("session", "Members' sessions: reading them, and revoking them", SCOPES, ("read", "revoke"),
                        builtin=True),
    "consent": Resource("consent", "The consents members gave third-party clients", SCOPES, ("read", "revoke"),
                        builtin=True),
    "policy": Resource("policy", "This policy: the catalog, permission sets and groups", ("any",),
                       ("read", "manage"), builtin=True),
    "key": Resource("key", "The signing keys' states (they change only through the CLI)", ("any",), ("read",),
                    builtin=True),
})


@dataclass(frozen=True)
class Catalog:
    """The resources a deployment declared, beside the built-in ones."""

    resources: Mapping[str, Resource] = dataclasses.field(default_factory=lambda: MappingProxyType({}))

    @property
    def enabled(self) -> bool:
        """Whether patterns are checked against it (B57): once it lists a resource."""
        return bool(self.resources)

    @property
    def every(self) -> Mapping[str, Resource]:
        """The built-in resources, then the declared ones, by name."""
        return MappingProxyType({**BUILTIN_RESOURCES, **self.resources})

    def problem(self, pattern: Pattern) -> str | None:
        """Why ``pattern`` names something the catalog doesn't have, or
        ``None``. With no declared resources, nothing is a problem."""
        if not self.enabled:
            return None
        every = self.every
        if pattern.resource == "*":
            candidates = list(every.values())
        else:
            resource = every.get(pattern.resource)
            if resource is None:
                return f"the catalog has no resource {pattern.resource!r}"
            if pattern.scope != "*" and pattern.scope not in resource.scopes:
                return (f"{pattern.resource!r} has no {pattern.scope!r} scope "
                        f"(it has {', '.join(resource.scopes)})")
            candidates = [resource]
        if pattern.action != "*":
            candidates = [r for r in candidates if pattern.action in r.actions]
            if not candidates:
                where = f"{pattern.resource!r}" if pattern.resource != "*" else "any resource"
                return f"{where} has no action {pattern.action!r} in the catalog"
        if pattern.field != "*" and not any(pattern.field in r.fields for r in candidates):
            where = f"{pattern.resource!r}" if pattern.resource != "*" else "any resource"
            return f"{where} has no field {pattern.field!r} in the catalog"
        return None

    def check(self, patterns: PermissionSet, where: str) -> None:
        for pattern in patterns:
            reason = self.problem(pattern)
            if reason is not None:
                raise ConfigError(f"{where}: {pattern}: {reason}")

    def problems(self, patterns: Iterable[tuple[str, PermissionSet]]) -> list[str]:
        """Every pattern in ``patterns`` (``(where, set)`` pairs) the catalog refuses, as messages."""
        found = []
        for where, ps in patterns:
            for pattern in ps:
                reason = self.problem(pattern)
                if reason is not None:
                    found.append(f"{where}: {pattern}: {reason}")
        return found


@dataclass(frozen=True)
class Policy:
    """One consistent policy: what the directory's groups and sets come from."""

    catalog: Catalog
    permission_sets: Mapping[str, PermissionSet]
    groups: Mapping[str, tuple[str, ...]]
    assignable: frozenset[str] = frozenset()

    def to_document(self) -> dict[str, Any]:
        """The policy as a document :func:`parse_policy` reads back: names
        sorted, patterns canonical, every group in its long form."""
        return {
            "resources": {n: self.catalog.resources[n].to_document() for n in sorted(self.catalog.resources)},
            "permission_sets": {n: self.permission_sets[n].to_claim() for n in sorted(self.permission_sets)},
            "groups": {n: {"sets": list(self.groups[n]), "assignable": n in self.assignable}
                       for n in sorted(self.groups)},
        }

    def uses(self, resource: str) -> list[str]:
        """The permission sets with a pattern naming ``resource``."""
        return sorted(n for n, ps in self.permission_sets.items() if any(p.resource == resource for p in ps))

    def groups_with(self, set_name: str) -> list[str]:
        return sorted(g for g, sets in self.groups.items() if set_name in sets)

    def permissions_for(self, groups: Iterable[str]) -> PermissionSet:
        return PermissionSet.merge([self.permission_sets[s] for g in groups for s in self.groups.get(g, ())])

    def named(self, also: Iterable[PermissionSet] = ()) -> dict[str, Named]:
        """What the permission sets (and ``also``, such as the YAML's
        ceilings) name on each resource, wildcards left out: what a catalog
        entry for it must have, or they stop parsing (B57)."""
        found: dict[str, Named] = {}
        for ps in [*self.permission_sets.values(), *also]:
            for p in ps:
                if p.resource == "*":
                    continue
                entry = found.setdefault(p.resource, Named())
                if p.action != "*":
                    entry.actions.add(p.action)
                if p.field != "*":
                    entry.fields.add(p.field)
                if p.scope != "*":
                    entry.scopes.add(p.scope)
        return found


@dataclass
class Named:
    """The actions, fields and scopes permission sets name on one resource."""

    actions: set[str] = dataclasses.field(default_factory=set)
    fields: set[str] = dataclasses.field(default_factory=set)
    scopes: set[str] = dataclasses.field(default_factory=set)


EMPTY_POLICY = Policy(Catalog(), MappingProxyType({}), MappingProxyType({}))


# --- parsing ------------------------------------------------------------------------------


def _names(value: Any, where: str, limit: int) -> tuple[str, ...]:
    names = strings(value, where)
    for name in names:
        if not is_name(name):
            raise ConfigError(f"{where}: {name!r} must be lower-case letters, digits and _ (a permission segment)")
    if len(set(names)) != len(names):
        raise ConfigError(f"{where}: a name is listed twice")
    if len(names) > limit:
        raise ConfigError(f"{where}: at most {limit}")
    return tuple(names)


def _resource(name: Any, raw: Any, where: str) -> Resource:
    if not is_name(name):
        raise ConfigError(f"resources: {name!r} must be lower-case letters, digits and _ (a permission segment)")
    if name in BUILTIN_RESOURCES:
        raise ConfigError(f"resources: {name!r} is one of the issuer's own resources, and is always there")
    entry = mapping(raw, where)
    only(entry, _RESOURCE_KEYS, where)
    description = entry.get("description", "")
    if not isinstance(description, str) or len(description) > MAX_DESCRIPTION or not description.isprintable():
        raise ConfigError(f"{where}.description must be printable text of at most {MAX_DESCRIPTION} characters")
    if "scopes" in entry:
        given = _names(entry["scopes"], f"{where}.scopes", 3)
        for s in given:
            if s not in SCOPES:
                raise ConfigError(f"{where}.scopes: {s!r} isn't a scope (own, org or any; B55)")
        if not given:
            raise ConfigError(f"{where}.scopes: list at least one of own, org and any")
        scopes = tuple(s for s in SCOPES if s in given)
    else:
        scopes = SCOPES
    actions = _names(entry.get("actions"), f"{where}.actions", MAX_ACTIONS)
    fields = _names(entry.get("fields"), f"{where}.fields", MAX_FIELDS)
    found = {}
    for key, scope in (("owner_field", "own"), ("org_field", "org")):
        value = entry.get(key)
        if value is None:
            continue
        if value not in fields:
            raise ConfigError(f"{where}.{key}: {value!r} isn't one of its fields")
        if scope not in scopes:
            raise ConfigError(f"{where}.{key} says what decides {scope!r}, but {scope!r} isn't one of its scopes")
        found[key] = value
    return Resource(name, description.strip(), scopes, actions, fields, found.get("owner_field"),
                    found.get("org_field"))


def _patterns(value: Any, where: str) -> PermissionSet:
    entries = strings(value, where)
    if len(entries) > MAX_PATTERNS:
        raise ConfigError(f"{where}: at most {MAX_PATTERNS} patterns")
    try:
        return PermissionSet.from_claim(entries)
    except MalformedPermission as exc:
        raise ConfigError(f"{where}: {exc}") from None


def parse_policy(raw: Mapping[str, Any]) -> Policy:
    """The ``resources``, ``permission_sets`` and ``groups`` of ``raw``,
    checked: every name, every pattern, every group's sets, and (B57) every
    pattern against the catalog. Other keys of ``raw`` are ignored."""
    resources_raw = mapping(raw.get("resources"), "resources")
    if len(resources_raw) > MAX_RESOURCES:
        raise ConfigError(f"resources: at most {MAX_RESOURCES}")
    resources = {name: _resource(name, entry, f"resources.{name}") for name, entry in resources_raw.items()}
    catalog = Catalog(MappingProxyType(resources))

    sets_raw = mapping(raw.get("permission_sets"), "permission_sets")
    if len(sets_raw) > MAX_SETS:
        raise ConfigError(f"permission_sets: at most {MAX_SETS}")
    permission_sets = {}
    for name, patterns in sets_raw.items():
        where = f"permission_sets.{name}"
        parsed = _patterns(patterns, where)
        catalog.check(parsed, where)
        permission_sets[identifier(name, "permission_sets")] = parsed

    groups_raw = mapping(raw.get("groups"), "groups")
    if len(groups_raw) > MAX_GROUPS:
        raise ConfigError(f"groups: at most {MAX_GROUPS}")
    groups: dict[str, tuple[str, ...]] = {}
    assignable: set[str] = set()
    for name, sets in groups_raw.items():
        if isinstance(sets, dict):
            # The long form: {sets: [...], assignable: true}.
            only(sets, {"sets", "assignable"}, f"groups.{name}")
            flag = sets.get("assignable", False)
            if not isinstance(flag, bool):
                raise ConfigError(f"groups.{name}.assignable must be true or false")
            if flag:
                assignable.add(name)
            sets = sets.get("sets")
        names = strings(sets, f"groups.{name}")
        for s in names:
            if s not in permission_sets:
                raise ConfigError(f"groups.{name}: no permission set named {s!r}")
        if len(set(names)) != len(names):
            raise ConfigError(f"groups.{name}: a permission set is listed twice")
        groups[identifier(name, "groups")] = tuple(names)

    return Policy(catalog, MappingProxyType(permission_sets), MappingProxyType(groups), frozenset(assignable))


# --- what changed ----------------------------------------------------------------------------


def shown(pattern: str) -> str:
    """A canonical pattern as people write it, with trailing wildcards
    folded: ``*.*.*`` is ``*`` and ``order.*.*`` is ``order.*``, the same
    patterns (a trailing ``*`` reaches below)."""
    deny = pattern.startswith("-")
    segments = (pattern[1:] if deny else pattern).split(".")
    while len(segments) > 1 and segments[-1] == "*" and segments[-2] == "*":
        segments.pop()
    return ("-" if deny else "") + ".".join(segments)


def _listed(values: Iterable[str]) -> str:
    return ", ".join(values)


def describe_changes(old: Mapping[str, Any], new: Mapping[str, Any]) -> list[str]:
    """What changed between two policy documents, one line per change, for
    the history and the audit log."""
    lines: list[str] = []
    o_res, n_res = old.get("resources", {}), new.get("resources", {})
    for name in sorted(set(n_res) - set(o_res)):
        lines.append(f"added resource {name}")
    for name in sorted(set(o_res) - set(n_res)):
        lines.append(f"removed resource {name}")
    for name in sorted(set(o_res) & set(n_res)):
        a, b = o_res[name], n_res[name]
        for key in ("actions", "fields"):
            added = [x for x in b.get(key, []) if x not in a.get(key, [])]
            gone = [x for x in a.get(key, []) if x not in b.get(key, [])]
            if added:
                lines.append(f"resource {name}: added {key} {_listed(added)}")
            if gone:
                lines.append(f"resource {name}: removed {key} {_listed(gone)}")
        if a.get("scopes", list(SCOPES)) != b.get("scopes", list(SCOPES)):
            lines.append(f"resource {name}: scopes now {_listed(b.get('scopes', SCOPES))}")
        for key in ("owner_field", "org_field", "description"):
            if a.get(key) != b.get(key):
                lines.append(f"resource {name}: {key.replace('_', ' ')} now {b.get(key) or 'none'}")
    o_sets, n_sets = old.get("permission_sets", {}), new.get("permission_sets", {})
    for name in sorted(set(n_sets) - set(o_sets)):
        lines.append(f"added permission set {name}" + (f": {_listed(map(shown, n_sets[name]))}" if n_sets[name] else ""))
    for name in sorted(set(o_sets) - set(n_sets)):
        lines.append(f"removed permission set {name}")
    for name in sorted(set(o_sets) & set(n_sets)):
        added = [p for p in n_sets[name] if p not in o_sets[name]]
        gone = [p for p in o_sets[name] if p not in n_sets[name]]
        if added:
            lines.append(f"{name}: added {_listed(map(shown, added))}")
        if gone:
            lines.append(f"{name}: removed {_listed(map(shown, gone))}")
    o_groups, n_groups = old.get("groups", {}), new.get("groups", {})
    for name in sorted(set(n_groups) - set(o_groups)):
        lines.append(f"added group {name}")
    for name in sorted(set(o_groups) - set(n_groups)):
        lines.append(f"removed group {name}")
    for name in sorted(set(o_groups) & set(n_groups)):
        a, b = o_groups[name], n_groups[name]
        if a.get("sets") != b.get("sets"):
            lines.append(f"group {name}: sets now {_listed(b.get('sets', [])) or 'none'}")
        if a.get("assignable", False) != b.get("assignable", False):
            lines.append(f"group {name}: " + ("now assignable" if b.get("assignable") else "no longer assignable"))
    return lines


def summarise(lines: Sequence[str], limit: int = 200) -> str:
    """One line for a list of changes, cut to ``limit`` characters."""
    if not lines:
        return "no change"
    text = "; ".join(lines[:3]) + (f"; and {len(lines) - 3} more" if len(lines) > 3 else "")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def edited(policy: Policy, change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """A copy of ``policy``'s document with ``change`` applied to it."""
    document = copy.deepcopy(policy.to_document())
    change(document)
    return document


# --- the policy in the store -------------------------------------------------------------------

_SAFE = re.compile(r"[^\x20-\x7e]")


@dataclass(frozen=True)
class Loaded:
    """What a policy store holds, as :func:`newest_loadable` reads it."""

    head: int
    """The store's newest revision; 0 when nothing has been saved."""
    revision: int
    """The revision in force: ``head``, unless that one doesn't parse."""
    policy: Policy
    problem: str | None = None
    """Why ``head`` doesn't parse, when it doesn't."""


def parse_stored(body: Mapping[str, Any]) -> Policy:
    """A stored revision: exactly the three sections, so one written by a
    version that added another is refused, not half-read (fail closed)."""
    only(body, {"resources", "permission_sets", "groups"}, "the stored policy")
    return parse_policy(body)


def newest_loadable(store: PolicyStore) -> Loaded:
    """The newest revision in ``store`` that parses. One that doesn't (written
    by a newer version, say, before a rollback) is passed over for the one
    before it, so every replica, restarted or not, puts the same revision in
    force; with none that parses, the policy is empty (fail closed). The next
    save supersedes it."""
    from .store import POLICY_REVISIONS_KEPT

    head = store.policy_revision()
    record = store.policy(head) if head else None
    if record is None:
        return Loaded(head, 0, EMPTY_POLICY)
    try:
        return Loaded(head, head, parse_stored(record.body))
    except ConfigError as exc:
        problem = f"policy revision {head} doesn't load: " + _SAFE.sub("?", str(exc))
    for older in store.policy_revisions(limit=POLICY_REVISIONS_KEPT):
        if older.revision < head:
            try:
                return Loaded(head, older.revision, parse_stored(older.body), problem)
            except ConfigError:
                continue
    return Loaded(head, 0, EMPTY_POLICY, problem)


class PolicySource:
    """The store's newest policy (``policy: store``). It checks the store's
    revision at most every ``check_interval`` seconds, and a revision this
    process saved is in force at once. A stored revision that won't parse
    puts the newest one before it that does in force (:func:`newest_loadable`),
    and ``on_error`` hears why. With no revision yet, the policy is empty, so
    nobody may do anything (fail closed)."""

    def __init__(self, store: PolicyStore, *, check_interval: float = 2.0,
                 on_error: Callable[[str], None] | None = None) -> None:
        self.store = store
        self.check_interval = check_interval
        self._on_error = on_error
        self._lock = threading.Lock()
        self._head = 0
        self._revision = 0
        self._policy = EMPTY_POLICY
        self._checked: float | None = None
        self._composed: tuple[Directory, int, Directory] | None = None

    @property
    def head(self) -> int:
        """The store's newest revision when it was last checked: what the next
        save must follow, even when it isn't the one in force."""
        return self._head

    def current(self, *, fresh: bool = False) -> tuple[int, Policy]:
        """``(revision, policy)``; ``fresh`` reads the store's revision now."""
        now = time.monotonic()
        if fresh or self._checked is None or now - self._checked >= self.check_interval:
            with self._lock:
                if fresh or self._checked is None or now - self._checked >= self.check_interval:
                    self._load()
                    self._checked = now
        return self._revision, self._policy

    def _load(self) -> None:
        if self._checked is not None and self.store.policy_revision() == self._head:
            return
        loaded = newest_loadable(self.store)
        if loaded.problem is not None and loaded.head != self._head and self._on_error is not None:
            self._on_error(f"{loaded.problem}; revision {loaded.revision} is in force until the next save")
        self._head, self._revision, self._policy = loaded.head, loaded.revision, loaded.policy

    def saved(self, revision: int, policy: Policy) -> None:
        """This process just saved ``revision``: use it from now on."""
        with self._lock:
            if revision > self._head:
                self._head, self._revision, self._policy = revision, revision, policy
                self._checked = time.monotonic()

    def compose(self, base: Directory) -> Directory:
        """``base`` (the YAML's directory) with this policy's groups, sets and
        catalog. The same object until either changes, so its permission-set
        document is hashed once per revision."""
        revision, policy = self.current()
        cached = self._composed
        if cached is not None and cached[0] is base and cached[1] == revision:
            return cached[2]
        composed = base.with_policy(policy)
        self._composed = (base, revision, composed)
        return composed
