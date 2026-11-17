"""The permission language: ``[-]resource.scope.action[.field]``.

This module is the reference implementation of ``spec/permissions.md`` and
passes every case in ``spec/vectors.json``. It has no dependencies beyond
the standard library, so a port to another language needs nothing but this
file and the vectors.

Fail closed throughout: a pattern that doesn't parse rejects the whole set
(:class:`MalformedPermission`), and a request that doesn't parse is an
error (:class:`MalformedRequest`), never an allow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Literal, Sequence

__all__ = [
    "PERMS_VERSION",
    "SCOPES",
    "Decision",
    "MalformedPermission",
    "MalformedRequest",
    "Pattern",
    "PermissionSet",
    "evaluate",
]

#: The language version a token's ``perms_v`` claim names.
PERMS_VERSION = 1

Scope = Literal["own", "org", "any"]

#: Request scopes, narrowest first. ``any`` ⊇ ``org`` ⊇ ``own``.
SCOPES: tuple[Scope, ...] = ("own", "org", "any")
_RANK = {"own": 0, "org": 1, "any": 2, "*": 2}

# ASCII only, matched in full: no re.IGNORECASE, no Unicode classes, and
# fullmatch so a trailing newline can't slip past "$".
_NAME = re.compile(r"[a-z0-9_]+", re.ASCII)
_STAR = "*"


class MalformedPermission(ValueError):
    """A pattern, or a ``perms`` value, that doesn't parse. The whole set is rejected."""


class MalformedRequest(ValueError):
    """A request that doesn't parse. Callers must treat it as a denial."""


def _segment_ok(segment: str) -> bool:
    return segment == _STAR or _NAME.fullmatch(segment) is not None


@dataclass(frozen=True)
class Pattern:
    """One parsed permission, in normal form (always four segments)."""

    deny: bool
    resource: str
    scope: str
    """``own``, ``org``, ``any`` or ``*`` (which ranks as ``any``)."""
    action: str
    field: str

    @classmethod
    def parse(cls, text: Any) -> Pattern:
        if not isinstance(text, str):
            raise MalformedPermission(f"a permission must be a string, not {type(text).__name__}")
        deny = text.startswith("-")
        body = text[1:] if deny else text
        segments = body.split(".")
        shown = _shown(text)
        if not body or not 1 <= len(segments) <= 4:
            raise MalformedPermission(f"{shown}: expected one to four dot-separated segments")
        for segment in segments:
            if not _segment_ok(segment):
                raise MalformedPermission(f"{shown}: segment {_shown(segment)} must be [a-z0-9_]+ or *")
        if len(segments) >= 2 and segments[1] not in _RANK:
            raise MalformedPermission(f"{shown}: the scope must be own, org, any or *")
        if len(segments) <= 2 and segments[-1] != _STAR:
            raise MalformedPermission(f"{shown}: a pattern of one or two segments must end in *")
        # A trailing * reaches below; a missing field means every field.
        padded = segments + [_STAR] * (4 - len(segments))
        return cls(deny, padded[0], padded[1], padded[2], padded[3])

    @property
    def rank(self) -> int:
        return _RANK[self.scope]

    @property
    def all_fields(self) -> bool:
        """Whether this pattern covers every field of its action."""
        return self.field == _STAR

    def matches(self, resource: str, scope_rank: int, action: str, field: str | None) -> bool:
        """Position by position (spec section 4). ``field=None`` compares the
        first three positions only; callers decide what an action request
        needs of the field."""
        return (
            (self.resource == _STAR or self.resource == resource)
            and self.rank >= scope_rank
            and (self.action == _STAR or self.action == action)
            and (field is None or self.field == _STAR or self.field == field)
        )

    def subsumes(self, other: Pattern) -> bool:
        """Whether every request ``other`` matches, this matches too."""
        return (
            (self.resource == _STAR or self.resource == other.resource)
            and self.rank >= other.rank
            and (self.action == _STAR or self.action == other.action)
            and (self.field == _STAR or self.field == other.field)
        )

    def meet(self, other: Pattern) -> Pattern | None:
        """The pattern matching exactly the requests both match, or ``None``
        if no request matches both. Polarity is taken from ``self``."""
        parts = []
        for a, b in ((self.resource, other.resource), (self.action, other.action), (self.field, other.field)):
            if a == _STAR:
                parts.append(b)
            elif b == _STAR or a == b:
                parts.append(a)
            else:
                return None
        if self.scope == _STAR and other.scope == _STAR:
            scope = _STAR
        else:
            scope = SCOPES[min(self.rank, other.rank)]
        return Pattern(self.deny, parts[0], scope, parts[1], parts[2])

    def __str__(self) -> str:
        """The canonical spelling: four segments, or three when the field is *."""
        segments = [self.resource, self.scope, self.action] + ([] if self.all_fields else [self.field])
        return ("-" if self.deny else "") + ".".join(segments)


@dataclass(frozen=True)
class Decision:
    """The outcome of one request, with the patterns that decided it."""

    allowed: bool
    grant: Pattern | None = None
    """A grant that matched, if any."""
    denial: Pattern | None = None
    """A denial that matched, if any. When set, ``allowed`` is false."""


def _parse_request(request: str) -> tuple[str, int, str, str | None]:
    if not isinstance(request, str):
        raise MalformedRequest(f"a request must be a string, not {type(request).__name__}")
    segments = request.split(".")
    if len(segments) not in (3, 4):
        raise MalformedRequest(f"{_shown(request)}: a request has three or four segments")
    for segment in segments:
        if _NAME.fullmatch(segment) is None:
            raise MalformedRequest(f"{_shown(request)}: segment {_shown(segment)} must be [a-z0-9_]+")
    resource, scope, action = segments[:3]
    return resource, _scope_rank(scope), action, (segments[3] if len(segments) == 4 else None)


def _scope_rank(scope: str) -> int:
    if scope not in SCOPES:
        raise MalformedRequest(f"the request scope must be own, org or any, not {_shown(scope)}")
    return _RANK[scope]


def is_name(value: Any) -> bool:
    """Whether ``value`` can be a resource, action or field segment: ``[a-z0-9_]+``."""
    return isinstance(value, str) and _NAME.fullmatch(value) is not None


def _require_name(value: str, what: str) -> None:
    if not is_name(value):
        raise MalformedRequest(f"the request {what} must be [a-z0-9_]+, not {_shown(value)}")


class PermissionSet:
    """A parsed ``perms`` claim: grants and denials, wildcards intact.

    Build one with :meth:`from_claim`, from a token's ``perms`` or any list of
    pattern strings. It raises :class:`MalformedPermission` on the first entry
    that doesn't parse, and the set is never built.
    """

    __slots__ = ("_grants", "_denials")

    def __init__(self, patterns: Iterable[Pattern] = ()) -> None:
        grants: list[Pattern] = []
        denials: list[Pattern] = []
        for pattern in patterns:
            if not isinstance(pattern, Pattern):
                raise TypeError("PermissionSet takes Pattern objects; use PermissionSet.from_claim for strings")
            (denials if pattern.deny else grants).append(pattern)
        self._grants = tuple(grants)
        self._denials = tuple(denials)

    @classmethod
    def from_claim(cls, value: Any) -> PermissionSet:
        """From a token's ``perms`` value, which must be a JSON array of strings."""
        if not isinstance(value, (list, tuple)):
            raise MalformedPermission(f"perms must be an array, not {type(value).__name__}")
        return cls(Pattern.parse(entry) for entry in value)

    @property
    def grants(self) -> tuple[Pattern, ...]:
        return self._grants

    @property
    def denials(self) -> tuple[Pattern, ...]:
        return self._denials

    def __len__(self) -> int:
        return len(self._grants) + len(self._denials)

    def __iter__(self):
        return iter(self._grants + self._denials)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PermissionSet):
            return NotImplemented
        return set(self) == set(other)

    def __hash__(self) -> int:
        return hash(frozenset(self))

    def __repr__(self) -> str:
        return f"PermissionSet({self.to_claim()!r})"

    # --- decisions -----------------------------------------------------------

    def decide_action(self, resource: str, scope: str, action: str) -> Decision:
        """An action request (spec 4.2): only patterns covering every field count."""
        _require_name(resource, "resource")
        _require_name(action, "action")
        return self._decide(resource, _scope_rank(scope), action, None)

    def decide_field(self, resource: str, scope: str, action: str, field: str) -> Decision:
        """A field request (spec 4.1)."""
        _require_name(resource, "resource")
        _require_name(action, "action")
        _require_name(field, "field")
        return self._decide(resource, _scope_rank(scope), action, field)

    def _decide(self, resource: str, rank: int, action: str, field: str | None) -> Decision:
        def counts(pattern: Pattern) -> bool:
            if field is None and not pattern.all_fields:
                return False
            return pattern.matches(resource, rank, action, field)

        denial = next((d for d in self._denials if counts(d)), None)
        grant = next((g for g in self._grants if counts(g)), None)
        return Decision(allowed=grant is not None and denial is None, grant=grant, denial=denial)

    def allows(self, request: str) -> bool:
        """Decide a request written as a string: ``order.own.cancel`` (an
        action request) or ``order.own.read.cost`` (a field request)."""
        resource, rank, action, field = _parse_request(request)
        return self._decide(resource, rank, action, field).allowed

    def allows_action(self, resource: str, scope: str, action: str) -> bool:
        return self.decide_action(resource, scope, action).allowed

    def allows_field(self, resource: str, scope: str, action: str, field: str) -> bool:
        return self.decide_field(resource, scope, action, field).allowed

    def scopes_for(self, resource: str, action: str) -> tuple[Scope, ...]:
        """The request scopes at which the action is allowed, narrowest first."""
        return tuple(scope for scope in SCOPES if self.allows_action(resource, scope, action))

    def fields_allowed(self, resource: str, scope: str, action: str, fields: Iterable[str]) -> list[str]:
        """Of ``fields``, those the caller may see, in the order given."""
        return [field for field in fields if self.allows_field(resource, scope, action, field)]

    # --- building sets (used by the issuer) ----------------------------------

    def to_claim(self) -> list[str]:
        """The set as a ``perms`` claim: canonical spellings, sorted, unique."""
        return sorted({str(p) for p in self})

    def simplified(self) -> PermissionSet:
        """The same decisions with fewer patterns: duplicates and patterns
        another of the same polarity already covers are dropped, and so are
        grants a denial covers entirely (they can never allow anything) and
        denials no grant overlaps (they can never block anything)."""
        denials = _prune(self._denials)
        grants = [g for g in _prune(self._grants) if not any(d.subsumes(g) for d in denials)]
        denials = [d for d in denials if any(d.meet(g) is not None for g in grants)]
        return PermissionSet(grants + denials)

    @classmethod
    def merge(cls, sets: Iterable[PermissionSet]) -> PermissionSet:
        """The union of several sets: every grant and every denial. Denials
        still win, so a denial in one set overrides a grant in another."""
        patterns: list[Pattern] = []
        for s in sets:
            patterns.extend(s)
        return cls(patterns).simplified()

    def intersect(self, other: PermissionSet) -> PermissionSet:
        """A set that allows exactly what both allow, for action and field
        requests alike: the pairwise meet of the grants, and every denial
        of both. Used for an agent's ceiling."""
        grants = [m for a in self._grants for b in other._grants if (m := a.meet(b)) is not None]
        return PermissionSet(grants + list(self._denials) + list(other._denials)).simplified()


def _prune(patterns: Sequence[Pattern]) -> list[Pattern]:
    unique = list(dict.fromkeys(patterns))
    kept = []
    for i, p in enumerate(unique):
        covered = any(q.subsumes(p) and (not p.subsumes(q) or j < i) for j, q in enumerate(unique) if j != i)
        if not covered:
            kept.append(p)
    return kept


def evaluate(perms: Any, request: str) -> Literal["allow", "deny"]:
    """Decide one request against a raw ``perms`` value, as the test vectors
    do. Raises :class:`MalformedPermission` or :class:`MalformedRequest`."""
    return "allow" if PermissionSet.from_claim(perms).allows(request) else "deny"


def _shown(value: str) -> str:
    """A pattern as an error message shows it: quoted, escaped, and cut short,
    so a hostile value can't flood or forge a log line."""
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."
