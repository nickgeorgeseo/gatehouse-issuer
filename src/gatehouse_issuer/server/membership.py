"""Who's who: members, the clients and agents tokens are issued to, and the
permission sets behind them.

In phase 1 all of it comes from the YAML config (config as code, decision
Q10), and changes when the file does. :class:`MembershipStore` and
:class:`ClientRegistry` are the protocols a database-backed store
implements in phase 2, alongside the admin API.

Parsing is strict: an unknown key (a typo such as ``ceilng``), a reference
to a group or set that doesn't exist, or a permission that doesn't parse
stops the load, so a mistake never quietly widens or narrows access.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol, Union, runtime_checkable

from ..jwks import JWKSCache, KeySource, StaticKeys, check_fetch_url, parse_jwks
from ..permissions import MalformedPermission, PermissionSet

__all__ = [
    "Agent",
    "ClientRegistry",
    "ConfigError",
    "Directory",
    "Member",
    "MembershipStore",
    "PublicClient",
    "ServiceClient",
    "parse_directory",
]

#: Client, agent and member IDs: they end up in tokens and audit lines.
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")  # RFC 6749 scope-token
CLIENT_ASSERTION_ALGS = ("ES256", "RS256")
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "k", "oth"})


class ConfigError(ValueError):
    """The config can't be used as written."""


@dataclass(frozen=True)
class Member:
    """A person the issuer will mint tokens for."""

    id: str
    """The ``sub`` of every token minted for them (decision B2)."""
    upstream_subject: str
    """Their ``sub`` at the upstream identity provider."""
    groups: tuple[str, ...]
    org: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))


@dataclass(frozen=True)
class PublicClient:
    """A front end that exchanges a user's upstream ID token. It has no
    secret, so it can only do what the user's own ID token allows."""

    id: str
    audiences: frozenset[str]
    scopes: frozenset[str]


@dataclass(frozen=True)
class ServiceClient:
    """A machine caller (``client_credentials``), authenticated with
    ``private_key_jwt``."""

    id: str
    audiences: frozenset[str]
    scopes: frozenset[str]
    groups: tuple[str, ...]
    org: str | None
    keys: KeySource = field(repr=False, compare=False)


@dataclass(frozen=True)
class Agent:
    """An agent backend that exchanges a user's token for a narrower one."""

    id: str
    audience: str
    """The audience of the user tokens it receives, and may exchange (B7)."""
    resources: frozenset[str]
    """The audiences it may exchange them for."""
    ceiling: PermissionSet
    scopes: frozenset[str]
    keys: KeySource = field(repr=False, compare=False)


Client = Union[PublicClient, ServiceClient]


@runtime_checkable
class MembershipStore(Protocol):
    def member(self, member_id: str) -> Member | None: ...

    def member_by_upstream(self, upstream_subject: str) -> Member | None: ...

    def permissions_for(self, groups: Iterable[str]) -> PermissionSet: ...


@runtime_checkable
class ClientRegistry(Protocol):
    def client(self, client_id: str) -> Client | None: ...

    def agent(self, agent_id: str) -> Agent | None: ...


@dataclass(frozen=True)
class Directory:
    """One consistent snapshot of the directory. Implements both protocols."""

    audiences: frozenset[str]
    clients: Mapping[str, Client]
    agents: Mapping[str, Agent]
    groups: Mapping[str, tuple[str, ...]]
    permission_sets: Mapping[str, PermissionSet]
    members: Mapping[str, Member]
    _by_upstream: Mapping[str, Member] = field(repr=False)

    def member(self, member_id: str) -> Member | None:
        return self.members.get(member_id)

    def member_by_upstream(self, upstream_subject: str) -> Member | None:
        return self._by_upstream.get(upstream_subject)

    def client(self, client_id: str) -> Client | None:
        return self.clients.get(client_id)

    def agent(self, agent_id: str) -> Agent | None:
        return self.agents.get(agent_id)

    def permissions_for(self, groups: Iterable[str]) -> PermissionSet:
        """The union of every permission set across these groups, denials
        still winning (design 1, "Permission model"). Wildcards stay
        unexpanded; patterns another one already covers are dropped."""
        sets = [self.permission_sets[s] for g in groups for s in self.groups.get(g, ())]
        return PermissionSet.merge(sets)


# --- parsing -------------------------------------------------------------------------


def _mapping(value: Any, where: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    return value


def _only(value: dict[str, Any], allowed: Iterable[str], where: str) -> None:
    extra = set(value) - set(allowed)
    if extra:
        raise ConfigError(f"{where}: unknown key {sorted(extra)[0]!r}")


def _id(value: Any, where: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ConfigError(f"{where}: {value!r} is not a valid ID (letters, digits and . _ : @ -, up to 128)")
    return value


def _strings(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of strings")
    return list(value)


def _scopes(value: Any, where: str) -> frozenset[str]:
    scopes = _strings(value, where)
    for s in scopes:
        if not _SCOPE.fullmatch(s):
            raise ConfigError(f"{where}: {s!r} is not a valid OAuth scope")
    return frozenset(scopes)


def _patterns(value: Any, where: str) -> PermissionSet:
    try:
        return PermissionSet.from_claim(_strings(value, where))
    except MalformedPermission as exc:
        raise ConfigError(f"{where}: {exc}") from None


def _audience_list(value: Any, where: str, known: frozenset[str]) -> frozenset[str]:
    items = _strings(value, where)
    for item in items:
        if item not in known:
            raise ConfigError(f"{where}: {item!r} is not one of the issuer's audiences")
    return frozenset(items)


def _keys(entry: dict[str, Any], where: str) -> KeySource:
    given = [k for k in ("jwk", "jwks", "jwks_url") if k in entry]
    if len(given) != 1:
        raise ConfigError(f"{where}: give exactly one of jwk, jwks or jwks_url (the client's public key)")
    if "jwks_url" in entry:
        try:
            return JWKSCache(check_fetch_url(entry["jwks_url"]), allowed_algs=CLIENT_ASSERTION_ALGS)
        except (ValueError, TypeError) as exc:
            raise ConfigError(f"{where}: {exc}") from None
    document = {"keys": [entry["jwk"]]} if "jwk" in entry else entry["jwks"]
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ConfigError(f"{where}: jwks must be a JWK Set ({{keys: [...]}})")
    for key in document["keys"]:
        if isinstance(key, dict) and _PRIVATE_JWK_MEMBERS & set(key):
            raise ConfigError(
                f"{where}: that JWK holds private key material. The config takes the public key only; "
                "keep the private key with the client."
            )
    if not parse_jwks(document, CLIENT_ASSERTION_ALGS):
        raise ConfigError(f"{where}: no usable public key (each needs a kid, and must be ES256 or RS256)")
    return StaticKeys(document, allowed_algs=CLIENT_ASSERTION_ALGS)


def parse_directory(raw: Mapping[str, Any], *, issuer: str) -> Directory:
    audiences = frozenset(_strings(raw.get("audiences"), "audiences"))
    if not audiences:
        raise ConfigError("audiences: list at least one service or MCP server URL")
    if issuer in audiences:
        raise ConfigError("audiences: the issuer can't be an audience of its own tokens")

    permission_sets = {
        _id(name, "permission_sets"): _patterns(patterns, f"permission_sets.{name}")
        for name, patterns in _mapping(raw.get("permission_sets"), "permission_sets").items()
    }
    groups: dict[str, tuple[str, ...]] = {}
    for name, sets in _mapping(raw.get("groups"), "groups").items():
        names = _strings(sets, f"groups.{name}")
        for s in names:
            if s not in permission_sets:
                raise ConfigError(f"groups.{name}: no permission set named {s!r}")
        groups[_id(name, "groups")] = tuple(names)

    def group_list(value: Any, where: str) -> tuple[str, ...]:
        names = _strings(value, where)
        for g in names:
            if g not in groups:
                raise ConfigError(f"{where}: no group named {g!r}")
        return tuple(names)

    clients: dict[str, Client] = {}
    for client_id, entry in _mapping(raw.get("clients"), "clients").items():
        where = f"clients.{client_id}"
        _id(client_id, "clients")
        entry = _mapping(entry, where)
        kind = entry.get("type")
        if kind == "public":
            _only(entry, {"type", "audiences", "scopes"}, where)
            clients[client_id] = PublicClient(
                client_id, _audience_list(entry.get("audiences"), f"{where}.audiences", audiences),
                _scopes(entry.get("scopes"), f"{where}.scopes"),
            )
        elif kind == "service":
            _only(entry, {"type", "audiences", "scopes", "groups", "org", "jwk", "jwks", "jwks_url"}, where)
            org = entry.get("org")
            if org is not None and (not isinstance(org, str) or not org):
                raise ConfigError(f"{where}.org must be a non-empty string")
            clients[client_id] = ServiceClient(
                client_id, _audience_list(entry.get("audiences"), f"{where}.audiences", audiences),
                _scopes(entry.get("scopes"), f"{where}.scopes"), group_list(entry.get("groups"), f"{where}.groups"),
                org, _keys(entry, where),
            )
        else:
            raise ConfigError(f"{where}.type must be public or service")
        if not clients[client_id].audiences:
            raise ConfigError(f"{where}.audiences: list the audiences this client may get tokens for")

    agents: dict[str, Agent] = {}
    for agent_id, entry in _mapping(raw.get("agents"), "agents").items():
        where = f"agents.{agent_id}"
        _id(agent_id, "agents")
        if agent_id in clients:
            raise ConfigError(f"{where}: an agent and a client can't share the ID {agent_id!r}")
        entry = _mapping(entry, where)
        _only(entry, {"audience", "resources", "ceiling", "scopes", "jwk", "jwks", "jwks_url"}, where)
        audience = entry.get("audience")
        if audience not in audiences:
            raise ConfigError(f"{where}.audience must be one of the issuer's audiences: the agent backend's own URL")
        if "ceiling" not in entry:
            raise ConfigError(f"{where}.ceiling is required: the most an agent token may ever hold")
        resources = _audience_list(entry.get("resources"), f"{where}.resources", audiences)
        if not resources:
            raise ConfigError(f"{where}.resources: list the MCP servers or services it may exchange tokens for")
        agents[agent_id] = Agent(
            agent_id, audience, resources, _patterns(entry["ceiling"], f"{where}.ceiling"),
            _scopes(entry.get("scopes"), f"{where}.scopes"), _keys(entry, where),
        )

    members: dict[str, Member] = {}
    by_upstream: dict[str, Member] = {}
    raw_members = raw.get("members") or []
    if not isinstance(raw_members, list):
        raise ConfigError("members must be a list")
    for i, entry in enumerate(raw_members):
        where = f"members[{i}]"
        entry = _mapping(entry, where)
        _only(entry, {"id", "sub_from_upstream", "groups", "org", "metadata"}, where)
        member_id = _id(entry.get("id"), f"{where}.id")
        upstream = entry.get("sub_from_upstream")
        if not isinstance(upstream, str) or not upstream:
            raise ConfigError(f"{where}.sub_from_upstream must be the member's subject at the upstream IdP")
        org = entry.get("org")
        if org is not None and (not isinstance(org, str) or not org):
            raise ConfigError(f"{where}.org must be a non-empty string")
        if member_id in members:
            raise ConfigError(f"{where}: member ID {member_id!r} is used twice")
        if upstream in by_upstream:
            raise ConfigError(f"{where}: upstream subject {upstream!r} is mapped twice")
        member = Member(
            member_id, upstream, group_list(entry.get("groups"), f"{where}.groups"), org,
            MappingProxyType(dict(_mapping(entry.get("metadata"), f"{where}.metadata"))),
        )
        members[member_id] = by_upstream[upstream] = member

    return Directory(
        audiences=audiences,
        clients=MappingProxyType(clients),
        agents=MappingProxyType(agents),
        groups=MappingProxyType(groups),
        permission_sets=MappingProxyType(permission_sets),
        members=MappingProxyType(members),
        _by_upstream=MappingProxyType(by_upstream),
    )
