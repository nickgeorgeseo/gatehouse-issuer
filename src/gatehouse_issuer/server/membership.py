"""Who's who: members, the clients and agents tokens are issued to, and the
permission sets behind them.

It comes from the YAML config (config as code, decision Q10) and changes
when the file does. With ``membership: store``, members live in the store
instead (:class:`WritableMembershipStore`, for the admin API, decision B19).
With ``policy: store`` as well, so do the resource catalog, the groups and
the permission sets (:mod:`.policy`, decision B54), while clients, agents,
audiences and OAuth scopes stay in the YAML. ``new_members:`` lets a user
the upstream signs in become a member at their first sign-in (decisions
B69 to B72, :mod:`.joining`).

For ``/authorize``: redirect URIs, ``first_party`` and an optional
``ceiling`` on public clients, OAuth scopes mapped to permission ceilings
(``scopes:``, decision B15), the policy for clients that sign in with a
Client ID Metadata Document (``client_metadata:``, decisions B16 and B24),
and the ``authorize:`` settings.

Parsing is strict: an unknown key (a typo such as ``ceilng``), a reference
to a group or set that doesn't exist, or a permission that doesn't parse
stops the load, so a mistake never quietly widens or narrows access.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from functools import cached_property
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol, Union, runtime_checkable

from ..jwks import JWKSCache, KeySource, StaticKeys, check_fetch_url, parse_jwks
from ..permissions import MalformedPermission, PermissionSet
from ..permsets import document_version, encode_document
from .policy import EMPTY_POLICY, Catalog, Policy, parse_policy
from .values import ConfigError, identifier, mapping, only, strings

__all__ = [
    "Agent",
    "AuthorizeSettings",
    "ClientRegistry",
    "ClientTokens",
    "ConfigError",
    "Directory",
    "Member",
    "MembershipStore",
    "MetadataPolicy",
    "NewMembers",
    "PublicClient",
    "StoreDirectory",
    "WritableMembershipStore",
    "ServiceClient",
    "parse_directory",
]

#: Client IDs the issuer keeps for itself: the admin UI's (decisions B42, B49).
ADMIN_UI_CLIENT = "gatehouse-issuer-admin"
RESERVED_CLIENT_IDS = frozenset({ADMIN_UI_CLIENT})

#: Client, agent and member IDs: they end up in tokens and audit lines.
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")  # RFC 6749 scope-token
CLIENT_ASSERTION_ALGS = ("ES256", "RS256")
_PRIVATE_JWK_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "k", "oth"})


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
class ClientTokens:
    """Per-client overrides of the refresh-token lifetimes (decision B17).
    ``None`` means the issuer-wide ``tokens:`` setting."""

    refresh_idle_seconds: int | None = None
    session_max_seconds: int | None = None


@dataclass(frozen=True)
class PublicClient:
    """A client with no secret: a front end that exchanges a user's upstream
    ID token, or (with ``redirect_uris``) a client that signs users in at
    ``/authorize`` with PKCE. It can only do what the user lets it."""

    id: str
    audiences: frozenset[str]
    scopes: frozenset[str]
    redirect_uris: tuple[str, ...] = ()
    first_party: bool = False
    """Your own front end: at ``/authorize`` it gets what the sign-in
    exchange gives (the member's full permissions), with no consent screen
    and no ``act`` (decision B23)."""
    name: str | None = None
    """Shown on the consent screen."""
    ceiling: PermissionSet | None = None
    """For a client that isn't first-party: the most its tokens may hold,
    on top of the scope ceilings."""
    tokens: ClientTokens = ClientTokens()

    @property
    def display_name(self) -> str:
        return self.name or self.id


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
    introspects: frozenset[str] = frozenset()
    """The audiences whose tokens it may introspect (RFC 7662): the
    resources this client serves. Empty: it may introspect nothing."""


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
    needs_user_pin: PermissionSet = field(default_factory=PermissionSet)
    """Patterns of the ceiling the agent holds only when the user pinned the
    token it exchanges (B66); cut from its ceiling otherwise."""


Client = Union[PublicClient, ServiceClient]


@dataclass(frozen=True)
class MetadataPolicy:
    """What a client that signs in with a Client ID Metadata Document may
    have (decisions B16, B24). Such a client isn't known in advance, so it
    reaches only the ``audiences`` listed here, asks only for ``scopes``
    that have ceilings, and is never first-party. With no audiences, CIMD
    is off."""

    audiences: frozenset[str] = frozenset()
    scopes: frozenset[str] = frozenset()
    allow_hosts: tuple[str, ...] = ()
    """Hosts whose documents are accepted: ``example.com`` exactly, or
    ``*.example.com`` for its subdomains. Empty means any host."""
    tokens: ClientTokens = ClientTokens(refresh_idle_seconds=86400)

    @property
    def enabled(self) -> bool:
        return bool(self.audiences)

    def accepts(self, client_id: str, audience: Any) -> bool:
        """Whether a metadata-document client may still have a token for ``audience``."""
        return self.enabled and self.host_allowed(urllib.parse.urlsplit(client_id).hostname or "") \
            and audience in self.audiences

    def host_allowed(self, host: str) -> bool:
        if not self.allow_hosts:
            return True
        host = host.lower()
        for pattern in self.allow_hosts:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]) and len(host) > len(pattern) - 1:
                    return True
            elif host == pattern:
                return True
        return False


@dataclass(frozen=True)
class NewMembers:
    """``new_members:``: who becomes a member at their first sign-in, and
    with what (decisions B69 to B72). Needs ``membership: store``."""

    groups: tuple[str, ...]
    """What a member who joins gets: only groups marked ``assignable`` (B71)."""
    email_domains: frozenset[str] = frozenset()
    """When set, only users with a verified email in one of these domains may join."""
    org_from_claim: str | None = None
    """The upstream claim a new member's ``org`` is read from (B72): one the
    identity provider controls, never one the user can set."""

    @property
    def claims(self) -> tuple[str, ...]:
        """The upstream claims deciding a join reads."""
        return ("email", "email_verified") + ((self.org_from_claim,) if self.org_from_claim else ())


@dataclass(frozen=True)
class AuthorizeSettings:
    default_scopes: tuple[str, ...] = ()
    """Used when a client that isn't first-party asks for no scope. With
    none, such a request fails with ``invalid_scope`` (RFC 6749 §3.3)."""
    consent_days: int = 30
    """How long a consent is remembered (decision B14). 0 asks every time."""


@runtime_checkable
class MembershipStore(Protocol):
    def member(self, member_id: str) -> Member | None: ...

    def member_by_upstream(self, upstream_subject: str) -> Member | None: ...

    def permissions_for(self, groups: Iterable[str]) -> PermissionSet: ...


@runtime_checkable
class WritableMembershipStore(Protocol):
    """Members kept in a store instead of the YAML (``membership: store``),
    for the admin API (decision B19)."""

    def member(self, member_id: str) -> Member | None: ...

    def member_by_upstream(self, upstream_subject: str) -> Member | None: ...

    def members(self, *, org: str | None = None) -> list[Member]: ...

    def put_member(self, member: Member, *, now: int) -> bool: ...

    def join_member(self, member: Member, *, now: int) -> Member:
        """Create ``member`` unless a member already has its upstream
        subject, and return whichever has it: two first sign-ins at once
        make one member (B69). ``ValueError`` if its ID is taken."""
        ...

    def delete_member(self, member_id: str) -> bool: ...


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
    scope_ceilings: Mapping[str, PermissionSet] = field(default_factory=lambda: MappingProxyType({}))
    assignable: frozenset[str] = frozenset()
    """Groups the admin API may put members in (B19). Others: YAML only."""
    """OAuth scope → the most a token granted that scope may hold (B15)."""
    members_in_store: bool = False
    """``membership: store``: the YAML holds no members (B19)."""
    policy_in_store: bool = False
    """``policy: store``: the catalog, groups and sets come from the store (B54)."""
    catalog: Catalog = Catalog()
    """The resources permissions may name (B57). Empty: any that parse."""
    client_metadata: MetadataPolicy = MetadataPolicy()
    authorize: AuthorizeSettings = AuthorizeSettings()
    reference_audiences: frozenset[str] = frozenset()
    """Audiences marked ``perms_by_reference``, whose validators take a
    token's permission sets by reference when it won't fit (B38)."""
    new_members: NewMembers | None = None
    """``new_members:``: users who may join at first sign-in (B69). ``None``: nobody joins."""

    def member(self, member_id: str) -> Member | None:
        return self.members.get(member_id)

    def member_by_upstream(self, upstream_subject: str) -> Member | None:
        return self._by_upstream.get(upstream_subject)

    def client(self, client_id: str) -> Client | None:
        return self.clients.get(client_id)

    def service_client_ids(self) -> frozenset[str]:
        """The IDs a ``client_credentials`` token carries as its ``sub``
        (B9), which no member ID may also be (B74)."""
        return frozenset(cid for cid, c in self.clients.items() if isinstance(c, ServiceClient))

    def agent(self, agent_id: str) -> Agent | None:
        return self.agents.get(agent_id)

    def permissions_for(self, groups: Iterable[str]) -> PermissionSet:
        """The union of every permission set across these groups, denials
        still winning (design 1, "Permission model"). Wildcards stay
        unexpanded; patterns another one already covers are dropped."""
        sets = [self.permission_sets[s] for g in groups for s in self.groups.get(g, ())]
        return PermissionSet.merge(sets)

    def set_names_for(self, groups: Iterable[str]) -> tuple[str, ...]:
        """The permission sets behind these groups, by name: what a token
        carries in ``perms_ref`` (B36). Their union is ``permissions_for``."""
        return tuple(sorted({s for g in groups for s in self.groups.get(g, ())}))

    @cached_property
    def permission_set_document(self) -> tuple[str, bytes]:
        """``(version, body)``: every permission set, as validators fetch
        them by version (B37, B39). Computed once per snapshot."""
        body = encode_document(self.permission_sets)
        return document_version(body), body

    def scope_ceiling(self, scopes: Iterable[str]) -> PermissionSet:
        """The union of the ceilings of these scopes. A scope with no
        ceiling adds nothing, so no scope at all means no permissions."""
        return PermissionSet.merge([self.scope_ceilings[s] for s in scopes if s in self.scope_ceilings])

    @property
    def policy(self) -> Policy:
        """The catalog, sets and groups, as one :class:`~.policy.Policy`."""
        return Policy(self.catalog, self.permission_sets, self.groups, self.assignable)

    def with_policy(self, policy: Policy) -> Directory:
        """This directory with ``policy``'s catalog, groups and sets (``policy: store``)."""
        import dataclasses

        return dataclasses.replace(self, catalog=policy.catalog, permission_sets=policy.permission_sets,
                                   groups=policy.groups, assignable=policy.assignable)

    def ceilings(self) -> list[tuple[str, PermissionSet]]:
        """Every permission ceiling the YAML sets, with where: the patterns
        outside the permission sets that a catalog checks (B57)."""
        found = [(f"agents.{a}.ceiling", agent.ceiling) for a, agent in sorted(self.agents.items())]
        found += [(f"agents.{a}.needs_user_pin", agent.needs_user_pin) for a, agent in sorted(self.agents.items())
                  if len(agent.needs_user_pin)]
        found += [(f"scopes.{s}", c) for s, c in sorted(self.scope_ceilings.items())]
        found += [(f"clients.{cid}.ceiling", c.ceiling) for cid, c in sorted(self.clients.items())
                  if isinstance(c, PublicClient) and c.ceiling is not None]
        return found

    def new_member_problems(self) -> list[str]:
        """Why nobody can join right now, if a group ``new_members`` names
        is gone or no longer assignable (B71): every join is refused until
        it's fixed, and the portal flags it."""
        if self.new_members is None:
            return []
        problems = []
        for g in self.new_members.groups:
            if g not in self.groups:
                problems.append(f"new_members.groups: no group named {g!r}")
            elif g not in self.assignable:
                problems.append(f"new_members.groups: {g!r} isn't assignable")
        return problems

    def missing_groups(self) -> list[tuple[str, str]]:
        """``(service client, group)`` for each group a YAML service client
        names that the policy doesn't have: with ``policy: store`` it grants
        nothing, and the portal flags it."""
        return [(cid, g) for cid, c in sorted(self.clients.items()) if isinstance(c, ServiceClient)
                for g in c.groups if g not in self.groups]


# --- parsing -------------------------------------------------------------------------


def _scopes(value: Any, where: str) -> frozenset[str]:
    scopes = strings(value, where)
    for s in scopes:
        if not _SCOPE.fullmatch(s):
            raise ConfigError(f"{where}: {s!r} is not a valid OAuth scope")
    return frozenset(scopes)


def _patterns(value: Any, where: str) -> PermissionSet:
    try:
        return PermissionSet.from_claim(strings(value, where))
    except MalformedPermission as exc:
        raise ConfigError(f"{where}: {exc}") from None


def _audience_list(value: Any, where: str, known: frozenset[str]) -> frozenset[str]:
    items = strings(value, where)
    for item in items:
        if item not in known:
            raise ConfigError(f"{where}: {item!r} is not one of the issuer's audiences")
    return frozenset(items)


_HOST = re.compile(r"(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
MAX_LIFETIME = 365 * 86400


def _client_tokens(value: Any, where: str, default: ClientTokens | None = None) -> ClientTokens:
    if value is None:
        return default or ClientTokens()
    section = mapping(value, where)
    only(section, {"refresh_idle_seconds", "session_max_seconds"}, where)
    found: dict[str, int] = {}
    for key in ("refresh_idle_seconds", "session_max_seconds"):
        if key in section:
            v = section[key]
            if type(v) is not int or not 60 <= v <= MAX_LIFETIME:
                raise ConfigError(f"{where}.{key} must be a whole number of seconds between 60 and {MAX_LIFETIME}")
            found[key] = v
    idle, most = found.get("refresh_idle_seconds"), found.get("session_max_seconds")
    if idle is not None and most is not None and idle > most:
        raise ConfigError(f"{where}: refresh_idle_seconds can't be longer than session_max_seconds")
    return ClientTokens(idle, most)


def _redirect_uris(value: Any, where: str) -> tuple[str, ...]:
    from .clients.redirects import check_redirect_uri

    uris = strings(value, where)
    for uri in uris:
        try:
            check_redirect_uri(uri)
        except ValueError as exc:
            raise ConfigError(f"{where}: {exc}") from None
    if len(set(uris)) != len(uris):
        raise ConfigError(f"{where}: a redirect URI is listed twice")
    return tuple(uris)


def _display_name(value: Any, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 100 or not value.isprintable():
        raise ConfigError(f"{where} must be a short printable name (at most 100 characters)")
    return value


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


def _audiences(value: Any) -> tuple[frozenset[str], frozenset[str]]:
    """``audiences:`` entries are URLs, or ``{url: ..., perms_by_reference:
    true}`` for an audience whose validators take permission sets by
    reference (B38). Returns (every audience, those by reference)."""
    if value is None:
        return frozenset(), frozenset()
    if not isinstance(value, list):
        raise ConfigError("audiences must be a list")
    every, by_reference = [], []
    for i, entry in enumerate(value):
        if isinstance(entry, dict):
            only(entry, {"url", "perms_by_reference"}, f"audiences[{i}]")
            url, flag = entry.get("url"), entry.get("perms_by_reference", False)
            if not isinstance(flag, bool):
                raise ConfigError(f"audiences[{i}].perms_by_reference must be true or false")
            if flag:
                by_reference.append(url)
        else:
            url = entry
        if not isinstance(url, str) or not url:
            raise ConfigError(f"audiences[{i}] must be a URL, or {{url: ..., perms_by_reference: true}}")
        if url in every:
            raise ConfigError(f"audiences: {url!r} is listed twice")
        every.append(url)
    return frozenset(every), frozenset(by_reference)


def parse_directory(raw: Mapping[str, Any], *, issuer: str) -> Directory:
    audiences, reference_audiences = _audiences(raw.get("audiences"))
    if not audiences:
        raise ConfigError("audiences: list at least one service or MCP server URL")
    if issuer in audiences:
        raise ConfigError("audiences: the issuer can't be an audience of its own tokens")

    membership = raw.get("membership", "yaml")
    if membership not in ("yaml", "store"):
        raise ConfigError("membership must be yaml (members: in this file) or store (the admin API's store)")
    policy_home = raw.get("policy", "yaml")
    if policy_home not in ("yaml", "store"):
        raise ConfigError("policy must be yaml (resources, permission_sets and groups in this file) or store "
                          "(edited in the admin portal)")
    if policy_home == "store":
        if membership != "store":
            raise ConfigError("policy: store needs membership: store too: members name groups, "
                              "and the groups are no longer in this file")
        for key in ("resources", "permission_sets", "groups"):
            if raw.get(key):
                raise ConfigError(f"policy: store keeps {key} in the store, so {key}: must be empty here; "
                                  "seed the store with gatehouse-issuer policy import")
        policy = EMPTY_POLICY
    else:
        policy = parse_policy(raw)
    groups, catalog = policy.groups, policy.catalog

    def group_list(value: Any, where: str) -> tuple[str, ...]:
        names = strings(value, where)
        for g in names:
            if policy_home == "store":
                identifier(g, where)  # looked up in the store's policy when used
            elif g not in groups:
                raise ConfigError(f"{where}: no group named {g!r}")
        return tuple(names)

    scope_ceilings: dict[str, PermissionSet] = {}
    for name, patterns in mapping(raw.get("scopes"), "scopes").items():
        if not isinstance(name, str) or not _SCOPE.fullmatch(name):
            raise ConfigError(f"scopes: {name!r} is not a valid OAuth scope")
        scope_ceilings[name] = _patterns(patterns, f"scopes.{name}")

    clients: dict[str, Client] = {}
    for client_id, entry in mapping(raw.get("clients"), "clients").items():
        where = f"clients.{client_id}"
        identifier(client_id, "clients")
        if client_id in RESERVED_CLIENT_IDS:
            raise ConfigError(f"{where}: {client_id!r} is reserved for the issuer's own admin UI")
        entry = mapping(entry, where)
        kind = entry.get("type")
        if kind == "public":
            only(entry, {"type", "audiences", "scopes", "redirect_uris", "first_party", "name", "ceiling", "tokens"},
                  where)
            clients[client_id] = _public_client(client_id, entry, where, audiences, scope_ceilings)
        elif kind == "service":
            only(entry, {"type", "audiences", "scopes", "groups", "org", "jwk", "jwks", "jwks_url", "introspects"},
                  where)
            org = entry.get("org")
            if org is not None and (not isinstance(org, str) or not org):
                raise ConfigError(f"{where}.org must be a non-empty string")
            introspects = _audience_list(entry.get("introspects"), f"{where}.introspects", audiences)
            clients[client_id] = ServiceClient(
                client_id, _audience_list(entry.get("audiences"), f"{where}.audiences", audiences),
                _scopes(entry.get("scopes"), f"{where}.scopes"), group_list(entry.get("groups"), f"{where}.groups"),
                org, _keys(entry, where), introspects,
            )
        else:
            raise ConfigError(f"{where}.type must be public or service")
        made = clients[client_id]
        if not made.audiences and not (isinstance(made, ServiceClient) and made.introspects):
            raise ConfigError(f"{where}.audiences: list the audiences this client may get tokens for")

    agents: dict[str, Agent] = {}
    for agent_id, entry in mapping(raw.get("agents"), "agents").items():
        where = f"agents.{agent_id}"
        identifier(agent_id, "agents")
        if agent_id in clients:
            raise ConfigError(f"{where}: an agent and a client can't share the ID {agent_id!r}")
        if agent_id in RESERVED_CLIENT_IDS:
            raise ConfigError(f"{where}: {agent_id!r} is reserved for the issuer's own admin UI")
        entry = mapping(entry, where)
        only(entry, {"audience", "resources", "ceiling", "needs_user_pin", "scopes", "jwk", "jwks", "jwks_url"}, where)
        audience = entry.get("audience")
        if audience not in audiences:
            raise ConfigError(f"{where}.audience must be one of the issuer's audiences: the agent backend's own URL")
        if "ceiling" not in entry:
            raise ConfigError(f"{where}.ceiling is required: the most an agent token may ever hold")
        resources = _audience_list(entry.get("resources"), f"{where}.resources", audiences)
        if not resources:
            raise ConfigError(f"{where}.resources: list the MCP servers or services it may exchange tokens for")
        needs_user_pin = _patterns(entry.get("needs_user_pin"), f"{where}.needs_user_pin")
        if needs_user_pin.denials:
            raise ConfigError(f"{where}.needs_user_pin lists what the agent may do only under the user's pin: "
                              f"grants, not denials ({needs_user_pin.denials[0]})")
        agents[agent_id] = Agent(
            agent_id, audience, resources, _patterns(entry["ceiling"], f"{where}.ceiling"),
            _scopes(entry.get("scopes"), f"{where}.scopes"), _keys(entry, where), needs_user_pin,
        )

    client_metadata = _metadata_policy(raw.get("client_metadata"), audiences, scope_ceilings)

    settings = mapping(raw.get("authorize"), "authorize")
    only(settings, {"default_scopes", "consent_days"}, "authorize")
    default_scopes = tuple(dict.fromkeys(strings(settings.get("default_scopes"), "authorize.default_scopes")))
    _scopes(list(default_scopes), "authorize.default_scopes")
    consent_days = settings.get("consent_days", 30)
    if type(consent_days) is not int or not 0 <= consent_days <= 365:
        raise ConfigError("authorize.consent_days must be a whole number of days between 0 and 365")

    if membership == "store" and raw.get("members"):
        raise ConfigError(
            "membership: store keeps members in the store, so members: must be empty here; "
            "seed the store with gatehouse-issuer members import"
        )

    members: dict[str, Member] = {}
    by_upstream: dict[str, Member] = {}
    raw_members = raw.get("members") or []
    if not isinstance(raw_members, list):
        raise ConfigError("members must be a list")
    for i, entry in enumerate(raw_members):
        where = f"members[{i}]"
        entry = mapping(entry, where)
        only(entry, {"id", "sub_from_upstream", "groups", "org", "metadata"}, where)
        member_id = identifier(entry.get("id"), f"{where}.id")
        upstream = entry.get("sub_from_upstream")
        if not isinstance(upstream, str) or not upstream:
            raise ConfigError(f"{where}.sub_from_upstream must be the member's subject at the upstream IdP")
        org = entry.get("org")
        if org is not None and (not isinstance(org, str) or not org):
            raise ConfigError(f"{where}.org must be a non-empty string")
        if member_id in members:
            raise ConfigError(f"{where}: member ID {member_id!r} is used twice")
        if isinstance(clients.get(member_id), ServiceClient):
            raise ConfigError(f"{where}: member ID {member_id!r} is a service client's ID, and both would get "
                              "it as the sub in their tokens; give one of them another ID")
        if upstream in by_upstream:
            raise ConfigError(f"{where}: upstream subject {upstream!r} is mapped twice")
        member = Member(
            member_id, upstream, group_list(entry.get("groups"), f"{where}.groups"), org,
            MappingProxyType(dict(mapping(entry.get("metadata"), f"{where}.metadata"))),
        )
        members[member_id] = by_upstream[upstream] = member

    new_members = _new_members(raw.get("new_members"), membership, policy_home == "store", policy)

    directory = Directory(
        audiences=audiences,
        clients=MappingProxyType(clients),
        agents=MappingProxyType(agents),
        groups=policy.groups,
        permission_sets=policy.permission_sets,
        members=MappingProxyType(members),
        _by_upstream=MappingProxyType(by_upstream),
        scope_ceilings=MappingProxyType(scope_ceilings),
        assignable=policy.assignable,
        members_in_store=membership == "store",
        policy_in_store=policy_home == "store",
        catalog=catalog,
        client_metadata=client_metadata,
        authorize=AuthorizeSettings(default_scopes, consent_days),
        reference_audiences=reference_audiences,
        new_members=new_members,
    )
    for where, ceiling in directory.ceilings():
        catalog.check(ceiling, where)
    return directory


class StoreDirectory:
    """A directory whose members come from a store, and everything else from
    the YAML snapshot. Unknown groups on a stored member grant nothing."""

    def __init__(self, base: Directory, store: WritableMembershipStore) -> None:
        self._base = base
        self.store = store

    def __getattr__(self, name: str) -> Any:
        return getattr(self._base, name)

    def member(self, member_id: str) -> Member | None:
        return self.store.member(member_id)

    def member_by_upstream(self, upstream_subject: str) -> Member | None:
        return self.store.member_by_upstream(upstream_subject)

    @property
    def members(self) -> Mapping[str, Member]:
        return MappingProxyType({m.id: m for m in self.store.members()})


def _public_client(
    client_id: str, entry: dict[str, Any], where: str, audiences: frozenset[str],
    scope_ceilings: Mapping[str, PermissionSet],
) -> PublicClient:
    redirect_uris = _redirect_uris(entry.get("redirect_uris"), f"{where}.redirect_uris")
    first_party = entry.get("first_party", False)
    if not isinstance(first_party, bool):
        raise ConfigError(f"{where}.first_party must be true or false")
    scopes = _scopes(entry.get("scopes"), f"{where}.scopes")
    for key in ("first_party", "ceiling", "name", "tokens"):
        if key in entry and not redirect_uris:
            raise ConfigError(f"{where}.{key} applies only at /authorize; give the client redirect_uris")
    ceiling = None
    if "ceiling" in entry:
        if first_party:
            raise ConfigError(f"{where}.ceiling: a first-party client has no ceiling (decision B23)")
        ceiling = _patterns(entry["ceiling"], f"{where}.ceiling")
    if redirect_uris and not first_party:
        for s in sorted(scopes):
            if s not in scope_ceilings:
                raise ConfigError(
                    f"{where}.scopes: {s!r} has no ceiling under scopes:, so a client that isn't first-party "
                    "would get nothing for it"
                )
    return PublicClient(
        client_id, _audience_list(entry.get("audiences"), f"{where}.audiences", audiences), scopes,
        redirect_uris=redirect_uris, first_party=first_party,
        name=_display_name(entry.get("name"), f"{where}.name"), ceiling=ceiling,
        tokens=_client_tokens(entry.get("tokens"), f"{where}.tokens"),
    )


def _new_members(value: Any, membership: str, policy_in_store: bool, policy: Policy) -> NewMembers | None:
    """``new_members:`` (B69 to B72). With ``policy: yaml`` its groups are
    checked here; with ``policy: store``, at every join."""
    if value is None:
        return None
    where = "new_members"
    section = mapping(value, where)
    only(section, {"groups", "email_domains", "org_from_claim"}, where)
    if membership != "store":
        raise ConfigError("new_members needs membership: store: a member who joins at sign-in is written to the store")
    if "groups" not in section:
        raise ConfigError("new_members.groups is required: the groups a member who joins gets ([] for none)")
    groups = strings(section["groups"], f"{where}.groups")
    if len(set(groups)) != len(groups):
        raise ConfigError(f"{where}.groups: a group is listed twice")
    for g in groups:
        identifier(g, f"{where}.groups")
        if policy_in_store:
            continue
        if g not in policy.groups:
            raise ConfigError(f"{where}.groups: no group named {g!r}")
        if g not in policy.assignable:
            raise ConfigError(f"{where}.groups: {g!r} isn't assignable; a member who joins at sign-in may get "
                              "only groups marked assignable: true")
    domains = []
    for domain in strings(section.get("email_domains"), f"{where}.email_domains"):
        if domain.startswith("*.") or not _HOST.fullmatch(domain):
            raise ConfigError(f"{where}.email_domains: {domain!r} must be a lower-case domain, such as example.com")
        domains.append(domain)
    claim = section.get("org_from_claim")
    if claim is not None and (not isinstance(claim, str) or not claim or not claim.isprintable()):
        raise ConfigError(f"{where}.org_from_claim must be the name of an upstream claim, such as org_id")
    return NewMembers(tuple(groups), frozenset(domains), claim)


def _metadata_policy(
    value: Any, audiences: frozenset[str], scope_ceilings: Mapping[str, PermissionSet]
) -> MetadataPolicy:
    where = "client_metadata"
    section = mapping(value, where)
    only(section, {"audiences", "scopes", "allow_hosts", "tokens"}, where)
    reach = _audience_list(section.get("audiences"), f"{where}.audiences", audiences)
    if "scopes" in section:
        scopes = _scopes(section["scopes"], f"{where}.scopes")
        for s in sorted(scopes):
            if s not in scope_ceilings:
                raise ConfigError(f"{where}.scopes: {s!r} has no ceiling under scopes:")
    else:
        scopes = frozenset(scope_ceilings)
    if reach and not scopes:
        raise ConfigError(
            f"{where}: a client with a metadata document gets permissions only through scope ceilings; "
            "define scopes: first"
        )
    hosts = []
    for host in strings(section.get("allow_hosts"), f"{where}.allow_hosts"):
        if not _HOST.fullmatch(host):
            raise ConfigError(f"{where}.allow_hosts: {host!r} must be a lower-case host name, or *.domain")
        hosts.append(host)
    tokens = _client_tokens(section.get("tokens"), f"{where}.tokens", MetadataPolicy.tokens)
    if tokens.refresh_idle_seconds is None:
        # Keep the 24-hour default (B17) unless the session maximum is shorter.
        tokens = ClientTokens(min(86400, tokens.session_max_seconds or 86400), tokens.session_max_seconds)
    return MetadataPolicy(reach, scopes, tuple(hosts), tokens)
