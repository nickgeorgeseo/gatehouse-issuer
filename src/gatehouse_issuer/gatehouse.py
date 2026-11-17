"""mcp-gatehouse support. ``pip install gatehouse-issuer[gatehouse]``.

The token says what kind of thing the caller may do. mcp-gatehouse loads
the record and these helpers decide whether this particular record falls
inside that permission::

    from mcp_gatehouse import AccessTier, Gatehouse, Load
    from gatehouse_issuer.gatehouse import IssuerTokenVerifier, permits

    verifier = IssuerTokenVerifier(issuer="https://auth.example.com",
                                   audience="https://mcp.example.com")
    mcp = MCPServer("orders", token_verifier=verifier, auth=verifier.auth_settings())

    # "own" is record.owner == the token's sub; "org" is record.org == its org claim.
    can_cancel = permits("order", "cancel", owner="owner", org="org_id")

    @gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=can_cancel, ...)
    def cancel_order(order_id: str, order: Annotated[Order, Load(load_order)]) -> str: ...

- :class:`IssuerTokenVerifier` is the MCP SDK's ``TokenVerifier``. It
  checks the token (signature, ``alg``, ``typ``, ``iss``, ``aud``, ``exp``,
  ``nbf``, the claim set) and fills ``AccessToken.client_id``,
  ``subject``, ``scopes``, ``resource`` and ``claims``, so mcp-gatehouse's
  ``Caller`` and audit line name the user and the client.
- :func:`permits` is a policy. Its ``Deny`` reasons say exactly why
  ("has order.own.cancel; order 4418 belongs to someone else"), and they
  go to mcp-gatehouse's audit log, not to the model.
- :func:`visible_scope` is a ``Scope`` function for list tools.
- :func:`fields_allowed` and :func:`redact` drop the fields the caller may
  not see. mcp-gatehouse doesn't filter fields, so a tool that returns a
  record must call one of them: a tool that forgets shows every field the
  token didn't explicitly deny.
"""

from __future__ import annotations

import dataclasses
import functools
import logging
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence, Union

from mcp.server.auth.provider import AccessToken
from mcp_gatehouse import Allow, AuthorizationRequest, Deny

from .claims import AuthorizationDetail, parse_authorization_details
from .jwks import KeySource
from .permissions import _NAME, PERMS_VERSION, SCOPES, MalformedPermission, MalformedRequest, PermissionSet
from .validator import ConfigurationError, InvalidToken, TokenValidator, VerifiedToken

__all__ = [
    "IssuerTokenVerifier",
    "Visibility",
    "fields_allowed",
    "permits",
    "redact",
    "visible_scope",
]

log = logging.getLogger("gatehouse_issuer")

Getter = Union[str, Callable[[Any], Any], None]
ScopeName = Literal["own", "org", "any"]


# --- the token verifier ------------------------------------------------------------------


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


class IssuerTokenVerifier:
    """The MCP SDK's ``TokenVerifier`` for gatehouse-issuer tokens.

    ``audience`` is this server's own resource URL, and is required: a
    verifier without one refuses to start. Refusals are logged (the reason,
    never the token) on the ``gatehouse_issuer`` logger, and the SDK
    answers them with 401.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        *,
        keys: KeySource | None = None,
        jwks_url: str | None = None,
        leeway: int = 30,
        dev: bool = False,
        validator: TokenValidator | None = None,
        introspect: Any = None,
        permission_sets: Any = None,
        revocations: Any = None,
    ) -> None:
        if not isinstance(audience, str) or not audience.strip():
            raise ConfigurationError("IssuerTokenVerifier needs audience: this MCP server's own resource URL")
        self.validator = validator or TokenValidator(
            issuer, audience, keys=keys, jwks_url=jwks_url, leeway=leeway, dev=dev, introspect=introspect,
            permission_sets=permission_sets, revocations=revocations,
        )
        self.issuer = issuer
        self.audience = audience

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            verified = await self.validator.averify(token)
        except InvalidToken as exc:
            log.info("gatehouse-issuer: bearer token refused: %s", exc.reason)
            return None
        return self.access_token(token, verified)

    @staticmethod
    def access_token(token: str, verified: VerifiedToken) -> AccessToken:
        """The SDK's ``AccessToken``. Its ``claims`` are the token's, except
        that a token naming its permission sets by reference gets ``perms``
        resolved (the sets ∩ the inline ceiling), with ``perms_ref`` kept
        beside it, so ``permits()`` and the field helpers work unchanged
        (decision B40)."""
        claims = _thaw(verified.claims)
        if verified.perms_ref is not None:
            claims["perms"] = verified.perms.to_claim()
        return AccessToken(
            token=token,
            client_id=verified.client_id,
            scopes=list(verified.scopes),
            expires_at=verified.expires_at,
            resource=verified.audience,
            subject=verified.subject,
            claims=claims,
        )

    def auth_settings(self, *, scopes: Sequence[str] | None = None, **kwargs: Any) -> Any:
        """The SDK's ``AuthSettings`` for this server: the issuer, this
        server's resource URL, and the SDK's own audience check switched on.
        The SDK then publishes protected resource metadata (RFC 9728)
        pointing clients at the issuer, and names it in every 401's
        ``WWW-Authenticate`` (decision B21).

        ``scopes`` are the OAuth scopes every token here must carry. The
        SDK checks them on each request and lists them as the metadata's
        ``scopes_supported``, which is what an MCP client then asks the
        issuer for at ``/authorize``."""
        from mcp.server.auth.settings import AuthSettings

        if scopes is not None:
            kwargs["required_scopes"] = list(scopes)
        return AuthSettings(
            issuer_url=self.issuer, resource_server_url=self.audience, validate_token_resource=True, **kwargs
        )


# --- reading the request ---------------------------------------------------------------------


@functools.lru_cache(maxsize=512)
def _perms(patterns: tuple[str, ...]) -> PermissionSet:
    return PermissionSet.from_claim(list(patterns))


class _Refusal(Exception):
    pass


def _token_perms(claims: Mapping[str, Any]) -> PermissionSet:
    if "perms" not in claims:
        raise _Refusal("no gatehouse-issuer permissions on this caller (no perms claim)")
    if claims.get("perms_v") != PERMS_VERSION:
        raise _Refusal("unsupported perms_v")
    raw = claims["perms"]
    if not isinstance(raw, (list, tuple)) or not all(isinstance(p, str) for p in raw):
        raise _Refusal("malformed perms claim")
    try:
        return _perms(tuple(raw))
    except MalformedPermission:
        raise _Refusal("malformed perms claim") from None


def _details(claims: Mapping[str, Any]) -> tuple[AuthorizationDetail, ...] | None:
    if "authorization_details" not in claims:
        return None
    try:
        return parse_authorization_details(_thaw(claims["authorization_details"]))
    except ValueError:
        raise _Refusal("malformed authorization_details") from None


def _get(getter: Getter, record: Any, what: str) -> Any:
    if getter is None:
        return None
    try:
        if callable(getter):
            return getter(record)
        if isinstance(record, Mapping):
            return record.get(getter)
        return getattr(record, getter)
    except Exception as exc:  # noqa: BLE001 - a getter that fails can't place the record
        raise _Refusal(f"couldn't read the record's {what} ({type(exc).__name__})") from None


def _record_id(record: Any, id_getter: Getter) -> str | None:
    getter = id_getter if id_getter is not None else "id"
    try:
        value = _get(getter, record, "id")
    except _Refusal:
        if id_getter is not None:
            raise
        return None
    return None if value is None else str(value)


def _request_scope(record: Any, subject: str | None, token_org: Any, owner: Getter, org: Getter) -> ScopeName:
    """The narrowest scope the record falls into for this caller (spec 3.1)."""
    if owner is not None and subject is not None and _get(owner, record, "owner") == subject:
        return "own"
    if org is not None and isinstance(token_org, str) and token_org and _get(org, record, "org") == token_org:
        return "org"
    return "any"


def _short(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 64 else text[:61] + "..."


def _subject_of(request: AuthorizationRequest) -> str | None:
    return request.caller.subject


def _what(resource: str, record_id: str | None) -> str:
    return f"{resource} {_short(record_id)}" if record_id is not None else f"this {resource}"


def _whose(scope: ScopeName, has_org: bool) -> str:
    if scope == "org":
        return "belongs to someone else in your org"
    if scope == "any":
        return "belongs to someone outside your org" if has_org else "belongs to someone else"
    return "is yours"


# --- permits() ---------------------------------------------------------------------------------


def permits(
    resource: str,
    action: str,
    *,
    owner: Getter = None,
    org: Getter = None,
    id: Getter = None,
    record: str | None = None,
    field: str | Callable[[AuthorizationRequest], str] | None = None,
    agents: bool = True,
) -> Callable[[AuthorizationRequest], Allow | Deny]:
    """A mcp-gatehouse policy: does the token permit ``action`` on this ``resource``?

    - ``owner`` and ``org`` read the record's owner and organisation, as an
      attribute or key name or a callable. "own" is ``owner == sub``, "org"
      is ``org == the token's org claim``, and anything else is "any".
      Without ``owner``, nothing is ever the caller's own.
    - ``id`` reads the record's ID (default: its ``id``), for deny reasons
      and for ``authorization_details`` pins.
    - ``record`` names the ``Load`` parameter to decide on, when a tool
      loads more than one.
    - ``field`` makes it a field check, for a tool whose request names one
      field (``field=lambda r: r.arguments["field"]``).
    - ``agents=False`` refuses any token with ``act``: the user must call
      directly, not through an agent.

    With no record (a list tool's call-level check), the call is allowed
    when the caller holds the action at some scope; pair it with
    ``authorize_items=permits(...)`` and :func:`visible_scope`.
    """
    for name, value in (("resource", resource), ("action", action)):
        if not isinstance(value, str) or not _NAME.fullmatch(value):
            raise ValueError(f"permits({name}={value!r}): must be [a-z0-9_]+")

    def policy(request: AuthorizationRequest) -> Allow | Deny:
        try:
            return _decide(request)
        except _Refusal as refusal:
            return Deny(str(refusal))

    def _decide(request: AuthorizationRequest) -> Allow | Deny:
        claims = request.claims
        perms = _token_perms(claims)
        act = claims.get("act")
        if not agents and act is not None:
            agent = act.get("sub") if isinstance(act, Mapping) else None
            return Deny(f"{_short(agent)} acting for the user may not {action} this {resource}; the user must do it directly")

        target = _pick_record(request, record)
        token_org = claims.get("org")
        subject = _subject_of(request)
        field_name = field(request) if callable(field) else field
        label = f"{resource}.{{scope}}.{action}" + (f".{field_name}" if field_name else "")

        if target is _NO_RECORD:
            held = perms.scopes_for(resource, action) if field_name is None else tuple(
                s for s in SCOPES if perms.allows_field(resource, s, action, field_name)
            )
            if not held:
                return Deny(f"no grant for {label.format(scope='*')}")
            return _check_pins(claims, resource, action, None, None)

        scope = _request_scope(target, subject, token_org, owner, org)
        record_id = _record_id(target, id)
        try:
            decision = (
                perms.decide_field(resource, scope, action, field_name) if field_name
                else perms.decide_action(resource, scope, action)
            )
        except MalformedRequest:
            return Deny(f"the requested field {_short(field_name)!r} can't be a permission segment")
        if decision.denial is not None:
            return Deny(f"{decision.denial} denies {label.format(scope=scope)} on {_what(resource, record_id)}")
        if not decision.allowed:
            held = perms.scopes_for(resource, action)
            if held:
                widest = held[-1]
                return Deny(
                    f"has {resource}.{widest}.{action}; {_what(resource, record_id)} "
                    f"{_whose(scope, bool(token_org) and org is not None)}"
                )
            return Deny(f"no grant for {label.format(scope=scope)}")
        return _check_pins(claims, resource, action, target, record_id)

    policy.__name__ = f"permits_{resource}_{action}"
    policy.__qualname__ = policy.__name__
    return policy


_NO_RECORD = object()


def _pick_record(request: AuthorizationRequest, name: str | None) -> Any:
    if request.action == "read":  # an item a list tool returned
        return request.resource
    if name is not None:
        if name not in request.resources:
            raise _Refusal(f"no loaded record named {name!r}")
        return request.resources[name]
    loaded = list(request.resources.values())
    if not loaded:
        return _NO_RECORD
    if len(loaded) > 1:
        raise _Refusal("the tool loads several records: say which with permits(..., record=...)")
    return loaded[0]


def _check_pins(
    claims: Mapping[str, Any], resource: str, action: str, target: Any, record_id: str | None
) -> Allow | Deny:
    details = _details(claims)
    if details is None:
        return Allow()
    matching = [d for d in details if d.type == resource and (d.actions is None or action in d.actions)]
    if not matching:
        return Deny(f"token is pinned by authorization_details and names no {resource} {action}")
    if any(d.identifier is None for d in matching):
        return Allow()
    pinned = ", ".join(sorted({_short(d.identifier) for d in matching}))
    if target is None:
        return Deny(f"token is pinned to {resource} {pinned}; it can't act on a list")
    if record_id is None:
        return Deny(f"token is pinned to {resource} {pinned}, and the record's id can't be read (pass permits(id=...))")
    if any(d.identifier == record_id for d in matching):
        return Allow()
    return Deny(f"token is pinned to {resource} {pinned}; this is {resource} {_short(record_id)}")


# --- visible_scope() -------------------------------------------------------------------------


@dataclass(frozen=True)
class Visibility:
    """What a list query may return, from the caller's token.

    - ``scope`` is the widest scope the caller may read at.
    - ``owner`` is set when only the caller's own records are visible:
      filter by owner.
    - ``org`` is set when the caller's org is the limit: filter by org.
    - With neither, there's no filter (``scope == "any"``).

    ``scopes`` lists every scope allowed. It can have a gap: ``order.any.read``
    with ``-order.own.read`` allows ``org`` and ``any`` but not ``own``.
    :meth:`admits` decides one record exactly, and ``authorize_items``
    catches whatever a coarser query let through.
    """

    scope: ScopeName
    scopes: tuple[ScopeName, ...]
    subject: str | None
    owner: str | None
    org: str | None
    _owner_getter: Getter = dataclasses.field(default=None, repr=False, compare=False)
    _org_getter: Getter = dataclasses.field(default=None, repr=False, compare=False)
    _token_org: str | None = dataclasses.field(default=None, repr=False, compare=False)

    def admits(self, record: Any) -> bool:
        try:
            scope = _request_scope(record, self.subject, self._token_org, self._owner_getter, self._org_getter)
        except _Refusal:
            return False
        return scope in self.scopes


def visible_scope(
    resource: str, action: str = "read", *, owner: Getter = None, org: Getter = None
) -> Callable[[AuthorizationRequest], Visibility]:
    """A mcp-gatehouse ``Scope`` function for list tools::

        @gatehouse.tool(authorize=permits("order", "read"),
                        authorize_items=permits("order", "read", owner="owner"))
        def list_orders(visible: Annotated[Visibility, Scope(visible_scope("order", owner="owner"))]): ...

    own → filter by the caller (``visible.owner``), org → filter by the
    org (``visible.org``), any → no filter.
    """

    def scope_fn(request: AuthorizationRequest) -> Visibility:
        perms = _token_perms(request.claims)
        held = perms.scopes_for(resource, action)
        if not held:
            raise PermissionError(f"no grant for {resource}.*.{action}")
        token_org = request.claims.get("org")
        token_org = token_org if isinstance(token_org, str) and token_org else None
        widest: ScopeName = held[-1]  # type: ignore[assignment]
        subject = _subject_of(request)
        return Visibility(
            scope=widest,
            scopes=held,  # type: ignore[arg-type]
            subject=subject,
            owner=subject if widest == "own" else None,
            org=token_org if widest == "org" else None,
            _owner_getter=owner,
            _org_getter=org,
            _token_org=token_org,
        )

    scope_fn.__name__ = f"visible_{resource}_{action}"
    return scope_fn


# --- fields --------------------------------------------------------------------------------------


def _current_identity(request: AuthorizationRequest | None) -> tuple[Mapping[str, Any], str | None]:
    if request is not None:
        return request.claims, request.caller.subject
    from mcp.server.auth.middleware.auth_context import get_access_token

    token = get_access_token()
    if token is None:
        raise PermissionError("no verified access token for this call")
    return token.claims or {}, token.subject


def _field_names(record: Any) -> list[str]:
    if isinstance(record, Mapping):
        return [str(k) for k in record]
    if hasattr(record, "model_dump"):
        return list(record.model_dump().keys())
    if dataclasses.is_dataclass(record) and not isinstance(record, type):
        return [f.name for f in dataclasses.fields(record)]
    return [k for k in vars(record) if not k.startswith("_")]


def fields_allowed(
    resource: str,
    action: str,
    record: Any,
    *,
    request: AuthorizationRequest | None = None,
    owner: Getter = None,
    org: Getter = None,
    fields: Iterable[str] | None = None,
) -> list[str]:
    """The fields of ``record`` the caller may see, in order. ``request``
    defaults to the token on the current MCP request. A field whose name
    can't be a permission segment (``createdAt``) is never allowed."""
    claims, subject = _current_identity(request)
    try:
        perms = _token_perms(claims)
        scope = _request_scope(record, subject, claims.get("org"), owner, org)
    except _Refusal as refusal:
        raise PermissionError(str(refusal)) from None
    allowed = []
    for name in fields if fields is not None else _field_names(record):
        try:
            if perms.allows_field(resource, scope, action, name):
                allowed.append(name)
        except MalformedRequest:
            continue
    return allowed


def redact(
    record: Any,
    request: AuthorizationRequest | None,
    resource: str,
    action: str = "read",
    *,
    owner: Getter = None,
    org: Getter = None,
) -> dict[str, Any]:
    """``record`` as a dict holding only the fields the caller may see."""
    keep = set(fields_allowed(resource, action, record, request=request, owner=owner, org=org))
    if isinstance(record, Mapping):
        data = dict(record)
    elif hasattr(record, "model_dump"):
        data = record.model_dump()
    elif dataclasses.is_dataclass(record) and not isinstance(record, type):
        data = dataclasses.asdict(record)
    else:
        data = {k: v for k, v in vars(record).items() if not k.startswith("_")}
    return {k: v for k, v in data.items() if k in keep}
