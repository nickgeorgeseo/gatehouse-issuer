"""The issuer: one instance per deployment, holding its config, keys,
stores and sinks. Nothing here is a module-level singleton, so one process
can run several issuers side by side (design goal 7).

The grants (:mod:`.grants`) and endpoints (:mod:`.app`) do the work; this
class holds what they share: the directory, minting and signing, client
authentication, and the token, revocation and introspection endpoints.
"""

from __future__ import annotations

import secrets
import time
from typing import Any, Callable, Iterable, Literal, Mapping, Sequence, Union

import anyio
import jwt
from jwt import PyJWK
from jwt import exceptions as jwt_errors

from ..claims import ACCESS_TOKEN_TYP, AccessTokenClaims, AuthorizationDetail, client_subject
from ..jwks import KeySource, UnknownKey
from ..keys import KeyRing, NoSigningKey, sign_jwt
from ..permissions import PermissionSet
from ..permsets import SetsUnavailable, parse_perms_ref
from ..permsets import resolve as resolve_perms
from ..validator import TokenValidator
from .admission import Hook
from .audit import AuditSink, event
from .authorize import login_for
from .authorize.login import LoginDelegate
from .client_auth import ASSERTION_TYPE, AssertionRejected, ClientAuthenticator, PrivateKeyJwtAuthenticator
from .clients.cimd import DocumentRejected, MetadataClient, MetadataDocuments, is_client_id_url
from .config import ConfigSource, IssuerConfig
from .errors import OAuthError, invalid_client, invalid_request, invalid_scope, invalid_target, unauthorized_client
from .grants import ACCESS_TOKEN_TYPE, GrantHandler, TokenRequest, default_grants
from .grants.authorization_code import AuthorizationCodeGrant
from .membership import ClientTokens, Directory, Member, PublicClient, ServiceClient, StoreDirectory, WritableMembershipStore
from .permsets import OwnPermissionSets, PermsBasis
from .policy import PolicySource
from .revocations import Reconciler
from .store import AccessRequestStore, AuthorizationStore, PolicyStore, RevocationStore, SessionStore
from .upstream import Upstream
from .values import ConfigError

#: A client that may sign users in: from the YAML, or from its metadata document.
UserClient = Union[PublicClient, MetadataClient]

__all__ = ["Issuer"]


class _RingKeys:
    """The issuer's own published keys, as a validator's key source."""

    def __init__(self, ring: KeyRing, clock: Callable[[], float]) -> None:
        self._ring = ring
        self._clock = clock

    def get(self, kid: str | None) -> PyJWK:
        for record in self._ring.published(int(self._clock())):
            if record.kid == kid:
                return PyJWK(record.jwks_entry(), algorithm=record.alg)
        raise UnknownKey("no published key has that kid")

    async def aget(self, kid: str | None) -> PyJWK:
        return self.get(kid)


class Issuer:
    """One issuer. :func:`~gatehouse_issuer.server.build_issuer` wires one
    from its config; build it yourself to swap any piece:

    - ``keys``: the signing :class:`~gatehouse_issuer.keys.KeyRing`;
    - ``sessions``: the store, a :class:`~.store.SessionStore` and (unless
      ``authorizations`` is given) an :class:`~.store.AuthorizationStore`;
    - ``upstream``: the identity provider, an :class:`~.upstream.Upstream`;
    - ``audit``: where audit events go, an :class:`~.audit.AuditSink`;
    - ``hooks``: admission hooks (default: the config's);
    - ``source``: the live config, a :class:`~.config.ConfigSource`;
    - ``authenticator``: how clients prove who they are (``private_key_jwt``);
    - ``grants``: the grant handlers ``/token`` serves (:mod:`.grants`);
    - ``documents``: the Client ID Metadata Document fetcher;
    - ``login``: how ``/authorize`` signs users in, from the config by
      default, or ``None`` to turn it off;
    - ``members``: where members live with ``membership: store`` (default:
      the store's ``member_store``);
    - ``policy``: where the policy lives with ``policy: store`` (default:
      the store's ``policy_store``).
    """

    def __init__(
        self,
        config: IssuerConfig,
        *,
        keys: KeyRing,
        sessions: SessionStore,
        upstream: Upstream,
        audit: AuditSink,
        hooks: Sequence[Hook] | None = None,
        source: ConfigSource | None = None,
        authenticator: ClientAuthenticator | None = None,
        grants: Iterable[GrantHandler] | None = None,
        clock: Callable[[], float] = time.time,
        authorizations: AuthorizationStore | None = None,
        documents: MetadataDocuments | None = None,
        login: LoginDelegate | Literal["auto"] | None = "auto",
        members: WritableMembershipStore | None = None,
        policy: PolicyStore | None = None,
    ) -> None:
        self.config = config
        self.keys = keys
        self.sessions = sessions
        self.upstream = upstream
        self.audit = audit
        self.hooks = list(config.admission if hooks is None else hooks)
        self.dev = config.dev
        self._clock = clock
        self._source = source or ConfigSource(
            config, on_error=lambda reason: self.record("config_reload_failed", outcome="refused", reason=reason)
        )
        self.authenticator = authenticator or PrivateKeyJwtAuthenticator(
            issuer=config.issuer, token_endpoint=config.token_endpoint, sessions=sessions,
            leeway=config.tokens.leeway_seconds, clock=clock,
        )
        self._own_keys: KeySource = _RingKeys(keys, clock)
        self.authorizations: AuthorizationStore = authorizations or sessions  # type: ignore[assignment]
        if members is None and config.directory.members_in_store:
            members = getattr(sessions, "member_store", None)
            if members is None:
                raise ValueError("membership: store needs a member store for this session store; pass members=")
        self.members = members
        """Where members live with ``membership: store`` (B19); else ``None``."""
        if policy is None and config.directory.policy_in_store:
            policy = getattr(sessions, "policy_store", None)
            if policy is None:
                raise ValueError("policy: store needs a policy store for this session store; pass policy=")
        self.policy: PolicySource | None = None if policy is None else PolicySource(
            policy, on_error=lambda reason: self.record("policy_load_failed", outcome="refused", reason=reason))
        """The store's policy with ``policy: store`` (B54); else ``None``."""
        if members is not None:  # after the stores are checked
            store = members
            clash = member_client_clash(store, config.directory)
            if clash:
                raise ConfigError(clash)
            if isinstance(self._source, ConfigSource):
                self._source.check = lambda directory: member_client_clash(store, directory)
        if config.revocations.enabled and not isinstance(sessions, RevocationStore):
            raise ValueError("revocations: enabled needs a store that keeps them (a RevocationStore)")
        if config.access_requests and not isinstance(sessions, AccessRequestStore):
            raise ValueError("access_requests: true needs a store that keeps them (an AccessRequestStore)")
        self.access_requests: AccessRequestStore | None = sessions if config.access_requests else None  # type: ignore[assignment]
        """Sign-ins refused for having no member entry, kept for an admin
        with ``access_requests: true`` (B58 to B64); else ``None``."""
        self.documents = documents or MetadataDocuments(clock=clock)
        self.permission_sets = OwnPermissionSets(self)
        self.reconciler = Reconciler(self)
        self.grants: dict[str, GrantHandler] = {}
        for grant in default_grants() if grants is None else grants:
            self.register_grant(grant)
        self.login: LoginDelegate | None = login_for(self) if login == "auto" else login
        """How ``/authorize`` signs users in; ``None`` when it's off."""
        if self.login is not None and grants is None:
            self.register_grant(AuthorizationCodeGrant())

    # --- plumbing used by the grants ----------------------------------------------------------

    def register_grant(self, grant: GrantHandler) -> None:
        self.grants[grant.grant_type] = grant

    @property
    def base_directory(self) -> Directory:
        """The config's directory as last loaded: the same object until the file changes."""
        return self._source.directory()

    @property
    def directory(self) -> Directory:
        """Who may do what, with members from the store under ``membership:
        store`` and the catalog, groups and sets from it under ``policy:
        store``. Each read may pick up a reload of the config or a new
        policy revision."""
        directory = self.base_directory
        if self.policy is not None:
            directory = self.policy.compose(directory)
        if self.members is not None:
            return StoreDirectory(directory, self.members)  # type: ignore[return-value]
        return directory

    def now(self) -> int:
        return int(self._clock())

    async def db(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run a session-store call off the event loop."""
        return await anyio.to_thread.run_sync(lambda: fn(*args, **kwargs))

    def record(self, name: str, **fields: Any) -> None:
        if self.dev:
            fields["dev"] = True
        self.audit.write(event(name, **fields))

    def own_validator(self, audience: str) -> TokenValidator:
        """A validator for tokens this issuer minted for ``audience``."""
        return TokenValidator(
            self.config.issuer, audience, keys=self._own_keys, leeway=self.config.tokens.leeway_seconds,
            dev=self.dev, clock=self._clock, permission_sets=self.permission_sets,
        )

    def target(
        self, request: TokenRequest, allowed: Iterable[str], audit: Mapping[str, Any], *, default: str | None = None
    ) -> str:
        """The one audience a token is for: ``resource`` (RFC 8707) or
        ``audience`` (RFC 8693), required unless there's a ``default``."""
        resources = list(request.resources)
        audience = request.get("audience")
        if audience is not None:
            resources.append(audience)
        if len(set(resources)) > 1 or len(resources) > 2:
            raise invalid_target("ask for exactly one resource per token").with_audit(**audit)
        if not resources:
            if default is None:
                raise invalid_target("resource is required: the URL of the service the token is for").with_audit(**audit)
            resources = [default]
        target = resources[0]
        if target not in self.directory.audiences or target not in set(allowed):
            raise invalid_target("this client may not get tokens for that resource").with_audit(**audit)
        return target

    def grant_scope(
        self, requested: str | None, allowed: Iterable[str], audit: Mapping[str, Any], *, strict: bool = True
    ) -> str:
        """What was asked for, cut down to what's allowed. With ``strict``,
        asking for a scope the client may never have is an error, so a
        typo doesn't silently produce a narrower token than expected."""
        if not requested:
            return ""
        asked = requested.split()
        allowed_set = set(allowed)
        if strict:
            unknown = [s for s in asked if s not in allowed_set]
            if unknown:
                raise invalid_scope(f"scope not allowed for this client: {unknown[0][:64]}").with_audit(**audit)
        return " ".join(sorted(dict.fromkeys(s for s in asked if s in allowed_set)))

    # --- client authentication ---------------------------------------------------------------

    def claimed_client(self, assertion: str, audit: Mapping[str, Any]) -> str:
        """Who a ``private_key_jwt`` assertion says it's from, before it's
        verified; ``invalid_client`` if it can't be read."""
        try:
            return self.authenticator.claimed_client(assertion)
        except AssertionRejected as exc:
            raise invalid_client(exc.reason).with_audit(**audit) from None

    async def verify_assertion(self, assertion: str, *, client_id: str, keys: KeySource,
                               audit: Mapping[str, Any]) -> None:
        """Check a ``private_key_jwt`` assertion against the client's keys; ``invalid_client`` if it fails."""
        try:
            await self.authenticator.verify(assertion, client_id=client_id, keys=keys)
        except AssertionRejected as exc:
            raise invalid_client(exc.reason).with_audit(**audit) from None

    # --- clients that sign users in (/authorize and the user grants) -----------------------------

    async def resolve_client(self, client_id: str) -> UserClient | None:
        """A public client from the YAML, or one known by its metadata
        document (B16). ``None`` if there's no such client; an
        ``invalid_client`` error if its document is refused."""
        directory = self.directory
        if is_client_id_url(client_id):
            try:
                return await self.db(self.documents.client, client_id, directory.client_metadata)
            except DocumentRejected as exc:
                raise invalid_client(exc.reason, audit_reason=f"metadata document: {exc.reason}") from None
        client = directory.client(client_id)
        return client if isinstance(client, PublicClient) else None

    async def authenticate_client(self, request: TokenRequest, audit: dict[str, Any]) -> UserClient:
        """The client calling the token endpoint for a user's tokens: a
        public client by ``client_id``, or a metadata-document client with
        ``private_key_jwt``. Service clients and agents aren't these."""
        assertion = request.get("client_assertion")
        client_id = request.get("client_id")
        if assertion is not None:
            if request.get("client_assertion_type") != ASSERTION_TYPE:
                raise invalid_client(f"client_assertion_type must be {ASSERTION_TYPE}").with_audit(**audit)
            claimed = self.claimed_client(assertion, audit)
            if client_id is not None and client_id != claimed:
                raise invalid_client("client_id and the client assertion disagree").with_audit(**audit)
            audit["client_id"] = claimed
            client = await self.resolve_client(claimed)
            if not isinstance(client, MetadataClient) or client.auth_method != "private_key_jwt" or client.keys is None:
                raise invalid_client("this client doesn't authenticate with private_key_jwt").with_audit(**audit)
            await self.verify_assertion(assertion, client_id=claimed, keys=client.keys, audit=audit)
            return client
        if client_id is None:
            raise invalid_request("client_id is required").with_audit(**audit)
        audit["client_id"] = client_id[:256]
        try:
            client = await self.resolve_client(client_id)
        except OAuthError as exc:
            raise exc.with_audit(**audit) from None
        if client is None:
            raise invalid_client("unknown client, or not a public client",
                                 audit_reason="not a public client").with_audit(**audit)
        if isinstance(client, MetadataClient) and client.auth_method != "none":
            raise invalid_client("this client authenticates with private_key_jwt").with_audit(**audit)
        return client

    def lifetimes(self, client: Any) -> tuple[int, int]:
        """(refresh idle, session maximum) for a client: its own ``tokens:``
        where it sets them (B17), the issuer's otherwise."""
        own: ClientTokens = getattr(client, "tokens", None) or ClientTokens()
        most = own.session_max_seconds or self.config.tokens.session_max_seconds
        idle = own.refresh_idle_seconds or self.config.tokens.refresh_idle_seconds
        return min(idle, most), most

    def authorization_scope(self, client: UserClient, requested: str | None) -> str:
        """The scope a code will carry. A first-party client gets what the
        sign-in exchange gives (B23): what it asked for, which may be nothing.
        Any other client must end up with at least one scope, since its
        permissions come only from scope ceilings (B15); with none asked
        for, ``authorize.default_scopes`` apply, else ``invalid_scope``
        (RFC 6749 §3.3)."""
        asked = list(dict.fromkeys(requested.split())) if requested else []
        if not asked and not client.first_party:
            asked = [s for s in self.directory.authorize.default_scopes if s in client.scopes]
        unknown = [s for s in asked if s not in client.scopes]
        if unknown:
            raise invalid_scope(f"scope not allowed for this client: {unknown[0][:64]}")
        if not asked and not client.first_party:
            raise invalid_scope("ask for at least one scope: this client's permissions come only from its scopes")
        return " ".join(sorted(asked))

    def authorization_grant(self, client: UserClient, member: Member, scope: str) -> tuple[PermissionSet, dict[str, str] | None]:
        """What a token from ``/authorize`` holds, and its ``act``.
        First-party: the member's permissions, no ``act`` (B23). Anyone
        else: the member's permissions ∩ the granted scopes' ceilings ∩ the
        client's own ceiling, and ``act`` naming the client (B15)."""
        perms = self.directory.permissions_for(member.groups)
        if client.first_party:
            return perms, None
        return perms.intersect(self._authorization_ceiling(client, scope)), {"sub": client_subject(client.id)}

    def authorization_basis(self, client: UserClient, member: Member, scope: str) -> PermsBasis:
        """How :meth:`authorization_grant`'s permissions are made, for a
        token that names its sets by reference (B36)."""
        sets = self.directory.set_names_for(member.groups)
        if client.first_party:
            return PermsBasis(sets)
        return PermsBasis(sets, self._authorization_ceiling(client, scope))

    def _authorization_ceiling(self, client: UserClient, scope: str) -> PermissionSet:
        """The granted scopes' ceilings ∩ the client's own ceiling."""
        ceiling = self.directory.scope_ceiling(scope.split())
        return ceiling if client.ceiling is None else ceiling.intersect(client.ceiling)

    async def mint(
        self,
        *,
        sub: str,
        aud: str,
        client_id: str,
        sid: str,
        perms: PermissionSet,
        scope: str,
        org: str | None,
        act: Mapping[str, str] | None = None,
        details: Sequence[AuthorizationDetail] | None = None,
        exp: int | None = None,
        basis: PermsBasis | None = None,
        budget: int | None = None,
    ) -> tuple[str, AccessTokenClaims]:
        """Sign an access token. ``perms`` is what it allows; ``basis`` says
        how they were made, so a token over its budget (``tokens.max_bytes``,
        or ``budget`` when that's smaller, as in cookie mode) can name its
        permission sets instead, for an audience that takes them by
        reference (B38). Anything still over the budget is refused."""
        now = self.now()
        claims = AccessTokenClaims(
            iss=self.config.issuer, sub=sub, aud=aud, iat=now, exp=exp or now + self.config.tokens.access_seconds,
            jti=secrets.token_urlsafe(16), client_id=client_id, sid=sid, perms=perms.simplified().to_claim(),
            scope=scope or None, org=org, act=act, authorization_details=tuple(details) if details else None,
            dev=self.dev,
        )
        limit = self.config.tokens.max_bytes if budget is None else min(budget, self.config.tokens.max_bytes)
        token = self._sign(claims, now)
        by_reference = aud in self.directory.reference_audiences
        if len(token) > limit and basis is not None and by_reference:
            named = await self.permission_sets.by_reference(claims, basis)
            if named is not None:
                claims, version, body = named
                token = self._sign(claims, now)
                if len(token) <= limit:
                    await self.permission_sets.touch(version, body)
        if len(token) > limit:
            hint = "" if by_reference else f", or mark {aud} perms_by_reference in audiences"
            raise OAuthError(
                "server_error",
                f"the token would be {len(token)} bytes, over the {limit}-byte budget; "
                f"the member's permission sets need trimming{hint}",
                status=500,
            ).with_audit(sub=sub, client_id=client_id)
        return token, claims

    def _sign(self, claims: AccessTokenClaims, now: int) -> str:
        try:
            return sign_jwt({"typ": ACCESS_TOKEN_TYP}, claims.to_payload(), ring=self.keys, now=now)
        except NoSigningKey as exc:
            raise OAuthError("temporarily_unavailable", "the issuer has no signing key", status=503,
                             audit_reason=str(exc)) from None

    def token_response(
        self, token: str, claims: AccessTokenClaims, *, refresh_token: str | None = None, exchange: bool = False
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"access_token": token, "token_type": "Bearer", "expires_in": claims.exp - claims.iat}
        if exchange:
            body["issued_token_type"] = ACCESS_TOKEN_TYPE
        if claims.scope:
            body["scope"] = claims.scope
        if claims.authorization_details:
            # RFC 9396 §7: the entries as granted.
            body["authorization_details"] = [d.to_claim() for d in claims.authorization_details]
        if refresh_token is not None:
            body["refresh_token"] = refresh_token
        return body

    async def end_session(self, session_id: str, reason: str, *, by: str = "issuer", sub: str | None = None,
                          client_id: str | None = None, **_: Any) -> bool:
        """Revoke a session and write the audit line. Extra audit fields a
        grant carries around (``grant``, ``sid``) are accepted and ignored."""
        sid = session_id
        ended = await self.db(self.sessions.revoke_session, sid, reason, now=self.now())
        if ended:
            self.record("session_revoked", outcome="ok", reason=reason, by=by, sid=sid, sub=sub, client_id=client_id)
        return ended

    # --- the endpoints ---------------------------------------------------------------------------

    async def token(self, request: TokenRequest) -> dict[str, Any]:
        await self.reconciler.reconcile()
        grant_type = request.get("grant_type")
        try:
            if grant_type is None:
                raise invalid_request("grant_type is required")
            handler = self.grants.get(grant_type)
            if handler is None:
                raise OAuthError("unsupported_grant_type", f"supported: {', '.join(self.grants)}")
            return await handler.handle(request, self)
        except OAuthError as exc:
            if not exc.recorded:
                fields = {"grant": _grant_name(grant_type), **exc.audit_fields}
                self.record("token_refused", outcome="refused", reason=f"{exc.error}: {exc.audit_reason}", **fields)
            raise

    async def revoke(self, request: TokenRequest) -> None:
        """RFC 7009. Revoking a refresh token or an access token ends its
        whole session. A token the issuer doesn't recognise gets a 200,
        as the RFC says, so the endpoint can't be used to probe tokens."""
        try:
            await self._revoke(request)
        except OAuthError as exc:
            self.record("revoke_refused", outcome="refused", reason=f"{exc.error}: {exc.audit_reason}",
                        client_id=exc.audit_fields.get("client_id"))
            raise

    async def _revoke(self, request: TokenRequest) -> None:
        client_id = await self._revocation_client(request)
        token = request.require("token")
        found = await self.db(self.sessions.session_for_refresh, token)
        if found is not None:
            session, owner = found
            if owner != client_id:
                raise unauthorized_client("this token was issued to another client").with_audit(client_id=client_id)
            await self.end_session(session.sid, "revoked by client", by="client", sub=session.member_id,
                                   client_id=client_id)
            return
        claims = self._own_access_token(token)
        if claims is None:
            return
        if claims.get("client_id") != client_id:
            raise unauthorized_client("this token was issued to another client").with_audit(client_id=client_id)
        session = await self.db(self.sessions.session, claims["sid"])
        if session is not None:
            await self.end_session(session.sid, "revoked by client", by="client", sub=claims.get("sub"),
                                   client_id=client_id)

    async def _revocation_client(self, request: TokenRequest) -> str:
        assertion = request.get("client_assertion")
        directory = self.directory
        client_id = request.get("client_id") or ""
        if is_client_id_url(client_id) or (assertion is not None and _claims_url_client(self, assertion)):
            return (await self.authenticate_client(request, {})).id
        if assertion is None:
            client_id = request.require("client_id")
            if not isinstance(directory.client(client_id), PublicClient):
                raise invalid_client("unknown client; confidential clients authenticate with private_key_jwt")
            return client_id
        if request.get("client_assertion_type") != ASSERTION_TYPE:
            raise invalid_client(f"client_assertion_type must be {ASSERTION_TYPE}")
        client_id = self.claimed_client(assertion, {})
        known = directory.client(client_id) or directory.agent(client_id)
        if known is None or isinstance(known, PublicClient):
            raise invalid_client("unknown client")
        await self.verify_assertion(assertion, client_id=client_id, keys=known.keys, audit={})
        return client_id

    async def introspect(self, request: TokenRequest) -> dict[str, Any]:
        """RFC 7662, for strict mode (decision B22). The caller is a service
        client authenticated with ``private_key_jwt``, and sees only tokens
        for the audiences it ``introspects`` (RFC 7662 §4). A token is
        active when this issuer signed it, it hasn't expired, its session
        is live, and its member (or service client) and its client still
        exist. Anything else is ``{"active": false}``, with no reason."""
        try:
            caller = await self._introspection_client(request)
        except OAuthError as exc:
            self.record("introspection_refused", outcome="refused", reason=f"{exc.error}: {exc.audit_reason}",
                        client_id=exc.audit_fields.get("client_id"))
            raise
        inactive: dict[str, Any] = {"active": False}
        claims = self._own_access_token(request.require("token"))
        if claims is None or claims.get("aud") not in caller.introspects:
            return inactive
        now = self.now()
        exp, nbf = claims.get("exp"), claims.get("nbf", 0)
        if not isinstance(exp, int) or exp <= now or not isinstance(nbf, int) or nbf > now + self.config.tokens.leeway_seconds:
            return inactive
        directory = self.directory
        client_id = claims.get("client_id")
        session = await self.db(self.sessions.session, claims["sid"])
        if session is None:
            # client_credentials tokens have no stored session: the client itself must still exist.
            if not (claims.get("sub") == client_id and isinstance(directory.client(client_id), ServiceClient)):
                return inactive
        else:
            if not session.live(now) or directory.member(claims.get("sub", "")) is None:
                return inactive
            act = claims.get("act")
            agent = act.get("sub", "") if isinstance(act, dict) else ""
            if agent.startswith("agent:") and directory.agent(agent[len("agent:"):]) is None:
                return inactive
            if is_client_id_url(client_id):
                # No fetch here: the policy as it is now must still accept this client and audience.
                if not directory.client_metadata.accepts(client_id, claims.get("aud")):
                    return inactive
            elif directory.client(client_id) is None and directory.agent(client_id) is None:
                return inactive
        body = {"active": True, "token_type": "Bearer"}
        for name in ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "scope", "org", "act",
                     "perms", "perms_v", "authorization_details", "perms_ref"):
            if name in claims:
                body[name] = claims[name]
        if "perms_ref" in claims:
            # perms is only the ceiling here: report what the token allows (B40), or nothing.
            try:
                ref = parse_perms_ref(claims["perms_ref"])
                sets = await self.permission_sets.aget(ref.v)
                body["perms"] = resolve_perms(sets, ref, PermissionSet.from_claim(claims["perms"])).to_claim()
            except (ValueError, KeyError, SetsUnavailable):
                return inactive
        return body

    async def _introspection_client(self, request: TokenRequest) -> ServiceClient:
        audit: dict[str, Any] = {}
        if request.get("client_assertion_type") != ASSERTION_TYPE or request.get("client_assertion") is None:
            raise invalid_client("introspection needs a private_key_jwt client assertion")
        assertion = request.require("client_assertion")
        client_id = self.claimed_client(assertion, audit)
        audit["client_id"] = client_id[:128]
        client = self.directory.client(client_id)
        if not isinstance(client, ServiceClient):
            raise invalid_client("unknown client, or not a service client").with_audit(**audit)
        await self.verify_assertion(assertion, client_id=client_id, keys=client.keys, audit=audit)
        if not client.introspects:
            raise unauthorized_client("this client may not introspect tokens (no introspects: in its config)").with_audit(
                **audit)
        return client

    def _own_access_token(self, token: str) -> dict[str, Any] | None:
        """A token this issuer signed, expired or not, for any audience; else None."""
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "ES256" or str(header.get("typ", "")).lower() not in ("at+jwt", "application/at+jwt"):
                return None
            key = self._own_keys.get(header.get("kid"))
            claims = jwt.decode(
                token, key, algorithms=["ES256"], issuer=self.config.issuer,
                options={"verify_aud": False, "verify_exp": False, "require": ["sid", "client_id"]},
            )
        except (jwt_errors.PyJWTError, UnknownKey, ValueError, TypeError):
            return None
        return claims if isinstance(claims.get("sid"), str) else None

    def metadata(self) -> dict[str, Any]:
        """RFC 8414 authorization server metadata, served at both
        well-known paths. With ``/authorize`` on, it adds the authorization
        endpoint, PKCE (S256 only), ``iss`` in responses (RFC 9207) and,
        when the policy allows them, Client ID Metadata Documents."""
        base = self.config.issuer
        directory = self.directory
        extra: dict[str, Any] = {}
        if self.login is not None:
            extra = {
                "authorization_endpoint": base + "/authorize",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
                "client_id_metadata_document_supported": directory.client_metadata.enabled,
            }
            if directory.scope_ceilings:
                extra["scopes_supported"] = sorted(directory.scope_ceilings)
        return {
            "issuer": base,
            "token_endpoint": self.config.token_endpoint,
            "jwks_uri": base + "/.well-known/jwks.json",
            "revocation_endpoint": base + "/revoke",
            "introspection_endpoint": base + "/introspect",
            "introspection_endpoint_auth_methods_supported": ["private_key_jwt"],
            "introspection_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256"],
            "response_types_supported": [],
            "grant_types_supported": sorted(self.grants),
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256"],
            "revocation_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "revocation_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256"],
            "authorization_details_types_supported": sorted(
                {p.resource for s in directory.permission_sets.values() for p in s if p.resource != "*"}
            ),
            **extra,
        }

    def jwks(self) -> dict[str, Any]:
        return self.keys.jwks(self.now())

    def health(self) -> tuple[bool, dict[str, str]]:
        checks: dict[str, str] = {}
        try:
            self.keys.signer(self.now())
            checks["signing_key"] = "ok"
        except NoSigningKey as exc:
            checks["signing_key"] = str(exc)
        try:
            self.sessions.ping()
            checks["store"] = "ok"
        except Exception as exc:  # noqa: BLE001 - a health check reports, never raises
            checks["store"] = type(exc).__name__
        try:
            _ = self.directory  # a reload attempt, if the file changed
            checks["directory"] = "ok"
        except Exception as exc:  # noqa: BLE001
            checks["directory"] = type(exc).__name__
        return all(v == "ok" for v in checks.values()), checks


def _claims_url_client(issuer: Issuer, assertion: str) -> bool:
    try:
        return is_client_id_url(issuer.authenticator.claimed_client(assertion))
    except AssertionRejected:
        return False


def _grant_name(grant_type: str | None) -> str | None:
    if grant_type is None:
        return None
    return {"urn:ietf:params:oauth:grant-type:token-exchange": "token_exchange"}.get(grant_type, grant_type[:64])


def member_client_clash(store: WritableMembershipStore, directory: Directory) -> str | None:
    """Why ``directory``'s service clients can't sit beside the store's
    members: one's ID is a member's, and both would carry it as ``sub``
    (B9, B74). ``None`` when none is."""
    for client_id in sorted(directory.service_client_ids()):
        if store.member(client_id) is not None:
            return (f"clients.{client_id}: {client_id!r} is also a member's ID in the store, and both would get it "
                    "as the sub in their tokens; give the client another ID")
    return None
