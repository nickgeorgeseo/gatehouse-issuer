"""Token exchange (RFC 8693), two ways.

**Sign-in.** A public client sends the user's upstream ID token
(``subject_token_type`` ``...:id_token``) and the ``resource`` it wants a
token for. The issuer checks the ID token, maps it to a member, runs the
admission hooks, starts a session, and returns an access token and a
refresh token.

**An agent acting for the user.** An agent backend sends the user's access
token (``...:access_token``), which must have been issued for the agent's
own audience, plus its own signed JWT as ``actor_token``
(``...:jwt``), and asks for a ``resource`` on its allow-list. It gets a
token that:

- has that resource as its audience,
- names the agent in ``act`` and as ``client_id``,
- holds the user's permissions intersected with the agent's ceiling, and
  with any ``authorization_details`` (decision B12): the user's, when the
  user's token is pinned (B65), and the agent may only narrow those; else
  the agent's own, which never lift its ``needs_user_pin`` (B66),
- shares the user's session, and expires with the user's token or after
  ``tokens.agent_seconds``, whichever is sooner. There's no refresh token.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ...claims import agent_subject
from ...permissions import PermissionSet
from ...validator import InvalidToken
from ..access_requests import note_refusal, profile
from ..admission import Reject, run_hooks
from ..errors import access_denied, invalid_client, invalid_grant, invalid_request, unauthorized_client
from ..membership import RESERVED_CLIENT_IDS, PublicClient
from ..upstream import UpstreamRejected
from ..permsets import PermsBasis
from . import ACCESS_TOKEN_TYPE, ID_TOKEN_TYPE, JWT_TOKEN_TYPE, TOKEN_EXCHANGE, TokenRequest
from .pins import cut_needing_user_pin, parse_details, pinned_perms, within_user_pins

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["TokenExchangeGrant"]


class TokenExchangeGrant:
    grant_type = TOKEN_EXCHANGE

    async def handle(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        requested = request.get("requested_token_type")
        if requested is not None and requested != ACCESS_TOKEN_TYPE:
            raise invalid_request("only access tokens are issued (requested_token_type ...:access_token)")
        kind = request.require("subject_token_type")
        if kind == ID_TOKEN_TYPE:
            return await self._sign_in(request, issuer)
        if kind == ACCESS_TOKEN_TYPE:
            return await self._agent(request, issuer)
        raise invalid_request(
            "subject_token_type must be urn:ietf:params:oauth:token-type:id_token (sign-in) "
            "or urn:ietf:params:oauth:token-type:access_token (an agent acting for the user)"
        )

    # --- sign-in --------------------------------------------------------------------

    async def _sign_in(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        if request.get("actor_token") or request.get("actor_token_type"):
            raise invalid_request("a sign-in exchange takes no actor_token")
        if request.get("client_assertion"):
            raise invalid_request("sign-in is for public clients: send client_id and no client_assertion")
        if request.get("authorization_details"):
            raise invalid_request("authorization_details is for a refresh or an agent's exchange, not sign-in")
        directory = issuer.directory
        client_id = request.require("client_id")
        client = directory.client(client_id)
        if not isinstance(client, PublicClient):
            raise invalid_client("unknown client, or not a public client", audit_reason="not a public client")
        if client_id in RESERVED_CLIENT_IDS:
            # The admin UI's tokens come only from /authorize with PKCE, into its cookies (B42).
            raise unauthorized_client("this client signs in only at /authorize").with_audit(
                grant="id_token", client_id=client_id)
        audit = {"grant": "id_token", "client_id": client_id}
        target = issuer.target(request, client.audiences, audit)
        scope = issuer.grant_scope(request.get("scope"), client.scopes, audit)

        try:
            identity = await issuer.upstream.verify(request.require("subject_token"))
        except UpstreamRejected as exc:
            raise invalid_grant(f"the ID token was refused: {exc.reason}").with_audit(**audit) from None

        member = directory.member_by_upstream(identity.subject)
        if member is None:
            # Refused as B3 says, and kept for an admin to approve (B58 to B64).
            await note_refusal(issuer, upstream_issuer=identity.issuer, upstream_subject=identity.subject,
                               details=profile(identity.claims), client_id=client_id)
            raise access_denied("this user isn't a member", audit_reason="no membership").with_audit(**audit)
        audit["sub"] = member.id

        stored = {"iss": identity.issuer, "sub": identity.subject}
        for name in issuer.config.upstream.session_claims:
            if name in identity.claims:
                stored[name] = identity.claims[name]
        outcome = await run_hooks(issuer.hooks, stored, member, "login")
        if isinstance(outcome, Reject):
            issuer.record("admission_rejected", outcome="refused", reason=outcome.reason, grant="id_token",
                          sub=member.id, client_id=client_id)
            raise access_denied(outcome.reason).with_audit(recorded=True)

        perms = directory.permissions_for(member.groups)
        now = issuer.now()
        idle, most = issuer.lifetimes(client)
        session = await issuer.db(
            issuer.sessions.create_session, member_id=member.id, client_id=client_id, audience=target, scope=scope,
            upstream_claims=json.loads(json.dumps(stored, default=str)), now=now, expires_at=now + most,
        )
        refresh = await issuer.db(issuer.sessions.issue_refresh, session.sid, client_id, now=now, idle_seconds=idle)
        token, claims = await issuer.mint(
            sub=member.id, aud=target, client_id=client_id, sid=session.sid, perms=perms, scope=scope, org=member.org,
            basis=PermsBasis(directory.set_names_for(member.groups)), budget=request.max_token_bytes,
        )
        issuer.record("token_issued", outcome="ok", grant="id_token", jti=claims.jti, sid=session.sid, sub=member.id,
                      client_id=client_id, aud=target, scope=scope)
        return issuer.token_response(token, claims, refresh_token=refresh, exchange=True)

    # --- an agent ---------------------------------------------------------------------

    async def _agent(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        directory = issuer.directory
        actor_token = request.get("actor_token")
        if actor_token is None:
            raise invalid_request("an agent's exchange needs its actor_token (a JWT it signs with its own key)")
        if request.get("actor_token_type") != JWT_TOKEN_TYPE:
            raise invalid_request("actor_token_type must be urn:ietf:params:oauth:token-type:jwt")
        if request.get("client_assertion"):
            raise invalid_request("an agent authenticates with its actor_token, not client_assertion")

        agent_id = issuer.claimed_client(actor_token, {"grant": "agent_exchange"})
        audit: dict[str, Any] = {"grant": "agent_exchange", "client_id": agent_id[:128]}
        agent = directory.agent(agent_id)
        if agent is None:
            raise invalid_client("unknown agent").with_audit(**audit)
        if request.get("client_id") not in (None, agent_id):
            raise invalid_client("client_id doesn't match the actor_token").with_audit(**audit)
        await issuer.verify_assertion(actor_token, client_id=agent_id, keys=agent.keys, audit=audit)

        try:
            subject = await issuer.own_validator(agent.audience).averify(request.require("subject_token"))
        except InvalidToken as exc:
            hint = " (it must be a token issued for this agent's audience)" if exc.reason == "wrong audience" else ""
            raise invalid_grant(f"the subject token was refused: {exc.reason}{hint}").with_audit(**audit) from None
        audit.update(sub=subject.subject, sid=subject.session_id, subject_client_id=subject.client_id,
                     subject_jti=subject.token_id)
        if subject.act is not None:
            raise invalid_grant("the subject token already names an agent; delegation chains aren't supported").with_audit(**audit)

        session = await issuer.db(issuer.sessions.session, subject.session_id)
        now = issuer.now()
        if session is None or not session.live(now):
            raise invalid_grant("the user's session has ended").with_audit(**audit)
        if directory.member(subject.subject) is None:
            raise invalid_grant("the user is no longer a member").with_audit(**audit)

        target = issuer.target(request, agent.resources, audit)
        requested = parse_details(request.get("authorization_details"), audit)
        ceiling, cut = agent.ceiling, None
        if subject.authorization_details:
            # The user pinned this token at refresh (B65): the agent may only narrow it.
            details, pinned_by = within_user_pins(requested, subject.authorization_details, audit), "user"
        else:
            details, pinned_by = requested, "agent" if requested else None
            if len(agent.needs_user_pin):
                # B66: without the user's pin these are out, whatever the agent pins itself.
                ceiling, cut = cut_needing_user_pin(ceiling, agent.needs_user_pin), agent.needs_user_pin.to_claim()

        perms = subject.perms.intersect(ceiling)
        narrowing = ceiling
        if details:
            pinned = pinned_perms(details)
            perms = perms.intersect(pinned)
            narrowing = narrowing.intersect(pinned)
        basis = None
        if subject.perms_ref is not None:
            # The same sets at the same version, under the subject's ceiling and the agent's (B36).
            ceiling = PermissionSet.from_claim(subject.claims["perms"]).intersect(narrowing)
            basis = PermsBasis(subject.perms_ref.sets, ceiling, subject.perms_ref.v)
        allowed_scopes = set(subject.scopes) & agent.scopes
        scope = issuer.grant_scope(request.get("scope") or " ".join(subject.scopes), allowed_scopes, audit, strict=False)
        expires = min(subject.expires_at, now + issuer.config.tokens.agent_seconds)
        if expires <= now:
            raise invalid_grant("the subject token has expired").with_audit(**audit)

        act = {"sub": agent_subject(agent_id)}
        token, claims = await issuer.mint(
            sub=subject.subject, aud=target, client_id=agent_id, sid=subject.session_id, perms=perms, scope=scope,
            org=subject.org, act=act, details=details, exp=expires, basis=basis, budget=request.max_token_bytes,
        )
        issuer.record(
            "token_exchanged", outcome="ok", grant="agent_exchange", jti=claims.jti, sid=subject.session_id,
            sub=subject.subject, client_id=agent_id, act=act, aud=target, scope=scope,
            subject_client_id=subject.client_id, subject_jti=subject.token_id,
            authorization_details=[d.to_claim() for d in details] if details else None,
            pinned_by=pinned_by, needs_user_pin=cut,
        )
        return issuer.token_response(token, claims, exchange=True)
