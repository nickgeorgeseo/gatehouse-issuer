"""The ``refresh_token`` grant: rotate, with reuse detection and a grace window.

Every refresh re-reads the member and re-runs the admission hooks, so a
removed member or a changed rule ends the session at its next refresh, and
permission changes apply within one access-token lifetime (design G5).

A session that began at ``/authorize`` for a client that isn't first-party
keeps its scope ceilings and its ``act`` at every refresh (B15), read from
the config as it is now. The client's own refresh lifetime applies (B17).

A refresh may carry ``authorization_details``: the user picked a task, and
the front end wants a token pinned to it, to hand to an agent (B65). Only
that access token is narrowed; the session and later refreshes aren't
(RFC 9396 §6.1).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from ..admission import Reject, run_hooks
from ..errors import invalid_grant, invalid_scope, invalid_target
from ..permsets import PermsBasis
from . import TokenRequest
from .pins import parse_details, pinned_perms

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["RefreshTokenGrant"]

_REFUSED = "the refresh token is invalid, expired or revoked: sign in again"


class RefreshTokenGrant:
    grant_type = "refresh_token"

    async def handle(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        directory = issuer.directory
        audit: dict[str, Any] = {"grant": "refresh_token"}
        client = await issuer.authenticate_client(request, audit)
        client_id = client.id

        # Checked before the rotation, so a malformed pin doesn't spend the refresh token.
        details = parse_details(request.get("authorization_details"), audit)
        idle, _ = issuer.lifetimes(client)
        result = await issuer.db(
            issuer.sessions.rotate_refresh, request.require("refresh_token"), client_id, now=issuer.now(),
            idle_seconds=idle, grace_seconds=issuer.config.tokens.refresh_grace_seconds,
        )
        session = result.session
        if session is not None:
            audit.update(sid=session.sid, sub=session.member_id)
        if result.status == "reused":
            issuer.record("refresh_reuse_detected", outcome="refused", reason="a retired refresh token was used again; session revoked",
                          **audit)
            issuer.record("session_revoked", outcome="ok", reason="refresh token reuse", by="issuer",
                          sid=audit.get("sid"), sub=audit.get("sub"), client_id=client_id)
            raise invalid_grant(_REFUSED).with_audit(recorded=True)
        if result.status not in ("rotated", "sibling"):
            raise invalid_grant(_REFUSED, audit_reason=f"refresh token {result.status.replace('_', ' ')}").with_audit(**audit)
        assert session is not None and result.refresh_token is not None

        member = directory.member(session.member_id)
        if member is None:
            await issuer.end_session(session.sid, "member removed", **audit)
            raise invalid_grant("this user is no longer a member").with_audit(recorded=True)
        outcome = await run_hooks(issuer.hooks, session.upstream_claims, member, "refresh")
        if isinstance(outcome, Reject):
            issuer.record("admission_rejected", outcome="refused", reason=outcome.reason, **audit)
            await issuer.end_session(session.sid, f"admission: {outcome.reason}", **audit)
            raise invalid_grant(f"sign in again: {outcome.reason}").with_audit(recorded=True)

        target = issuer.target(request, client.audiences, audit, default=session.audience)
        if session.origin == "authorization_code" and not client.first_party and target != session.audience:
            # The user consented to this client for one resource (B14); a
            # refresh can't carry that consent somewhere else.
            raise invalid_target(f"this session is for {session.audience} only: the user consented to that "
                                 "resource").with_audit(**audit)
        original = set(session.scope.split())
        requested = request.get("scope")
        if requested is not None and not set(requested.split()) <= original:
            # RFC 6749 §6: never more than the session was granted.
            raise invalid_scope("a refresh can't add scopes the session wasn't granted").with_audit(**audit)
        scope = issuer.grant_scope(requested or session.scope, client.scopes, audit, strict=False)

        if session.origin == "authorization_code":
            perms, act = issuer.authorization_grant(client, member, scope)
            basis = issuer.authorization_basis(client, member, scope)
        else:
            perms, act = directory.permissions_for(member.groups), None
            basis = PermsBasis(directory.set_names_for(member.groups))
        if details:
            pins = pinned_perms(details)
            perms = perms.intersect(pins)
            basis = PermsBasis(basis.sets, pins if basis.ceiling is None else basis.ceiling.intersect(pins), basis.version)
        token, claims = await issuer.mint(
            sub=member.id, aud=target, client_id=client_id, sid=session.sid, perms=perms, scope=scope,
            org=member.org, act=act, details=details, basis=basis, budget=request.max_token_bytes,
        )
        issuer.record("token_issued", outcome="ok", jti=claims.jti, aud=target, scope=scope,
                      act=act["sub"] if act else None,
                      authorization_details=[d.to_claim() for d in details] if details else None,
                      reason="grace window sibling" if result.status == "sibling" else None, **audit)
        return issuer.token_response(token, claims, refresh_token=result.refresh_token)
