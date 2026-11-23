"""The ``authorization_code`` grant: the token-endpoint half of ``/authorize``.

The client sends the code, its PKCE ``code_verifier``, the same
``redirect_uri`` and ``resource`` it used at ``/authorize``, and
authenticates as at sign-in: ``client_id`` for a public client, or a
``private_key_jwt`` assertion for a metadata-document client that declared
one. The code is single use and lives 60 seconds; a second use revokes the
session the first one started (OAuth 2.1). The token holds what
:meth:`Issuer.authorization_grant` says (decisions B15, B23), and comes
with a refresh token in a session that remembers it began here.
"""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING, Any

from ..clients.redirects import redirect_matches
from ..errors import invalid_grant, invalid_request, invalid_target
from . import TokenRequest

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["AuthorizationCodeGrant"]

_REFUSED = "the authorization code is invalid, expired or already used"


class AuthorizationCodeGrant:
    grant_type = "authorization_code"

    async def handle(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        from ..authorize.login import pkce_challenge

        audit: dict[str, Any] = {"grant": "authorization_code"}
        client = await issuer.authenticate_client(request, audit)
        code = request.require("code")
        verifier = request.require("code_verifier")
        redirect_uri = request.require("redirect_uri")
        if not 43 <= len(verifier) <= 128:
            raise invalid_request("code_verifier must be 43 to 128 characters").with_audit(**audit)

        now = issuer.now()
        store = issuer.authorizations
        redemption = await issuer.db(store.redeem_code, code, now=now)
        if redemption.status == "reused":
            issuer.record("code_reuse_detected", outcome="refused",
                          reason="an authorization code was used twice; its session is revoked", **audit)
            if redemption.sid is not None:
                await issuer.end_session(redemption.sid, "authorization code reuse", **audit)
            raise invalid_grant(_REFUSED).with_audit(recorded=True)
        if redemption.status != "ok":
            raise invalid_grant(_REFUSED, audit_reason=f"code {redemption.status}").with_audit(**audit)
        grant = redemption.grant
        assert grant is not None
        audit["sub"] = grant["member_id"]
        if grant["client_id"] != client.id:
            raise invalid_grant(_REFUSED, audit_reason="code issued to another client").with_audit(**audit)
        if grant["redirect_uri"] != redirect_uri:
            raise invalid_grant("redirect_uri isn't the one this code was issued for").with_audit(**audit)
        if not redirect_matches(client.redirect_uris, redirect_uri):
            raise invalid_grant("redirect_uri is no longer registered for this client").with_audit(**audit)
        if not secrets.compare_digest(pkce_challenge(verifier), grant["code_challenge"]):
            raise invalid_grant("the code_verifier doesn't match the code_challenge").with_audit(**audit)
        resources = list(request.resources)
        if resources != [grant["resource"]]:
            raise invalid_target("send the same single resource as at /authorize").with_audit(**audit)
        target = grant["resource"]
        if target not in issuer.directory.audiences or target not in client.audiences:
            raise invalid_target("this client may no longer get tokens for that resource").with_audit(**audit)

        member = issuer.directory.member(grant["member_id"])
        if member is None:
            raise invalid_grant("this user is no longer a member").with_audit(**audit)
        scope = grant["scope"]
        perms, act = issuer.authorization_grant(client, member, scope)
        idle, most = issuer.lifetimes(client)
        session = await issuer.db(
            issuer.sessions.create_session, member_id=member.id, client_id=client.id, audience=target, scope=scope,
            upstream_claims=grant["upstream_claims"], now=now, expires_at=now + most, origin="authorization_code",
        )
        audit["sid"] = session.sid
        if not await issuer.db(store.bind_code_session, code, session.sid):
            # The code was tried again while this was being issued.
            await issuer.end_session(session.sid, "authorization code reuse", **audit)
            raise invalid_grant(_REFUSED, audit_reason="code reused during redemption").with_audit(**audit)
        refresh = await issuer.db(issuer.sessions.issue_refresh, session.sid, client.id, now=now, idle_seconds=idle)
        token, claims = await issuer.mint(
            sub=member.id, aud=target, client_id=client.id, sid=session.sid, perms=perms, scope=scope,
            org=member.org, act=act, basis=issuer.authorization_basis(client, member, scope),
            budget=request.max_token_bytes,
        )
        issuer.record("token_issued", outcome="ok", jti=claims.jti, aud=target, scope=scope,
                      act=act["sub"] if act else None, **audit)
        return issuer.token_response(token, claims, refresh_token=refresh)
