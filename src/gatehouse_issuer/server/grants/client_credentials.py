"""The ``client_credentials`` grant, for service-to-service callers (decision B9).

The service authenticates with ``private_key_jwt``. Its token's ``sub`` is
its own client ID (RFC 9068 §2.2), ``perms`` come from the groups named on
the client, ``org`` from its config, and every token gets a fresh ``sid``.
There's no refresh token: a service asks again.
"""

from __future__ import annotations

import secrets
from typing import TYPE_CHECKING, Any

from ..client_auth import ASSERTION_TYPE, AssertionRejected
from ..errors import invalid_client, unauthorized_client
from ..membership import ServiceClient
from ..permsets import PermsBasis
from . import TokenRequest

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["ClientCredentialsGrant"]


class ClientCredentialsGrant:
    grant_type = "client_credentials"

    async def handle(self, request: TokenRequest, issuer: Issuer) -> dict[str, Any]:
        audit: dict[str, Any] = {"grant": "client_credentials"}
        if request.get("client_assertion_type") != ASSERTION_TYPE:
            raise invalid_client(
                f"authenticate with private_key_jwt: client_assertion_type={ASSERTION_TYPE} and client_assertion"
            ).with_audit(**audit)
        assertion = request.require("client_assertion")
        try:
            client_id = issuer.authenticator.claimed_client(assertion)
        except AssertionRejected as exc:
            raise invalid_client(exc.reason).with_audit(**audit) from None
        audit["client_id"] = client_id[:128]
        directory = issuer.directory
        client = directory.client(client_id)
        if client is None:
            raise invalid_client("unknown client").with_audit(**audit)
        if not isinstance(client, ServiceClient):
            raise unauthorized_client("only service clients may use client_credentials").with_audit(**audit)
        if request.get("client_id") not in (None, client_id):
            raise invalid_client("client_id doesn't match the client_assertion").with_audit(**audit)
        try:
            await issuer.authenticator.verify(assertion, client_id=client_id, keys=client.keys)
        except AssertionRejected as exc:
            raise invalid_client(exc.reason).with_audit(**audit) from None

        target = issuer.target(request, client.audiences, audit)
        scope = issuer.grant_scope(request.get("scope"), client.scopes, audit)
        sid = "s_" + secrets.token_urlsafe(18)
        token, claims = await issuer.mint(
            sub=client_id, aud=target, client_id=client_id, sid=sid,
            perms=directory.permissions_for(client.groups), scope=scope, org=client.org,
            basis=PermsBasis(directory.set_names_for(client.groups)), budget=request.max_token_bytes,
        )
        issuer.record("token_issued", outcome="ok", jti=claims.jti, sid=sid, sub=client_id, aud=target, scope=scope,
                      **audit)
        return issuer.token_response(token, claims)
