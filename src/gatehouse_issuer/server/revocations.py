"""The revocation list, at the issuer (decisions B32 to B35).

``GET /revocations`` (with ``revocations: {enabled: true}``) returns a JWT
signed with the issuer's own key, ``typ: revocations+jwt``::

    {"iss": "https://auth.example.com", "iat": 1767225600, "since": 1767225270,
     "sids": ["s_...", ...], "clients": {"support-bot": 1767225500}}

``sids`` are the sessions revoked, and ``clients`` the clients and agents
removed from the config (with when), at or after ``since``: the longest
token lifetime plus leeway ago. A strict-mode validator refuses any token
issued before ``since``, so whatever its own leeway or clock, nothing the
list no longer names can get through. A process signs a fresh list at most every
:data:`LIST_SECONDS`, so a key in Cloud KMS isn't asked for a signature on
every poll.

What counts as removed (B34) is worked out when the issuer loads a
changed config (:func:`reconcile`): a member gone from the YAML has its
live sessions revoked, and so does a client whose metadata document the
``client_metadata`` policy no longer accepts; YAML clients and agents are
recorded in the store, and one the config no longer names is marked
removed. That runs on the first request after each reload, whether or not
the list is served, so refreshes and introspection see the same.
"""

from __future__ import annotations

import urllib.parse
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ..keys import NoSigningKey, sign_jwt
from ..revocations import REVOCATIONS_PATH, REVOCATIONS_TYP
from .clients.cimd import is_client_id_url

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["LIST_SECONDS", "reconcile", "revocation_list", "revocation_routes"]

#: How long a process reuses the list it signed.
LIST_SECONDS = 5


def window_seconds(issuer: Issuer) -> int:
    """How far back the list reaches: the longest a token can live, plus leeway."""
    tokens = issuer.config.tokens
    return max(tokens.access_seconds, tokens.agent_seconds) + tokens.leeway_seconds


async def reconcile(issuer: Issuer) -> None:
    """Bring the store in line with a config the issuer just loaded (B34).
    Cheap when nothing changed: one identity check."""
    base = issuer._directory.directory()
    if base is not issuer._reconciled:
        await issuer.db(_reconcile, issuer, base)


def _reconcile(issuer: Issuer, base: Any) -> None:
    with issuer._reconcile_lock:
        if base is issuer._reconciled:
            return
        now = issuer.now()
        principals = {**{cid: "client" for cid in base.clients}, **{aid: "agent" for aid in base.agents}}
        record = getattr(issuer.sessions, "reconcile_principals", None)
        if record is not None:
            record(principals, now=now, prune_before=now - window_seconds(issuer))
        policy = base.client_metadata
        for session in issuer.sessions.sessions(now=now):
            reason = None
            if not base.members_in_store and base.member(session.member_id) is None:
                reason = "member removed"
            elif is_client_id_url(session.client_id):
                host = urllib.parse.urlsplit(session.client_id).hostname or ""
                if not policy.enabled or not policy.host_allowed(host) or session.audience not in policy.audiences:
                    reason = "client_metadata no longer accepts this client"
            if reason is not None and issuer.sessions.revoke_session(session.sid, reason, now=now):
                issuer.record("session_revoked", outcome="ok", reason=reason, by="issuer", sid=session.sid,
                              sub=session.member_id, client_id=session.client_id)
        issuer._reconciled = base


async def revocation_list(issuer: Issuer) -> str:
    """The signed list, reused for up to :data:`LIST_SECONDS`."""
    await reconcile(issuer)
    now = issuer.now()
    cached = issuer._revocation_list
    if cached is not None and now - cached[0] < LIST_SECONDS:
        return cached[1]
    since = now - window_seconds(issuer)
    sids = await issuer.db(issuer.sessions.revoked_since, since)
    removed = getattr(issuer.sessions, "removed_principals", None)
    clients = {} if removed is None else await issuer.db(removed, since)
    payload: dict[str, Any] = {"iss": issuer.config.issuer, "iat": now, "since": since, "sids": sorted(set(sids)),
                               "clients": dict(sorted(clients.items()))}
    token = sign_jwt({"typ": REVOCATIONS_TYP}, payload, ring=issuer.keys, now=now)
    issuer._revocation_list = (now, token)
    return token


def revocation_routes(issuer: Issuer) -> list[Route]:
    async def endpoint(request: Request) -> Response:
        try:
            body = await revocation_list(issuer)
        except NoSigningKey:
            return Response("the issuer has no signing key", status_code=503, media_type="text/plain",
                            headers={"Cache-Control": "no-store"})
        return Response(body, media_type="application/jwt", headers={
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })

    return [Route(REVOCATIONS_PATH, endpoint, methods=["GET"])]
