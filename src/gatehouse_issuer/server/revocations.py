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
changed config (:meth:`Reconciler.reconcile`): a member gone from the YAML has its
live sessions revoked, and so does a client whose metadata document the
``client_metadata`` policy no longer accepts; YAML clients and agents are
recorded in the store, and one the config no longer names is marked
removed. That runs on the first request after each reload, whether or not
the list is served, so refreshes and introspection see the same.
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ..keys import NoSigningKey, sign_jwt
from ..revocations import REVOCATIONS_PATH, REVOCATIONS_TYP
from .clients.cimd import is_client_id_url
from .membership import Directory
from .store import RevocationStore

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["LIST_SECONDS", "Reconciler", "revocation_routes"]

#: How long a process reuses the list it signed.
LIST_SECONDS = 5


class Reconciler:
    """Keeps the store in line with the config the issuer last loaded, and
    signs the revocation list. One per :class:`~.issuer.Issuer`."""

    def __init__(self, issuer: Issuer) -> None:
        self._issuer = issuer
        self._reconciled: Directory | None = None
        self._lock = threading.Lock()
        self._signed: tuple[int, str] | None = None
        """The last list signed, and when."""

    async def reconcile(self) -> None:
        """Bring the store in line with a config the issuer just loaded (B34).
        Cheap when nothing changed: one identity check."""
        base = self._issuer.base_directory
        if base is not self._reconciled:
            await self._issuer.db(self._reconcile, base)

    def _reconcile(self, base: Directory) -> None:
        issuer = self._issuer
        with self._lock:
            if base is self._reconciled:
                return
            now = issuer.now()
            if isinstance(issuer.sessions, RevocationStore):
                principals = {**{cid: "client" for cid in base.clients}, **{aid: "agent" for aid in base.agents}}
                issuer.sessions.reconcile_principals(
                    principals, now=now, prune_before=now - issuer.config.tokens.longest_valid_seconds)
            for session in issuer.sessions.sessions(now=now):
                reason = None
                if not base.members_in_store and base.member(session.member_id) is None:
                    reason = "member removed"
                elif is_client_id_url(session.client_id) and not base.client_metadata.accepts(session.client_id,
                                                                                               session.audience):
                    reason = "client_metadata no longer accepts this client"
                if reason is not None and issuer.sessions.revoke_session(session.sid, reason, now=now):
                    issuer.record("session_revoked", outcome="ok", reason=reason, by="issuer", sid=session.sid,
                                  sub=session.member_id, client_id=session.client_id)
            self._reconciled = base

    def forget(self) -> None:
        """Reconcile again on the next request, and sign a fresh list on the next poll."""
        self._reconciled = None
        self._signed = None

    async def signed_list(self) -> str:
        """The signed list, reused for up to :data:`LIST_SECONDS`."""
        await self.reconcile()
        issuer = self._issuer
        now = issuer.now()
        if self._signed is not None and now - self._signed[0] < LIST_SECONDS:
            return self._signed[1]
        store = issuer.sessions
        assert isinstance(store, RevocationStore)  # checked when the issuer was built
        since = now - issuer.config.tokens.longest_valid_seconds
        sids = await issuer.db(store.revoked_since, since)
        clients = await issuer.db(store.removed_principals, since)
        payload: dict[str, Any] = {"iss": issuer.config.issuer, "iat": now, "since": since, "sids": sorted(set(sids)),
                                   "clients": dict(sorted(clients.items()))}
        token = sign_jwt({"typ": REVOCATIONS_TYP}, payload, ring=issuer.keys, now=now)
        self._signed = (now, token)
        return token


def revocation_routes(issuer: Issuer) -> list[Route]:
    async def endpoint(request: Request) -> Response:
        try:
            body = await issuer.reconciler.signed_list()
        except NoSigningKey:
            return Response("the issuer has no signing key", status_code=503, media_type="text/plain",
                            headers={"Cache-Control": "no-store"})
        return Response(body, media_type="application/jwt", headers={
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
        })

    return [Route(REVOCATIONS_PATH, endpoint, methods=["GET"])]
