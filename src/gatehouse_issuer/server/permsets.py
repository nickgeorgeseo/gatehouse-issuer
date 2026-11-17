"""Permission sets by reference, at the issuer (decisions B36 to B39).

When a token for an audience marked ``perms_by_reference`` would be over its
budget, :meth:`Issuer.mint` names the member's permission sets instead
(``perms_ref``) and keeps only the ceiling inline. Validators then fetch
the document for that version from ``GET /permission-sets/<v>``, served
here: public, like the JWKS, and immutable, since ``v`` is its hash.

Every replica writes the version it mints with to the store, at most once a
minute per version, and versions unused for longer than any token can live
are dropped. So a validator gets the same document from whichever replica
it reaches, for as long as a token naming it can still be valid.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import TYPE_CHECKING, Mapping

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ..claims import AccessTokenClaims
from ..permissions import PermissionSet
from ..permsets import PERMISSION_SETS_PATH, PermsRef, SetsUnavailable, is_version, parse_document
from .errors import OAuthError
from .store import PermissionSetStore

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["OwnPermissionSets", "PermsBasis", "permission_set_routes"]

#: A replica refreshes a version's "last used" mark at most this often.
TOUCH_SECONDS = 60

#: How a ceiling that allows everything comes out of ``to_claim()``; B36 writes it ``["*"]``.
_EVERYTHING = PermissionSet.from_claim(["*"]).to_claim()


@dataclass(frozen=True)
class PermsBasis:
    """How a token's permissions were made, so ``mint`` can name the sets
    instead of spelling them out: the union of ``sets`` ∩ ``ceiling``."""

    sets: tuple[str, ...]
    ceiling: PermissionSet | None = None
    """``None``: nothing on top of the sets (a first-party token)."""
    version: str | None = None
    """Pinned when the token is made from another that named a version (an
    agent's exchange); otherwise the directory's current version."""


class OwnPermissionSets:
    """The issuer's own permission-set documents: the directory's current
    one, and the versions replicas recorded in the store (B37). It is also
    the source the issuer's own validator resolves ``perms_ref`` from."""

    def __init__(self, issuer: Issuer) -> None:
        self._issuer = issuer
        self._touched: dict[str, int] = {}
        """Versions this process wrote to the store, and when."""

    def body(self, version: str) -> bytes | None:
        """The document for ``version``, or ``None``."""
        current, body = self._issuer.directory.permission_set_document
        if version == current:
            return body
        store = self._issuer.sessions
        return store.permission_sets(version) if isinstance(store, PermissionSetStore) else None

    def get(self, version: str) -> Mapping[str, PermissionSet]:
        body = self.body(version)
        if body is None:
            raise SetsUnavailable("no document has that version")
        return parse_document(body, version)

    async def aget(self, version: str) -> Mapping[str, PermissionSet]:
        return await self._issuer.db(self.get, version)

    async def by_reference(self, claims: AccessTokenClaims, basis: PermsBasis) -> tuple[AccessTokenClaims, str, bytes] | None:
        """``claims`` naming the member's sets in ``perms_ref``, with only the
        ceiling inline (B36), and the version and document they name; ``None``
        if that version's document is gone."""
        if basis.version is None:
            version, body = self._issuer.directory.permission_set_document
        else:
            version, body = basis.version, await self._issuer.db(self.body, basis.version)
        if body is None:
            return None
        ceiling = ["*"] if basis.ceiling is None else basis.ceiling.simplified().to_claim()
        if ceiling == _EVERYTHING:
            ceiling = ["*"]
        return dataclasses.replace(claims, perms=ceiling, perms_ref=PermsRef(basis.sets, version)), version, body

    async def touch(self, version: str, body: bytes) -> None:
        """Record that a token names ``version``, at most once a minute, so
        every replica can serve it until no token naming it can be valid."""
        issuer = self._issuer
        now = issuer.now()
        last = self._touched.get(version)
        if last is not None and now - last < TOUCH_SECONDS:
            return
        store = issuer.sessions
        if not isinstance(store, PermissionSetStore):
            raise OAuthError("server_error", "this store can't keep permission sets by reference", status=500)
        # Kept past the longest a token naming it can live, with the touch interval on top.
        keep = issuer.config.tokens.longest_valid_seconds + 2 * TOUCH_SECONDS
        await issuer.db(store.put_permission_sets, version, body, now=now, prune_before=now - keep)
        self._touched[version] = now
        for old in [v for v, at in self._touched.items() if now - at >= TOUCH_SECONDS]:
            if old != version:
                del self._touched[old]


def permission_set_routes(issuer: Issuer) -> list[Route]:
    async def document(request: Request) -> Response:
        version = request.path_params["version"]
        body = None
        if is_version(version) and issuer.directory.reference_audiences:
            body = await issuer.db(issuer.permission_sets.body, version)
        if body is None:
            return Response("not found", status_code=404, media_type="text/plain",
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        # A version is the hash of its body, so it never changes (RFC 8246).
        return Response(body, media_type="application/json", headers={
            "Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff",
        })

    return [Route(PERMISSION_SETS_PATH + "{version}", document, methods=["GET"])]
