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

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Mapping

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ..permissions import PermissionSet
from ..permsets import PERMISSION_SETS_PATH, SetsUnavailable, parse_document

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["OwnPermissionSets", "PermsBasis", "permission_set_routes"]

_VERSION = re.compile(r"[A-Za-z0-9_-]{43}")
#: A replica refreshes a version's "last used" mark at most this often.
TOUCH_SECONDS = 60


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


def retention_seconds(issuer: Issuer) -> int:
    """How long after its last use a version is kept: past the longest a
    token naming it can live, with the touch interval and leeway on top."""
    tokens = issuer.config.tokens
    return max(tokens.access_seconds, tokens.agent_seconds) + tokens.leeway_seconds + 2 * TOUCH_SECONDS


class OwnPermissionSets:
    """The issuer's own documents, as a validator's source: for checking
    tokens it minted (the subject token of an agent's exchange)."""

    def __init__(self, issuer: Issuer) -> None:
        self._issuer = issuer

    def get(self, version: str) -> Mapping[str, PermissionSet]:
        body = self._issuer.permission_set_body(version)
        if body is None:
            raise SetsUnavailable("no document has that version")
        return parse_document(body, version)

    async def aget(self, version: str) -> Mapping[str, PermissionSet]:
        return await self._issuer.db(self.get, version)


def permission_set_routes(issuer: Issuer) -> list[Route]:
    async def document(request: Request) -> Response:
        version = request.path_params["version"]
        body = None
        if _VERSION.fullmatch(version) and issuer.directory.reference_audiences:
            body = await issuer.db(issuer.permission_set_body, version)
        if body is None:
            return Response("not found", status_code=404, media_type="text/plain",
                            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        # A version is the hash of its body, so it never changes (RFC 8246).
        return Response(body, media_type="application/json", headers={
            "Cache-Control": "public, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff",
        })

    return [Route(PERMISSION_SETS_PATH + "{version}", document, methods=["GET"])]
