"""Who is calling the admin API or portal, and how a refusal is said."""

from __future__ import annotations

from ...permissions import PermissionSet
from ...validator import VerifiedToken
from ..membership import Member

__all__ = ["Caller", "Refused"]


class Refused(Exception):
    """A refusal, with the HTTP status the admin API answers it with."""

    def __init__(self, status: int, error: str, description: str) -> None:
        super().__init__(description)
        self.status, self.error, self.description = status, error, description


class Caller:
    """An admin, from a verified ``<issuer>/admin`` access token. With
    ``current`` (what their groups grant now), they may do only what both the
    token and ``current`` allow."""

    def __init__(self, token: VerifiedToken, current: PermissionSet | None = None) -> None:
        self.token = token
        self.sub = token.subject
        self.org = token.claims.get("org")
        self.perms: PermissionSet = token.perms if current is None else token.perms.intersect(current)
        self.by = f"admin:{token.subject}"

    def scope_for(self, member: Member | None, member_id: str) -> str:
        if member_id == self.sub:
            return "own"
        if member is not None and self.org is not None and member.org == self.org:
            return "org"
        return "any"

    def require(self, resource: str, action: str, member: Member | None, member_id: str) -> None:
        self.need(resource, self.scope_for(member, member_id), action)

    def require_destination(self, member: Member) -> None:
        """Where a record lands (a new member, or one moving org) is judged by
        its org alone, never as ``own``: otherwise ``member.org.manage``,
        which covers ``own``, would let an admin move themselves into another
        org and manage that one."""
        scope = "org" if member.org is not None and self.org is not None and member.org == self.org else "any"
        self.need("member", scope, "manage")

    def may(self, resource: str, scope: str, action: str) -> bool:
        return self.perms.allows_action(resource, scope, action)

    def need(self, resource: str, scope: str, action: str) -> None:
        if not self.may(resource, scope, action):
            raise Refused(403, "insufficient_scope", f"needs {resource}.{scope}.{action}")
