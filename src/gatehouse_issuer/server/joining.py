"""Who a sign-in is for: the member the upstream subject maps to, or, with
``new_members:``, a new one (decisions B69 to B72).

Every sign-in path calls :func:`sign_in_member`: the sign-in exchange (and
``/cookie/sign-in``, which goes through it) and ``/authorize``. Without
``new_members:``, an upstream user with no member entry is refused (B3).
With it, they join:

- if ``email_domains`` is set, only with a verified email in one of them;
- with ``new_members.groups``, each still marked ``assignable`` (B71), and
  the ``org`` read from ``org_from_claim`` (B72);
- with a random ID (B70), and their verified email in ``metadata``, so the
  portal shows who it belongs to;
- once the admission hooks admit the member about to be made. A rejection
  stores nothing.

A refused join looks to the client like any user who isn't a member; the
audit line says why. With ``access_requests: true``, joining comes first:
a sign-in that neither matches a member nor joins is B3's refusal, and is
kept as an access request (B58), but one the hooks reject isn't, so an
admin can't approve someone past a hook. A join clears any request kept
for that subject, as saving a member does.
"""

from __future__ import annotations

import base64
import secrets
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Mapping

from .access_requests import note_refusal
from .admission import Reject, run_hooks
from .errors import OAuthError, access_denied
from .membership import ADMIN_UI_CLIENT, Member, NewMembers

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["new_member_id", "sign_in_member"]

NOT_A_MEMBER = "this user isn't a member"
MAX_EMAIL = 254


def new_member_id() -> str:
    """``m-`` and 12 lower-case base32 characters: 60 random bits (B70)."""
    return "m-" + base64.b32encode(secrets.token_bytes(8)).decode().lower()[:12]


async def sign_in_member(
    issuer: Issuer, subject: str, *, claims: Mapping[str, Any], hook_claims: Mapping[str, Any], grant: str,
    client_id: str, upstream_issuer: str = "", profile: Mapping[str, Any] | None = None,
) -> Member:
    """The member signing in as upstream ``subject``, admitted by the hooks.

    ``claims`` are the upstream claims a join reads (``email``,
    ``email_verified``, the org claim); ``hook_claims`` are what the hooks
    get (B5). Raises :class:`OAuthError` (``access_denied``): marked as
    recorded when it wrote its own audit line, and otherwise carrying the
    reason for the caller's. ``upstream_issuer`` and ``profile`` are what an
    access request keeps when the sign-in is refused for having no member.
    """
    directory = issuer.directory
    member = directory.member_by_upstream(subject)
    joining = member is None
    if member is None:
        settings = directory.new_members
        why = None
        if settings is None or issuer.members is None or client_id == ADMIN_UI_CLIENT:
            why = "no membership"
        else:
            made = _candidate(settings, directory, subject, claims)
            if isinstance(made, str):
                why = f"no membership, and can't join: {made}"
            else:
                member = made
        if why is not None:
            # B3's refusal, kept for an admin to approve with access_requests: true (B58 to B64).
            await note_refusal(issuer, upstream_issuer=upstream_issuer, upstream_subject=subject, details=profile,
                               client_id=client_id)
            raise access_denied(NOT_A_MEMBER, audit_reason=why)

    outcome = await run_hooks(issuer.hooks, hook_claims, member, "login")
    if isinstance(outcome, Reject):
        sub = None if joining else member.id  # a member who never joined has no ID to name
        issuer.record("admission_rejected", outcome="refused", reason=outcome.reason, grant=grant, sub=sub,
                      client_id=client_id)
        raise access_denied(outcome.reason).with_audit(recorded=True, sub=sub)
    if not joining:
        return member
    return await _join(issuer, member, grant=grant, client_id=client_id)


def _candidate(settings: NewMembers, directory: Any, subject: str, claims: Mapping[str, Any]) -> Member | str:
    """The member a join would make, or why there can't be one."""
    email = claims.get("email")
    verified = claims.get("email_verified") is True and isinstance(email, str) and 0 < len(email) <= MAX_EMAIL
    if settings.email_domains:
        if not verified:
            return "new_members.email_domains: the upstream gave no verified email"
        if email.rpartition("@")[2].lower() not in settings.email_domains:  # type: ignore[union-attr]
            return "new_members.email_domains: the email's domain isn't listed"
    problems = directory.new_member_problems()
    if problems:
        return problems[0]
    org = None
    if settings.org_from_claim is not None:
        value = claims.get(settings.org_from_claim)
        if value is not None:
            if not isinstance(value, str) or not value or len(value) > 128:
                return f"new_members.org_from_claim: the {settings.org_from_claim} claim isn't an org ID"
            org = value
    metadata = {"email": email} if verified else {}
    return Member(new_member_id(), subject, settings.groups, org, MappingProxyType(metadata))


async def _join(issuer: Issuer, candidate: Member, *, grant: str, client_id: str) -> Member:
    store = issuer.members
    assert store is not None
    for _ in range(3):
        try:
            if candidate.id in issuer.directory.service_client_ids():  # a client's sub (B74)
                raise ValueError("that member ID is taken")
            member = await issuer.db(store.join_member, candidate, now=issuer.now())
            break
        except ValueError:  # its random ID is taken: 60 bits, so all but never
            candidate = Member(new_member_id(), candidate.upstream_subject, candidate.groups, candidate.org,
                               candidate.metadata)
    else:
        raise OAuthError("server_error", "couldn't make a member ID", status=500)
    if member.id == candidate.id:
        issuer.record("member_joined", outcome="ok", grant=grant, sub=member.id, client_id=client_id)
    if issuer.access_requests is not None:
        await issuer.db(issuer.access_requests.delete_access_requests_for, member.upstream_subject)
    return member
