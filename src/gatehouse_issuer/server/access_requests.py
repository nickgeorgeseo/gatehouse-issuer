"""Access requests (decisions B58 to B64), with ``access_requests: true``.

A sign-in the upstream accepted but no member entry matches is still
refused (B3), with the same ``access_denied`` and the same audit line. The
issuer also keeps who it was, so an admin can approve them with a click in
the portal or the admin API, which creates the member, or dismiss them:

- the upstream ``iss`` and ``sub``, and the ``email``, ``email_verified``
  and ``name`` the ID token carries, each cut to a fixed length, plus the
  client they tried to sign in to (B58);
- one entry per upstream subject, kept 7 days after they last tried, and
  at most 200, the one seen least recently dropped first (B59). A drop is
  audited as ``access_request_dropped`` (B63).

It is recorded at the two places B3 refuses: the sign-in exchange at
``/token`` (and so ``/cookie/sign-in``) and the sign-in at ``/authorize``,
always after the ID token passed every check.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping

from .store import ACCESS_REQUESTS_KEPT

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["MAX_SUBJECT", "note_refusal", "profile"]

MAX_ISSUER = 512
#: The longest ``sub_from_upstream`` a member may have: a longer subject couldn't be approved.
MAX_SUBJECT = 255
MAX_EMAIL = 254
MAX_NAME = 200
MAX_CLIENT = 256


def _text(value: Any, limit: int) -> str | None:
    """A claim as display text: a string, without control characters, cut to
    ``limit``; ``None`` if nothing is left or it isn't valid Unicode."""
    if not isinstance(value, str):
        return None
    cleaned = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()[:limit]
    try:
        cleaned.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate, which no store can hold
        return None
    return cleaned or None


def profile(claims: Mapping[str, Any]) -> dict[str, Any]:
    """What B58 keeps from an ID token besides ``iss`` and ``sub``."""
    email = _text(claims.get("email"), MAX_EMAIL)
    verified = claims.get("email_verified") in (True, "true")
    return {"email": email, "email_verified": bool(verified and email), "name": _text(claims.get("name"), MAX_NAME)}


async def note_refusal(issuer: Issuer, *, upstream_issuer: str, upstream_subject: str,
                       details: Mapping[str, Any] | None, client_id: str | None) -> None:
    """Keep a B3 refusal as an access request, if they're on. The refusal
    itself, and its audit line, are the caller's and don't change (B62)."""
    store = issuer.access_requests
    if store is None:
        return
    subject = upstream_subject if isinstance(upstream_subject, str) else ""
    if not subject or len(subject) > MAX_SUBJECT or _text(subject, MAX_SUBJECT) != subject:
        return
    details = details or {}
    email = _text(details.get("email"), MAX_EMAIL)
    dropped = await issuer.db(
        store.record_access_request, upstream_issuer=_text(upstream_issuer, MAX_ISSUER) or "",
        upstream_subject=subject, email=email, email_verified=bool(email and details.get("email_verified") is True),
        name=_text(details.get("name"), MAX_NAME), client_id=_text(client_id, MAX_CLIENT), now=issuer.now(),
    )
    if dropped:
        issuer.record("access_request_dropped", outcome="ok", count=dropped,
                      reason=f"the store keeps at most {ACCESS_REQUESTS_KEPT} access requests")
