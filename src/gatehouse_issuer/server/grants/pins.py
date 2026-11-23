"""``authorization_details`` at ``/token``: who pins a token, and to what.

- **The user** pins at refresh (decision B65). Only the front end holds the
  refresh token, so a pin made there is the user's, never the agent's.
- **An agent's exchange** of a token the user pinned keeps those pins, or
  narrower ones the agent asks for. Without a user pin, the agent may pin
  its own token (B12), but that never lifts its ``needs_user_pin`` (B66).

Each entry narrows ``perms`` to ``type.*.action`` on top of everything
else, and is copied into the token for ``permits()`` to check against the
record.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from ...claims import AuthorizationDetail, parse_authorization_details
from ...permissions import PermissionSet
from ..errors import OAuthError

__all__ = ["cut_needing_user_pin", "parse_details", "pinned_perms", "within_user_pins"]

Details = tuple[AuthorizationDetail, ...]


def _invalid(description: str, audit: Mapping[str, Any]) -> OAuthError:
    return OAuthError("invalid_authorization_details", description).with_audit(**audit)


def parse_details(raw: str | None, audit: Mapping[str, Any]) -> Details | None:
    """The request's ``authorization_details`` (a JSON array), or ``None``."""
    if raw is None:
        return None
    try:
        return parse_authorization_details(json.loads(raw))
    except (ValueError, TypeError) as exc:
        raise _invalid(str(exc), audit) from None


def pinned_perms(details: Sequence[AuthorizationDetail]) -> PermissionSet:
    """What these entries allow at most: ``type.*.action`` for each action."""
    return PermissionSet.from_claim([p for d in details for p in d.patterns()])


def within_user_pins(requested: Details | None, user: Details, audit: Mapping[str, Any]) -> Details:
    """The entries an agent's token carries when the user pinned theirs:
    the user's, or the agent's narrower ones, each inside one of the user's."""
    if requested is None:
        return user
    for entry in requested:
        if not any(entry.within(pin) for pin in user):
            # Only the type is named: it's [a-z0-9_]+, and the identifier is the caller's to choose.
            raise _invalid(f"the {entry.type} entry asks for more than the user's token is pinned to", audit)
    return requested


def cut_needing_user_pin(ceiling: PermissionSet, needs_user_pin: PermissionSet) -> PermissionSet:
    """The agent's ceiling for an exchange the user didn't pin: every
    ``needs_user_pin`` pattern denied. Minting simplifies the denials away
    with the grants they cover, so the token just lacks them."""
    return PermissionSet.from_claim(ceiling.to_claim() + ["-" + str(p) for p in needs_user_pin])
