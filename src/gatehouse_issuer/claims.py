"""The access-token format (design section 3.3).

An access token is a JWT signed ES256, with header ``typ: at+jwt``
(RFC 9068) and a ``kid``. Its claims are exactly these, no others:

======================== ===========================================================
``iss``                  the issuer URL
``sub``                  the member ID (for ``client_credentials``, the client ID)
``aud``                  the one service or MCP server the token is for
``exp`` ``iat`` ``nbf``  integer seconds; 5 minutes of life by default
``jti``                  unique token ID, for the audit trail
``client_id``            the application the token was issued to
``sid``                  the session, for revocation
``scope``                coarse OAuth scopes, space-separated (optional)
``org``                  the active organisation (optional)
``perms``                merged grant and deny patterns, unexpanded; with ``perms_ref``,
                         a ceiling on the named sets
``perms_v``              ``1``
``perms_ref``            ``{"sets": [...], "v": "<version>"}``: permission sets by reference,
                         for a token too big to carry them (optional; B36)
``act``                  ``{"sub": "agent:<id>"}`` on an agent's token, ``{"sub": "client:<id>"}`` on
                         a token ``/authorize`` gave a client that isn't first-party (optional)
``authorization_details`` RFC 9396 entries pinning the token to records (optional)
``dev``                  ``true`` on every token a ``--dev`` issuer mints (optional)
======================== ===========================================================
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

from .permissions import PERMS_VERSION
from .permsets import PermsRef

__all__ = [
    "ACCESS_TOKEN_TYP",
    "AuthorizationDetail",
    "KNOWN_CLAIMS",
    "MAX_LEEWAY",
    "MAX_TOKEN_BYTES",
    "REQUIRED_CLAIMS",
    "AccessTokenClaims",
    "agent_subject",
    "client_subject",
    "parse_authorization_details",
]

ACCESS_TOKEN_TYP = "at+jwt"
REQUIRED_CLAIMS = ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "perms", "perms_v")
OPTIONAL_CLAIMS = ("scope", "org", "act", "authorization_details", "dev", "perms_ref")
KNOWN_CLAIMS = frozenset(REQUIRED_CLAIMS + OPTIONAL_CLAIMS)

#: The issuance size budget (design G11). A token over it is refused when
#: minted, with a clear error, rather than cut short by some proxy later.
MAX_TOKEN_BYTES = 8192

#: The most clock skew a validator may allow on ``exp``, ``nbf`` and ``iat``.
MAX_LEEWAY = 300

_NAME = re.compile(r"[a-z0-9_]+", re.ASCII)
_DETAIL_KEYS = frozenset({"type", "identifier", "actions"})
_MAX_IDENTIFIER = 256
_MAX_DETAILS = 16

AGENT_PREFIX = "agent:"
CLIENT_PREFIX = "client:"


def agent_subject(agent_id: str) -> str:
    """The ``act.sub`` an agent's token carries."""
    return AGENT_PREFIX + agent_id


def client_subject(client_id: str) -> str:
    """The ``act.sub`` on a token from ``/authorize`` for a client that
    isn't first-party (decision B15): an MCP client acting for the user."""
    return CLIENT_PREFIX + client_id


@dataclass(frozen=True)
class AuthorizationDetail:
    """One RFC 9396 entry, in the shape this issuer accepts (decision B12):
    ``type`` is a permission resource, ``actions`` the actions it may take,
    and ``identifier`` the one record it may take them on."""

    type: str
    identifier: str | None = None
    actions: tuple[str, ...] | None = None

    def to_claim(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.type}
        if self.identifier is not None:
            out["identifier"] = self.identifier
        if self.actions is not None:
            out["actions"] = list(self.actions)
        return out

    def patterns(self) -> list[str]:
        """The grants this entry narrows a token to: ``type.*.action`` each."""
        if self.actions is None:
            return [f"{self.type}.*"]
        return [f"{self.type}.*.{action}" for action in self.actions]

    def within(self, other: AuthorizationDetail) -> bool:
        """Whether this entry asks for no more than ``other`` allows: the
        same ``type``, ``actions`` among ``other``'s (or ``other`` names
        none), and the same ``identifier`` (or ``other`` names none)."""
        if self.type != other.type:
            return False
        if other.actions is not None and (self.actions is None or not set(self.actions) <= set(other.actions)):
            return False
        return other.identifier is None or self.identifier == other.identifier


def parse_authorization_details(value: Any) -> tuple[AuthorizationDetail, ...]:
    """Validate ``authorization_details``. Anything outside the accepted
    shape raises ``ValueError``: a field this issuer can't enforce
    (``locations``, ``datatypes``, ``privileges``, ...) is refused, never
    passed along as if it were enforced."""
    if not isinstance(value, list) or not value:
        raise ValueError("authorization_details must be a non-empty array")
    if len(value) > _MAX_DETAILS:
        raise ValueError(f"at most {_MAX_DETAILS} authorization_details entries")
    details = []
    for entry in value:
        if not isinstance(entry, dict):
            raise ValueError("each authorization_details entry must be an object")
        extra = set(entry) - _DETAIL_KEYS
        if extra:
            raise ValueError(f"authorization_details field not supported: {sorted(extra)[0][:40]!r}")
        kind = entry.get("type")
        if not isinstance(kind, str) or not _NAME.fullmatch(kind):
            raise ValueError("authorization_details type must be a resource name, [a-z0-9_]+")
        identifier = entry.get("identifier")
        if identifier is not None and (
            not isinstance(identifier, str) or not identifier or len(identifier) > _MAX_IDENTIFIER
        ):
            raise ValueError("authorization_details identifier must be a non-empty string")
        actions = entry.get("actions")
        if actions is not None:
            if (
                not isinstance(actions, list)
                or not actions
                or not all(isinstance(a, str) and _NAME.fullmatch(a) for a in actions)
                or len(set(actions)) != len(actions)
            ):
                raise ValueError("authorization_details actions must be a non-empty array of action names")
            actions = tuple(actions)
        details.append(AuthorizationDetail(kind, identifier, actions))
    return tuple(details)


@dataclass(frozen=True)
class AccessTokenClaims:
    """Everything that goes into one access token."""

    iss: str
    sub: str
    aud: str
    iat: int
    exp: int
    jti: str
    client_id: str
    sid: str
    perms: list[str]
    scope: str | None = None
    org: str | None = None
    act: Mapping[str, str] | None = None
    authorization_details: tuple[AuthorizationDetail, ...] | None = None
    dev: bool = False
    nbf: int | None = None
    perms_ref: PermsRef | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "iss": self.iss,
            "sub": self.sub,
            "aud": self.aud,
            "iat": self.iat,
            "nbf": self.iat if self.nbf is None else self.nbf,
            "exp": self.exp,
            "jti": self.jti,
            "client_id": self.client_id,
            "sid": self.sid,
        }
        if self.scope:
            payload["scope"] = self.scope
        if self.org is not None:
            payload["org"] = self.org
        payload["perms"] = list(self.perms)
        payload["perms_v"] = PERMS_VERSION
        if self.perms_ref is not None:
            payload["perms_ref"] = self.perms_ref.to_claim()
        if self.act is not None:
            payload["act"] = dict(self.act)
        if self.authorization_details:
            payload["authorization_details"] = [d.to_claim() for d in self.authorization_details]
        if self.dev:
            payload["dev"] = True
        return payload
