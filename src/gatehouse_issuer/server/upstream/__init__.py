"""Upstream identity: who the user is, as an OpenID Connect provider says.

The issuer isn't an identity provider (no passwords, no MFA). It accepts an
upstream ID token at ``/token`` (RFC 8693, subject token type
``urn:ietf:params:oauth:token-type:id_token``), checks it here, and maps its
``sub`` to a member.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol, runtime_checkable

__all__ = ["Upstream", "UpstreamIdentity", "UpstreamRejected"]


class UpstreamRejected(Exception):
    """The ID token was refused. ``reason`` is specific and never echoes the token."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class UpstreamIdentity:
    issuer: str
    subject: str
    claims: Mapping[str, Any]


@runtime_checkable
class Upstream(Protocol):
    issuer: str

    async def verify(self, id_token: str) -> UpstreamIdentity: ...
