"""The Firebase Auth preset.

Firebase ID tokens are RS256, issued by
``https://securetoken.google.com/<project-id>`` for audience
``<project-id>``, and signed by keys Google publishes as a JWKS. Beyond
the OIDC checks, Firebase requires a past ``auth_time`` and a ``sub`` of at
most 128 characters (the Firebase UID). Signup status, agreement versions
and the like live in custom claims; list the ones admission hooks need in
``upstream.session_claims``.
"""

from __future__ import annotations

from typing import Any

from . import UpstreamRejected
from .oidc import OidcUpstream

__all__ = ["FIREBASE_JWKS_URL", "FirebaseUpstream"]

FIREBASE_JWKS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"


class FirebaseUpstream(OidcUpstream):
    def __init__(self, project_id: str, **kwargs: Any) -> None:
        kwargs.setdefault("jwks_url", FIREBASE_JWKS_URL)
        super().__init__(
            f"https://securetoken.google.com/{project_id}", project_id, algorithms=("RS256",), **kwargs
        )

    def extra_checks(self, claims: dict[str, Any], now: int) -> None:
        auth_time = claims.get("auth_time")
        if not isinstance(auth_time, (int, float)) or auth_time > now + self.leeway:
            raise UpstreamRejected("Firebase ID token needs an auth_time in the past")
        if len(claims["sub"]) > 128:
            raise UpstreamRejected("Firebase ID token sub is too long")
