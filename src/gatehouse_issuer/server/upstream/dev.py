"""A fake identity provider for development and tests. ``--dev`` only.

It signs ID tokens with a local key, and ``gatehouse-issuer dev id-token
<sub>`` prints one. The issuer then checks it exactly as it would a real
provider's (it's an :class:`OidcUpstream` with known keys), so the login
path under test is the real one. Its issuer is under the reserved
``.invalid`` domain, so its tokens can never be mistaken for a real
provider's.
"""

from __future__ import annotations

import secrets
import time
from pathlib import Path
from typing import Any, Mapping

from ...jwks import StaticKeys
from ...keys import KeyRing, sign_jwt
from ...keys.localfile import LocalFileKeyBackend
from .oidc import OidcUpstream

__all__ = ["DEV_UPSTREAM_CLIENT_ID", "DEV_UPSTREAM_ISSUER", "DevUpstream"]

DEV_UPSTREAM_ISSUER = "https://dev-upstream.invalid"
DEV_UPSTREAM_CLIENT_ID = "gatehouse-issuer-dev"


class DevUpstream(OidcUpstream):
    def __init__(self, key_file: str | Path, **kwargs: Any) -> None:
        path = Path(key_file)
        backend = LocalFileKeyBackend(path) if path.exists() else LocalFileKeyBackend.initialise(path)
        self._ring = KeyRing(backend, retain_seconds=3600, publish_lead_seconds=0)
        super().__init__(
            DEV_UPSTREAM_ISSUER, DEV_UPSTREAM_CLIENT_ID, algorithms=("ES256",),
            keys=StaticKeys(self._ring.jwks(int(time.time()))), **kwargs,
        )

    def mint(self, subject: str, claims: Mapping[str, Any] | None = None, *, ttl: int = 3600) -> str:
        """An ID token for ``subject``, as a real provider would issue it."""
        now = int(time.time())
        payload = {
            **(claims or {}),
            # The standard claims come last, so custom claims can't override them.
            "iss": DEV_UPSTREAM_ISSUER,
            "aud": DEV_UPSTREAM_CLIENT_ID,
            "sub": subject,
            "iat": now,
            "exp": now + ttl,
            "auth_time": now,
            "jti": secrets.token_urlsafe(8),
        }
        return sign_jwt({"typ": "JWT"}, payload, ring=self._ring, now=now)
