"""Any OpenID Connect provider: discovery, then ID-token checks per OIDC Core 3.1.3.7.

Checked on every ID token: the signature against the provider's JWKS, with
asymmetric algorithms only (no ``none``, no HMAC); ``iss`` exactly the
configured issuer; ``aud`` containing the configured client ID, and
``azp`` equal to it when there are several audiences; ``exp``, ``iat`` and
``nbf`` with leeway; and a non-empty ``sub``. An access token (``typ``
``at+jwt``) is refused, so one can't be passed off as an ID token.
"""

from __future__ import annotations

import base64
import binascii
import json
import threading
import time
from typing import Any, Callable

import jwt
from jwt import exceptions as jwt_errors

from ..._http import Fetch, check_fetch_url, to_thread
from ..._http import fetch as fetch_url
from ...jwks import JWKSCache, KeySource, KeyUnavailable, UnknownKey
from . import UpstreamIdentity, UpstreamRejected

__all__ = ["OidcUpstream"]

ASYMMETRIC = ("RS256", "ES256", "PS256")


def _header(token: str) -> dict[str, Any]:
    try:
        segment = token.split(".", 1)[0]
        header = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (ValueError, binascii.Error, IndexError):
        raise UpstreamRejected("malformed ID token") from None
    if not isinstance(header, dict):
        raise UpstreamRejected("malformed ID token")
    return header


class OidcUpstream:
    def __init__(
        self,
        issuer: str,
        client_id: str,
        *,
        algorithms: tuple[str, ...] = ASYMMETRIC,
        jwks_url: str | None = None,
        keys: KeySource | None = None,
        leeway: int = 30,
        clock: Callable[[], float] = time.time,
        fetch: Fetch | None = None,
    ) -> None:
        bad = set(algorithms) - set(ASYMMETRIC)
        if bad or not algorithms:
            raise ValueError(f"upstream algorithms must be asymmetric ({', '.join(ASYMMETRIC)})")
        self.issuer = issuer
        self.client_id = client_id
        self.algorithms = tuple(algorithms)
        self.leeway = leeway
        self._clock = clock
        self._fetch = fetch or fetch_url
        self._keys = keys
        self._jwks_url = jwks_url
        self._lock = threading.Lock()

    # --- discovery -----------------------------------------------------------------

    def _discover(self) -> KeySource:
        with self._lock:
            if self._keys is not None:
                return self._keys
            url = self._jwks_url
            if url is None:
                discovery = check_fetch_url(self.issuer.rstrip("/") + "/.well-known/openid-configuration")
                try:
                    document = json.loads(self._fetch(discovery, 5, 256 * 1024))
                except (OSError, ValueError) as exc:
                    raise UpstreamRejected(f"upstream discovery failed ({type(exc).__name__})") from None
                if not isinstance(document, dict) or document.get("issuer") != self.issuer:
                    raise UpstreamRejected("upstream discovery names a different issuer")
                url = document.get("jwks_uri")
                if not isinstance(url, str):
                    raise UpstreamRejected("upstream discovery has no jwks_uri")
            self._keys = JWKSCache(check_fetch_url(url), allowed_algs=self.algorithms, fetch=self._fetch)
            return self._keys

    # --- verification ----------------------------------------------------------------

    async def verify(self, id_token: str) -> UpstreamIdentity:
        if not isinstance(id_token, str) or not id_token or len(id_token) > 16 * 1024 or id_token.count(".") != 2:
            raise UpstreamRejected("malformed ID token")
        header = _header(id_token)
        alg = header.get("alg")
        if alg not in self.algorithms:
            raise UpstreamRejected("ID token algorithm not allowed")
        typ = header.get("typ")
        if isinstance(typ, str) and typ.lower() in ("at+jwt", "application/at+jwt"):
            raise UpstreamRejected("an access token is not an ID token")
        keys = self._keys or await to_thread(self._discover)
        try:
            key = await keys.aget(header.get("kid"))
        except UnknownKey:
            raise UpstreamRejected("ID token signed by an unknown key") from None
        except KeyUnavailable:
            raise UpstreamRejected("upstream keys unavailable") from None
        return self._check(id_token, key, alg)

    def _check(self, id_token: str, key: Any, alg: str) -> UpstreamIdentity:
        now = int(self._clock())
        try:
            claims = jwt.decode(
                id_token,
                key,
                algorithms=[alg],
                audience=self.client_id,
                issuer=self.issuer,
                leeway=self.leeway,
                options={"require": ["iss", "sub", "aud", "exp", "iat"], "verify_iat": False},
            )
        except jwt_errors.ExpiredSignatureError:
            raise UpstreamRejected("ID token expired") from None
        except jwt_errors.ImmatureSignatureError:
            raise UpstreamRejected("ID token not yet valid") from None
        except jwt_errors.InvalidAudienceError:
            raise UpstreamRejected("ID token is for another client") from None
        except jwt_errors.InvalidIssuerError:
            raise UpstreamRejected("ID token from another issuer") from None
        except jwt_errors.InvalidSignatureError:
            raise UpstreamRejected("ID token signature invalid") from None
        except jwt_errors.MissingRequiredClaimError as exc:
            raise UpstreamRejected(f"ID token has no {exc.claim}") from None
        except jwt_errors.PyJWTError:
            raise UpstreamRejected("malformed ID token") from None
        aud = claims["aud"]
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.client_id:
            raise UpstreamRejected("ID token has several audiences and azp isn't this client")
        if "azp" in claims and claims["azp"] != self.client_id:
            raise UpstreamRejected("ID token azp isn't this client")
        if not isinstance(claims["iat"], (int, float)) or claims["iat"] > now + self.leeway:
            raise UpstreamRejected("ID token issued in the future")
        sub = claims["sub"]
        if not isinstance(sub, str) or not sub or len(sub) > 255:
            raise UpstreamRejected("ID token sub is not a usable subject")
        self.extra_checks(claims, now)
        return UpstreamIdentity(issuer=self.issuer, subject=sub, claims=claims)

    def extra_checks(self, claims: dict[str, Any], now: int) -> None:
        """Provider-specific rules, for presets."""
