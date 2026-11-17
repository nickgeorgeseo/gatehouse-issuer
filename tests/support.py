"""Shared helpers for tests that need no running issuer: a minter that signs
tokens with a real key ring, a clock tests move by hand, and a JWT reader."""

from __future__ import annotations

import base64
import json
import time

from gatehouse_issuer import TokenValidator
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import KeyRing, b64url, sign_jwt

#: The issuer and audience the minter's tokens name by default.
ISS = "https://auth.example.com"
AUD = "https://mcp.example.com"


class Minter:
    """Signs arbitrary payloads with a real key ring, for validator tests."""

    def __init__(self, ring: KeyRing):
        self.ring = ring

    @property
    def keys(self):
        return StaticKeys(self.ring.jwks(int(time.time())))

    def validator(self, **kwargs) -> TokenValidator:
        """A validator for the minter's issuer and audience, with its keys."""
        return TokenValidator(ISS, AUD, keys=self.keys, **kwargs)

    def claims(self, **overrides):
        now = int(time.time())
        claims = {
            "iss": ISS,
            "sub": "alice",
            "aud": AUD,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "j-1",
            "client_id": "web",
            "sid": "s-1",
            "perms": ["order.own.read"],
            "perms_v": 1,
        }
        for key, value in overrides.items():
            if value is ...:
                claims.pop(key, None)
            else:
                claims[key] = value
        return claims

    def token(self, header=None, **overrides):
        return sign_jwt({"typ": "at+jwt", **(header or {})}, self.claims(**overrides), ring=self.ring, now=int(time.time()))

    def raw(self, header: dict, payload: dict, signature: bytes = b"\0" * 64) -> str:
        """A token with exactly this header, for headers sign_jwt won't write."""
        return ".".join(
            [
                b64url(json.dumps(header).encode()),
                b64url(json.dumps(payload).encode()),
                b64url(signature),
            ]
        )


class Clock:
    """A clock that stands still until a test moves it: clock.now += 30."""

    def __init__(self, now: float | None = None) -> None:
        self.now = time.time() if now is None else now

    def __call__(self) -> float:
        return self.now


def claims_of(token: str) -> dict:
    """A JWT's payload, unverified."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
