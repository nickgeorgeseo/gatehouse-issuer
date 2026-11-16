import base64
import json
import time

import pytest

from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import KeyRing, b64url, sign_jwt
from gatehouse_issuer.keys.localfile import LocalFileKeyBackend

ISSUER = "https://auth.example.com"
MCP = "https://mcp.example.com"


class Minter:
    """Signs arbitrary payloads with a real key ring, for validator tests."""

    def __init__(self, ring: KeyRing):
        self.ring = ring

    @property
    def keys(self):
        return StaticKeys(self.ring.jwks(int(time.time())))

    def claims(self, **overrides):
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "sub": "alice",
            "aud": MCP,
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


@pytest.fixture
def minter(tmp_path):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=int(time.time()) - 10)
    return Minter(KeyRing(backend, retain_seconds=330, publish_lead_seconds=300))


def b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
