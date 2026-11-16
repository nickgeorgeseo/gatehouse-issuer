"""Step 4: the OIDC upstream, the Firebase preset and discovery."""

from __future__ import annotations

import json
import time

import anyio
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import b64url
from gatehouse_issuer.server.upstream import UpstreamRejected
from gatehouse_issuer.server.upstream.firebase import FIREBASE_JWKS_URL, FirebaseUpstream
from gatehouse_issuer.server.upstream.oidc import OidcUpstream

PROJECT = "my-project"
FIREBASE_ISS = f"https://securetoken.google.com/{PROJECT}"


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def rsa_jwks(key, kid="k1"):
    numbers = key.public_key().public_numbers()
    n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    return {"keys": [{"kty": "RSA", "n": b64url(n), "e": b64url(e), "kid": kid, "alg": "RS256", "use": "sig"}]}


def firebase_token(key, **claims):
    now = int(time.time())
    payload = {"iss": FIREBASE_ISS, "aud": PROJECT, "sub": "uid-123", "iat": now, "exp": now + 3600,
               "auth_time": now - 10, "firebase": {"sign_in_provider": "password"}, "agreement_version": 3}
    payload.update(claims)
    payload = {k: v for k, v in payload.items() if v is not ...}
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": "k1"})


def verify(upstream, token):
    return anyio.run(upstream.verify, token)


def test_firebase_points_at_googles_keys():
    assert FirebaseUpstream(PROJECT)._jwks_url == FIREBASE_JWKS_URL


def test_firebase_accepts_a_good_token(rsa_key):
    upstream = FirebaseUpstream(PROJECT, keys=StaticKeys(rsa_jwks(rsa_key), allowed_algs=("RS256",)))
    identity = verify(upstream, firebase_token(rsa_key))
    assert identity.subject == "uid-123"
    assert identity.issuer == FIREBASE_ISS
    assert identity.claims["agreement_version"] == 3


@pytest.mark.parametrize(
    "claims,reason",
    [
        ({"auth_time": ...}, "auth_time"),
        ({"auth_time": int(time.time()) + 600}, "auth_time"),
        ({"sub": "x" * 129}, "too long"),
        ({"sub": ""}, "sub"),
        ({"aud": "other-project"}, "another client"),
        ({"iss": "https://securetoken.google.com/other"}, "another issuer"),
        ({"exp": int(time.time()) - 100}, "expired"),
    ],
)
def test_firebase_refusals(rsa_key, claims, reason):
    upstream = FirebaseUpstream(PROJECT, keys=StaticKeys(rsa_jwks(rsa_key), allowed_algs=("RS256",)))
    with pytest.raises(UpstreamRejected, match=reason):
        verify(upstream, firebase_token(rsa_key, **claims))


def test_firebase_refuses_es256(rsa_key):
    from gatehouse_issuer.keys import generate_es256

    token = jwt.encode({"sub": "x"}, generate_es256(), algorithm="ES256", headers={"kid": "k1"})
    upstream = FirebaseUpstream(PROJECT, keys=StaticKeys(rsa_jwks(rsa_key), allowed_algs=("RS256",)))
    with pytest.raises(UpstreamRejected, match="algorithm"):
        verify(upstream, token)


def test_hmac_and_none_are_never_upstream_algorithms():
    with pytest.raises(ValueError):
        OidcUpstream("https://idp", "c", algorithms=("HS256",))
    upstream = OidcUpstream("https://idp", "c", keys=StaticKeys({"keys": []}))
    none_token = b64url(json.dumps({"alg": "none"}).encode()) + "." + b64url(b"{}") + "."
    with pytest.raises(UpstreamRejected, match="algorithm"):
        verify(upstream, none_token)


def test_several_audiences_need_azp(rsa_key):
    keys = StaticKeys(rsa_jwks(rsa_key), allowed_algs=("RS256",))
    upstream = OidcUpstream(FIREBASE_ISS, PROJECT, keys=keys)
    with pytest.raises(UpstreamRejected, match="azp"):
        verify(upstream, firebase_token(rsa_key, aud=[PROJECT, "other"]))
    assert verify(upstream, firebase_token(rsa_key, aud=[PROJECT, "other"], azp=PROJECT))


def test_discovery(rsa_key):
    issuer = "https://login.example.com"
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            return json.dumps({"issuer": issuer, "jwks_uri": "https://login.example.com/keys"}).encode()
        return json.dumps(rsa_jwks(rsa_key)).encode()

    upstream = OidcUpstream(issuer, PROJECT, fetch=fetch)
    token = firebase_token(rsa_key, iss=issuer, auth_time=...)
    assert verify(upstream, token).subject == "uid-123"
    assert calls == ["https://login.example.com/.well-known/openid-configuration", "https://login.example.com/keys"]


def test_discovery_must_name_the_same_issuer(rsa_key):
    def fetch(url, timeout, max_bytes):
        return json.dumps({"issuer": "https://evil.example.com", "jwks_uri": "https://evil.example.com/keys"}).encode()

    upstream = OidcUpstream("https://login.example.com", PROJECT, fetch=fetch)
    with pytest.raises(UpstreamRejected, match="different issuer"):
        verify(upstream, firebase_token(rsa_key, iss="https://login.example.com"))
