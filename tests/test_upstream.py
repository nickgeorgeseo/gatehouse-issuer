"""The OIDC upstream, the Firebase preset and discovery."""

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


# --- discovery's refusals ----------------------------------------------------------------------

LOGIN = "https://login.example.com"


def discovering(rsa_key, document=None, error=None, calls=None):
    """An OidcUpstream at LOGIN whose discovery answers ``document`` (or raises ``error``)."""

    def fetch(url, timeout, max_bytes):
        if calls is not None:
            calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            if error is not None:
                raise error
            return json.dumps(document).encode() if not isinstance(document, bytes) else document
        return json.dumps(rsa_jwks(rsa_key)).encode()

    return OidcUpstream(LOGIN, PROJECT, fetch=fetch)


@pytest.mark.parametrize("error,document,reason", [
    (OSError("unreachable"), None, "upstream discovery failed (OSError)"),
    (None, b"<html>not json</html>", "upstream discovery failed (JSONDecodeError)"),
    (None, ["not", "an", "object"], "upstream discovery names a different issuer"),
    (None, {"issuer": LOGIN}, "upstream discovery has no jwks_uri"),
    (None, {"issuer": LOGIN, "jwks_uri": 7}, "upstream discovery has no jwks_uri"),
])
def test_discovery_that_doesnt_check_out_refuses_the_token(rsa_key, error, document, reason):
    upstream = discovering(rsa_key, document, error)
    with pytest.raises(UpstreamRejected) as exc:
        verify(upstream, firebase_token(rsa_key, iss=LOGIN))
    assert exc.value.reason == reason


def test_a_configured_jwks_url_skips_discovery(rsa_key):
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        return json.dumps(rsa_jwks(rsa_key)).encode()

    upstream = OidcUpstream(LOGIN, PROJECT, jwks_url=LOGIN + "/keys", fetch=fetch)
    assert verify(upstream, firebase_token(rsa_key, iss=LOGIN)).subject == "uid-123"
    assert calls == [LOGIN + "/keys"], "no /.well-known/openid-configuration"


def test_discovery_runs_once(rsa_key):
    """Two sign-ins that both find no keys yet discover once: the second, under
    the lock, takes the keys the first found."""
    calls = []
    upstream = discovering(rsa_key, {"issuer": LOGIN, "jwks_uri": LOGIN + "/keys"}, calls=calls)
    first = upstream._discover()
    assert upstream._discover() is first
    assert calls == [LOGIN + "/.well-known/openid-configuration"]


def test_keys_that_cant_be_fetched_refuse_the_token(rsa_key):
    def fetch(url, timeout, max_bytes):
        raise OSError("down")

    upstream = OidcUpstream(LOGIN, PROJECT, jwks_url=LOGIN + "/keys", fetch=fetch)
    with pytest.raises(UpstreamRejected) as exc:
        verify(upstream, firebase_token(rsa_key, iss=LOGIN))
    assert exc.value.reason == "upstream keys unavailable"


# --- the ID token's own refusals ---------------------------------------------------------------


@pytest.fixture
def firebase_keys(rsa_key):
    return StaticKeys(rsa_jwks(rsa_key), allowed_algs=("RS256",))


@pytest.mark.parametrize("token", [
    "",
    "no-dots",
    "two.dots.too.many",
    "a." + "b" * (16 * 1024) + ".c",
    b64url(b"[1, 2]") + ".e30.sig",  # a header that's JSON but not an object
    "%%%.e30.sig",
])
def test_a_malformed_id_token_is_refused(firebase_keys, token):
    upstream = OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys)
    with pytest.raises(UpstreamRejected) as exc:
        verify(upstream, token)
    assert exc.value.reason == "malformed ID token"


def test_an_id_token_that_isnt_a_string_is_refused(firebase_keys):
    with pytest.raises(UpstreamRejected, match="malformed ID token"):
        verify(OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys), 12345)


def test_an_id_token_signed_by_another_key_with_the_same_kid_is_refused(firebase_keys):
    impostor = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(UpstreamRejected) as exc:
        verify(OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys), firebase_token(impostor))
    assert exc.value.reason == "ID token signature invalid"


def test_an_id_token_from_an_unknown_key_is_refused(rsa_key, firebase_keys):
    token = jwt.encode({"sub": "x"}, rsa_key, algorithm="RS256", headers={"kid": "someone-else"})
    with pytest.raises(UpstreamRejected) as exc:
        verify(OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys), token)
    assert exc.value.reason == "ID token signed by an unknown key"


@pytest.mark.parametrize("claims,reason", [
    ({"nbf": int(time.time()) + 600}, "ID token not yet valid"),
    ({"exp": ...}, "ID token has no exp"),
    ({"iat": ...}, "ID token has no iat"),
    ({"sub": ...}, "ID token has no sub"),
    ({"azp": "another-client"}, "ID token azp isn't this client"),
    ({"iat": int(time.time()) + 600}, "ID token issued in the future"),
    ({"sub": "x" * 256}, "ID token sub is not a usable subject"),
])
def test_oidc_id_token_refusals(rsa_key, firebase_keys, claims, reason):
    upstream = OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys)
    with pytest.raises(UpstreamRejected) as exc:
        verify(upstream, firebase_token(rsa_key, **claims))
    assert exc.value.reason == reason


def test_an_id_token_whose_payload_isnt_json_is_refused(rsa_key, firebase_keys):
    token = jwt.api_jws.encode(b"not json", rsa_key, algorithm="RS256", headers={"kid": "k1"})
    with pytest.raises(UpstreamRejected) as exc:
        verify(OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys), token)
    assert exc.value.reason == "malformed ID token"


def test_an_access_token_isnt_an_id_token(rsa_key, firebase_keys):
    token = jwt.encode({"sub": "x"}, rsa_key, algorithm="RS256", headers={"kid": "k1", "typ": "at+jwt"})
    with pytest.raises(UpstreamRejected) as exc:
        verify(OidcUpstream(FIREBASE_ISS, PROJECT, keys=firebase_keys), token)
    assert exc.value.reason == "an access token is not an ID token"
