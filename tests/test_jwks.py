"""The validator side's keys: the JWKS cache, its fetcher and the URLs it
will fetch, and which published keys it trusts."""

import http.server
import json
import threading

import anyio
import pytest

from gatehouse_issuer.jwks import JWKSCache, KeyUnavailable, StaticKeys, UnknownKey, check_fetch_url, parse_jwks
from gatehouse_issuer.keys import generate_es256, jwk_thumbprint, public_jwk

from .support import Clock


# --- the cache -----------------------------------------------------------------------------


def _jwks(*keys):
    return {"keys": [{**public_jwk(k), "kid": jwk_thumbprint(public_jwk(k)), "alg": "ES256", "use": "sig"} for k in keys]}


class FakeIssuer:
    def __init__(self, *keys):
        self.document = _jwks(*keys)
        self.calls = 0
        self.down = False

    def __call__(self, url, timeout, max_bytes):
        self.calls += 1
        if self.down:
            raise OSError("connection refused")
        return json.dumps(self.document).encode()


def kid_of(key):
    return jwk_thumbprint(public_jwk(key))


def test_a_fresh_cache_answers_without_a_request():
    a = generate_es256()
    issuer, clock = FakeIssuer(a), Clock(1000.0)
    cache = JWKSCache("https://auth.example.com/.well-known/jwks.json", fetch=issuer, clock=clock)
    cache.get(kid_of(a))
    clock.now += 299
    cache.get(kid_of(a))
    assert issuer.calls == 1
    clock.now += 1
    cache.get(kid_of(a))
    assert issuer.calls == 2


def test_an_unknown_kid_refetches_at_most_once_per_interval():
    a, b = generate_es256(), generate_es256()
    issuer, clock = FakeIssuer(a), Clock(1000.0)
    cache = JWKSCache("https://auth.example.com/jwks", fetch=issuer, clock=clock)
    cache.get(kid_of(a))
    for _ in range(50):
        with pytest.raises(UnknownKey):
            cache.get("made-up")
    assert issuer.calls == 1  # the first fetch was under 30 s ago
    clock.now += 30
    issuer.document = _jwks(a, b)
    assert cache.get(kid_of(b))
    assert issuer.calls == 2


def test_cached_keys_outlive_an_issuer_outage_up_to_max_stale():
    a = generate_es256()
    issuer, clock = FakeIssuer(a), Clock(1000.0)
    cache = JWKSCache("https://auth.example.com/jwks", fetch=issuer, clock=clock, max_stale=3600)
    cache.get(kid_of(a))
    issuer.down = True
    clock.now += 3599
    assert cache.get(kid_of(a))
    clock.now += 1
    with pytest.raises(KeyUnavailable):
        cache.get(kid_of(a))


def test_no_keys_at_all_is_unavailable_not_unknown():
    issuer = FakeIssuer()
    issuer.down = True
    with pytest.raises(KeyUnavailable):
        JWKSCache("https://auth.example.com/jwks", fetch=issuer).get("x")


def test_key_urls_must_be_https_except_on_loopback():
    assert check_fetch_url("https://auth.example.com/jwks")
    assert check_fetch_url("http://localhost:8000/jwks")
    assert check_fetch_url("http://127.0.0.1:8000/jwks")
    assert check_fetch_url("http://[::1]:8000/jwks")
    for bad in ("http://auth.example.com/jwks", "file:///etc/passwd", "ftp://x/y", "https:///nohost"):
        with pytest.raises(ValueError):
            check_fetch_url(bad)


def test_parse_jwks_leaves_out_keys_it_cant_trust():
    good, dup, other = generate_es256(), generate_es256(), generate_es256()
    private = {**public_jwk(other), "kid": "private", "d": "AAAA"}
    document = {
        "keys": [
            {**public_jwk(good), "kid": "good"},
            {**public_jwk(good)},                                   # no kid
            private,                                                # private material
            {**public_jwk(dup), "kid": "twice"},
            {**public_jwk(other), "kid": "twice"},                  # duplicate kid
            {**public_jwk(other), "kid": "enc", "use": "enc"},      # not for signing
            {**public_jwk(other), "kid": "rs", "alg": "RS256"},     # wrong algorithm
            {"kty": "oct", "k": "c2VjcmV0", "kid": "hmac"},         # a shared secret
            "garbage",
        ]
    }
    assert set(parse_jwks(document, ["ES256"])) == {"good"}
    with pytest.raises(ValueError):
        parse_jwks({"nope": []}, ["ES256"])


def test_static_keys_and_kidless_lookup():
    a, b = generate_es256(), generate_es256()
    assert StaticKeys(_jwks(a)).get(None)
    with pytest.raises(UnknownKey):
        StaticKeys(_jwks(a, b)).get(None)


# --- the real fetcher, against a local HTTP server -----------------------------------------


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: dict = {}

    def do_GET(self):
        status, headers, body = self.routes[self.path]
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", _Handler.routes
    server.shutdown()


def test_the_real_fetcher_reads_refuses_redirects_and_caps_size(local_server):
    base, routes = local_server
    key = generate_es256()
    routes["/jwks"] = (200, {"Content-Type": "application/json"}, json.dumps(_jwks(key)).encode())
    routes["/moved"] = (302, {"Location": base + "/jwks"}, b"")
    routes["/huge"] = (200, {}, b"x" * 70_000)
    assert JWKSCache(base + "/jwks").get(kid_of(key))
    with pytest.raises(KeyUnavailable):
        JWKSCache(base + "/moved").get(kid_of(key))
    with pytest.raises(KeyUnavailable):
        JWKSCache(base + "/huge").get(kid_of(key))


async def _aget(cache, kid):
    return await cache.aget(kid)


def test_async_lookup():
    a = generate_es256()
    cache = JWKSCache("https://auth.example.com/jwks", fetch=FakeIssuer(a))
    assert anyio.run(_aget, cache, kid_of(a))
