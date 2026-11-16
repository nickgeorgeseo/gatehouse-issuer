"""Step 2: ES256 keys with a kid each, rotation with overlap, the local key
file, and the validator-side JWKS cache."""

import http.server
import json
import os
import stat
import threading

import jwt
import pytest

from gatehouse_issuer.jwks import JWKSCache, KeyUnavailable, StaticKeys, UnknownKey, check_fetch_url, parse_jwks
from gatehouse_issuer.keys import KeyRing, NoSigningKey, generate_es256, jwk_thumbprint, public_jwk, sign_jwt
from gatehouse_issuer.keys.localfile import KeyFileError, LocalFileKeyBackend

T0 = 1_800_000_000
LEAD = 300     # one JWKS cache period
RETAIN = 330   # access-token lifetime plus leeway


@pytest.fixture
def ring(tmp_path):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)
    return KeyRing(backend, retain_seconds=RETAIN, publish_lead_seconds=LEAD)


def published_kids(ring, now):
    return [k["kid"] for k in ring.jwks(now)["keys"]]


# --- the key file -------------------------------------------------------------------


def test_initialise_makes_a_private_file_with_one_signing_key(tmp_path):
    path = tmp_path / "keys.json"
    backend = LocalFileKeyBackend.initialise(path, now=T0)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    (record,) = backend.records()
    assert record.kid == jwk_thumbprint(record.public_jwk)
    assert record.alg == "ES256"
    ring = KeyRing(backend, retain_seconds=RETAIN, publish_lead_seconds=LEAD)
    assert ring.signer(T0).kid == record.kid
    entry = ring.jwks(T0)["keys"][0]
    assert entry == {**record.public_jwk, "kid": record.kid, "alg": "ES256", "use": "sig"}
    assert "d" not in entry


def test_initialise_refuses_to_overwrite(tmp_path):
    LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)
    with pytest.raises(KeyFileError):
        LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_key_file_others_can_read_is_refused(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    path.chmod(0o644)
    with pytest.raises(KeyFileError, match="readable by others"):
        LocalFileKeyBackend(path)


def test_a_missing_or_malformed_file_is_refused(tmp_path):
    with pytest.raises(KeyFileError, match="keys init"):
        LocalFileKeyBackend(tmp_path / "nope.json")
    bad = tmp_path / "bad.json"
    bad.write_text('{"format": 1, "keys": [{"kid": "x"}]}')
    bad.chmod(0o600)
    with pytest.raises(KeyFileError, match="malformed"):
        LocalFileKeyBackend(bad)


def test_a_kid_that_doesnt_match_its_key_is_refused(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    document = json.loads(path.read_text())
    document["keys"][0]["kid"] = "forged"
    path.write_text(json.dumps(document))
    with pytest.raises(KeyFileError):
        LocalFileKeyBackend(path)


def test_the_server_sees_a_rotation_made_by_another_process(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    server = LocalFileKeyBackend(path, check_interval=0)
    cli = KeyRing(LocalFileKeyBackend(path), retain_seconds=RETAIN, publish_lead_seconds=LEAD)
    new = cli.rotate(T0 + 10)
    assert new.kid in {r.kid for r in server.records()}


def test_a_broken_rewrite_keeps_the_last_good_keys(tmp_path, capsys):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    server = LocalFileKeyBackend(path, check_interval=0)
    before = server.records()
    path.write_text("{ not json")
    assert server.records() == before
    assert "keeping the last good keys" in capsys.readouterr().err


# --- rotation --------------------------------------------------------------------------


def test_scheduled_rotation_overlaps_keys(ring):
    old = ring.signer(T0)
    new = ring.rotate(T0 + 100)
    # Published at once, signing only after one cache period.
    assert published_kids(ring, T0 + 100) == [old.kid, new.kid]
    assert ring.signer(T0 + 100 + LEAD - 1).kid == old.kid
    assert ring.signer(T0 + 100 + LEAD).kid == new.kid
    # The old key stays until the last token it signed has expired...
    swap = T0 + 100 + LEAD
    assert published_kids(ring, swap + RETAIN - 1) == [old.kid, new.kid]
    # ...then leaves the JWKS, and only then can be pruned.
    assert published_kids(ring, swap + RETAIN) == [new.kid]
    assert ring.prune(swap + RETAIN - 1) == []
    assert ring.prune(swap + RETAIN) == [old.kid]
    assert [r.kid for r in ring.backend.records()] == [new.kid]


def test_only_one_rotation_can_be_pending(ring):
    ring.rotate(T0 + 1)
    with pytest.raises(RuntimeError, match="already pending"):
        ring.rotate(T0 + 2)


def test_the_states_read_off_the_clock(ring):
    old = ring.signer(T0)
    new = ring.rotate(T0)
    states = {s.kid: s.state for s in ring.status(T0)}
    assert states == {old.kid: "signing", new.kid: "next"}
    states = {s.kid: s.state for s in ring.status(T0 + LEAD)}
    assert states == {old.kid: "retiring", new.kid: "signing"}
    states = {s.kid: s.state for s in ring.status(T0 + LEAD + RETAIN)}
    assert states == {old.kid: "gone", new.kid: "signing"}


def test_emergency_rotation_signs_at_once_and_revocation_pulls_the_key(ring):
    compromised = ring.signer(T0)
    replacement = ring.rotate(T0 + 5, immediate=True)
    assert ring.signer(T0 + 5).kid == replacement.kid
    ring.revoke(compromised.kid, T0 + 6)
    assert published_kids(ring, T0 + 6) == [replacement.kid]


def test_revoking_the_signer_never_falls_back_to_an_older_key(ring):
    old = ring.signer(T0)
    current = ring.rotate(T0, immediate=True)
    ring.revoke(current.kid, T0 + 1)
    with pytest.raises(NoSigningKey, match="revoked"):
        ring.signer(T0 + 1)
    # The older key is still published (its tokens are live) but never signs again.
    assert old.kid in published_kids(ring, T0 + 1)
    # Pruning the revoked signer would resurrect the old one, so it's kept.
    ring.prune(T0 + 10_000)
    with pytest.raises(NoSigningKey):
        ring.signer(T0 + 10_000)
    fresh = ring.rotate(T0 + 10_001, immediate=True)
    assert ring.signer(T0 + 10_001).kid == fresh.kid


def test_rotations_in_the_same_second_are_ordered(ring):
    ring.rotate(T0 + 50, immediate=True)
    third = ring.rotate(T0 + 50, immediate=True)
    assert ring.signer(T0 + 50).kid == third.kid
    assert {s.state for s in ring.status(T0 + 50)} == {"retiring", "signing"}


# --- signing ------------------------------------------------------------------------------


def test_signed_tokens_verify_with_the_published_key(ring):
    token = sign_jwt({"typ": "at+jwt", "alg": "none", "kid": "evil"}, {"sub": "alice"}, ring=ring, now=T0)
    header = jwt.get_unverified_header(token)
    assert header == {"typ": "at+jwt", "alg": "ES256", "kid": ring.signer(T0).kid}
    keys = StaticKeys(ring.jwks(T0))
    claims = jwt.decode(token, keys.get(header["kid"]), algorithms=["ES256"])
    assert claims == {"sub": "alice"}


# --- the JWKS cache (validator side) -------------------------------------------------------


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


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def kid_of(key):
    return jwk_thumbprint(public_jwk(key))


def test_a_fresh_cache_answers_without_a_request():
    a = generate_es256()
    issuer, clock = FakeIssuer(a), Clock()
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
    issuer, clock = FakeIssuer(a), Clock()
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
    issuer, clock = FakeIssuer(a), Clock()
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
    import anyio

    a = generate_es256()
    cache = JWKSCache("https://auth.example.com/jwks", fetch=FakeIssuer(a))
    assert anyio.run(_aget, cache, kid_of(a))
