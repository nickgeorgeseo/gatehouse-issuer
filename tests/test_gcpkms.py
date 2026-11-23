"""Signing keys in Google Cloud KMS (B20), against a fake of its REST API:
real P-256 keys per key version, CRC32C both ways, and faults to inject.
The issuer runs on it end to end."""

from __future__ import annotations

import base64
import hashlib
import time

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from gatehouse_issuer.keys import KeyRing, jwk_thumbprint, public_jwk
from gatehouse_issuer.keys.gcpkms import API, GcpKmsKeyBackend, KmsError, crc32c
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.store import SqliteStore

from .server_support import API as API_AUD
from .server_support import Harness, base_config

KEY = "projects/demo/locations/europe-west1/keyRings/issuer/cryptoKeys/access-tokens"


class Reply:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeKms:
    def __init__(self, purpose="ASYMMETRIC_SIGN", algorithm="EC_SIGN_P256_SHA256", pending_polls=1):
        self.purpose, self.algorithm = purpose, algorithm
        self.versions: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self.faults: list = []          # statuses or exceptions for the next calls
        self.tamper: str | None = None  # "crc", "name", "wrong-key", "no-verify-flag", "bad-signature",
        #                                 "pem-crc", "pem-alg", "p384", "other-key", "generation-failed"
        self.pending_polls = pending_polls

    def request(self, method, url, json=None, timeout=None):
        assert url.startswith(API) and timeout
        path = url[len(API):]
        self.calls.append((method, path))
        if self.faults:
            fault = self.faults.pop(0)
            if isinstance(fault, Exception):
                raise fault
            if isinstance(fault, Reply):
                return fault
            return Reply(fault, {"error": {"message": "injected"}})
        if method == "GET" and path == KEY:
            return Reply(200, {"name": KEY, "purpose": self.purpose, "versionTemplate": {"algorithm": self.algorithm}})
        if method == "POST" and path == KEY + "/cryptoKeyVersions":
            name = f"{KEY}/cryptoKeyVersions/{len(self.versions) + 1}"
            self.versions[name] = {"key": ec.generate_private_key(ec.SECP256R1()), "state": "PENDING_GENERATION",
                                   "polls": self.pending_polls}
            if self.tamper == "other-key":
                name = name.replace("access-tokens", "other-key")
            if self.tamper == "generation-failed":
                return Reply(200, {"name": name, "state": "GENERATION_FAILED"})
            return Reply(200, {"name": name, "state": "PENDING_GENERATION"})
        base, _, verb = path.partition(":")
        version = self.versions.get(base.split("?")[0].removesuffix("/publicKey"))
        if version is None:
            return Reply(404, {"error": {"message": "not found"}})
        name = base.split("?")[0].removesuffix("/publicKey")
        if method == "GET" and path.endswith("/publicKey"):
            public = (ec.generate_private_key(ec.SECP384R1()) if self.tamper == "p384" else version["key"]).public_key()
            pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
            algorithm = "EC_SIGN_P384_SHA384" if self.tamper == "pem-alg" else "EC_SIGN_P256_SHA256"
            crc = crc32c(pem.encode()) ^ (1 if self.tamper == "pem-crc" else 0)
            return Reply(200, {"pem": pem, "algorithm": algorithm, "pemCrc32c": str(crc)})
        if method == "GET":
            if version["state"] == "PENDING_GENERATION":
                version["polls"] -= 1
                if version["polls"] < 0:
                    version["state"] = "ENABLED"
            return Reply(200, {"name": name, "state": version["state"]})
        if method == "POST" and verb == "asymmetricSign":
            if version["state"] != "ENABLED":
                return Reply(400, {"error": {"message": f"version is {version['state']}"}})
            digest = base64.b64decode(json["digest"]["sha256"])
            key = ec.generate_private_key(ec.SECP256R1()) if self.tamper == "wrong-key" else version["key"]
            der = key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
            return Reply(200, {
                "signature": "not base64!" if self.tamper == "bad-signature" else base64.b64encode(der).decode(),
                "signatureCrc32c": str(crc32c(der) ^ (1 if self.tamper == "crc" else 0)),
                "verifiedDigestCrc32c": self.tamper != "no-verify-flag" and int(json["digestCrc32c"]) == crc32c(digest),
                "name": name + ("0" if self.tamper == "name" else ""),
            })
        if method == "PATCH":
            version["state"] = json["state"]
            return Reply(200, {"name": name, "state": version["state"]})
        if method == "POST" and verb == "destroy":
            version["state"] = "DESTROY_SCHEDULED"
            return Reply(200, {"name": name, "state": version["state"]})
        return Reply(400, {"error": {"message": f"unexpected {method} {path}"}})


def backend(tmp_path, kms=None):
    kms = kms or FakeKms()
    store = SqliteStore(tmp_path / "s.db")
    return GcpKmsKeyBackend(KEY, records=store, session=kms, sleep=lambda s: None, cache_seconds=0), kms, store


# --- the backend ----------------------------------------------------------------------------------


def test_crc32c_matches_the_castagnoli_check_value():
    assert crc32c(b"123456789") == 0xE3069283


@pytest.mark.parametrize("purpose,algorithm", [("ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION"),
                                               ("ASYMMETRIC_SIGN", "RSA_SIGN_PKCS1_2048_SHA256"),
                                               ("ASYMMETRIC_SIGN", "EC_SIGN_SECP256K1_SHA256")])
def test_only_a_p256_signing_key_will_do(tmp_path, purpose, algorithm):
    with pytest.raises(KmsError, match="EC_SIGN_P256_SHA256"):
        backend(tmp_path, FakeKms(purpose=purpose, algorithm=algorithm))


def test_a_key_name_must_be_a_kms_key(tmp_path):
    with pytest.raises(KmsError, match="projects/P"):
        GcpKmsKeyBackend("projects/x/keyRings/y", records=SqliteStore(tmp_path / "s.db"), session=FakeKms())


def test_create_waits_for_the_version_and_records_it(tmp_path):
    b, kms, store = backend(tmp_path, FakeKms(pending_polls=2))
    now = int(time.time())
    record = b.create(now=now, activate_at=now + 300)
    version = kms.versions[f"{KEY}/cryptoKeyVersions/1"]
    assert version["state"] == "ENABLED"
    assert record.kid == jwk_thumbprint(public_jwk(version["key"].public_key())), "the kid is the KMS key's thumbprint"
    assert record.activate_at == now + 300 and record.alg == "ES256"
    assert store.key_records()[0]["version"] == f"{KEY}/cryptoKeyVersions/1", "the ring's timestamps live in the store"
    assert "d" not in record.public_jwk


def test_signatures_are_es256_and_verify(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    signature = b.sign(record.kid, b"header.payload")
    assert len(signature) == 64
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    kms.versions[f"{KEY}/cryptoKeyVersions/1"]["key"].public_key().verify(
        encode_dss_signature(r, s), b"header.payload", ec.ECDSA(hashes.SHA256()))
    sign_call = [c for c in kms.calls if c[1].endswith(":asymmetricSign")]
    assert len(sign_call) == 1


@pytest.mark.parametrize("tamper,why", [
    ("crc", "CRC32C"), ("name", "different key version"), ("wrong-key", "doesn't verify"),
    ("no-verify-flag", "didn't confirm the digest"),
])
def test_a_signature_that_doesnt_check_out_is_refused(tmp_path, tamper, why):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.tamper = tamper
    with pytest.raises(KmsError, match=why):
        b.sign(record.kid, b"data")


def test_one_transient_failure_is_retried(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.faults = [503]
    assert len(b.sign(record.kid, b"data")) == 64
    kms.faults = [ConnectionError("reset")]
    assert len(b.sign(record.kid, b"data")) == 64


def test_persistent_failures_and_refusals_raise(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.faults = [503, 503]
    with pytest.raises(KmsError, match="HTTP 503"):
        b.sign(record.kid, b"data")
    kms.faults = [403]
    with pytest.raises(KmsError, match="HTTP 403.*injected"):
        b.sign(record.kid, b"data")
    kms.faults = [ConnectionError("down"), ConnectionError("down")]
    with pytest.raises(KmsError, match="couldn't reach"):
        b.sign(record.kid, b"data")


def test_revoke_disables_the_version_and_remove_destroys_it(tmp_path):
    b, kms, store = backend(tmp_path)
    now = int(time.time())
    first = b.create(now=now - 1000, activate_at=now - 1000)
    second = b.create(now=now, activate_at=now)
    b.revoke(first.kid, now=now)
    assert kms.versions[f"{KEY}/cryptoKeyVersions/1"]["state"] == "DISABLED"
    assert [r.revoked_at for r in b.records()] == [now, None]
    with pytest.raises(KeyError, match="revoked"):
        b.sign(first.kid, b"data")
    b.remove(first.kid)
    assert kms.versions[f"{KEY}/cryptoKeyVersions/1"]["state"] == "DESTROY_SCHEDULED"
    assert [r["kid"] for r in store.key_records()] == [second.kid]


def test_the_ring_rotates_and_prunes_over_kms(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    b.create(now=now - 4000, activate_at=now - 4000)
    ring = KeyRing(b, retain_seconds=330, publish_lead_seconds=300)
    old = ring.signer(now).kid
    new = ring.rotate(now - 3000, immediate=True)
    assert ring.signer(now).kid == new.kid
    assert ring.prune(now) == [old], "the old key left the JWKS long ago"
    assert kms.versions[f"{KEY}/cryptoKeyVersions/1"]["state"] == "DESTROY_SCHEDULED"


# --- the issuer on KMS -------------------------------------------------------------------------------


@pytest.fixture
def kms_harness(tmp_path, monkeypatch):
    kms = FakeKms()

    def connect(cls, key_name, *, records, **kwargs):
        return cls(key_name, records=records, session=kms, sleep=lambda s: None)

    monkeypatch.setattr(GcpKmsKeyBackend, "connect", classmethod(connect))
    h = Harness(tmp_path, overrides={"keys": {"gcp_kms": KEY}})
    now = int(time.time())
    h.issuer.keys.backend.create(now=now - 60, activate_at=now - 60)
    return h, kms


def test_tokens_signed_in_kms_validate_against_the_jwks(kms_harness):
    h, kms = kms_harness
    body = h.sign_in(resource=API_AUD).json()
    token = h.validator(API_AUD).verify(body["access_token"])
    assert token.subject == "alice"
    jwks = h.http.get("/.well-known/jwks.json").json()
    assert [k["kid"] for k in jwks["keys"]] == [jwk_thumbprint(public_jwk(
        kms.versions[f"{KEY}/cryptoKeyVersions/1"]["key"].public_key()))]
    assert h.http.get("/healthz").json()["checks"]["signing_key"] == "ok"


def test_a_kms_outage_is_a_500_with_nothing_leaked(kms_harness):
    h, kms = kms_harness
    kms.faults = [503, 503]
    r = h.sign_in(resource=API_AUD)
    assert r.status_code == 500 and r.json() == {"error": "server_error", "error_description": "internal error"}


def test_keys_init_and_rotate_on_kms(tmp_path, monkeypatch, capsys):
    from gatehouse_issuer.server.cli import main

    kms = FakeKms()
    monkeypatch.setattr(GcpKmsKeyBackend, "connect", classmethod(
        lambda cls, key_name, *, records, **kw: cls(key_name, records=records, session=kms, sleep=lambda s: None)))
    h = Harness(tmp_path, overrides={"keys": {"gcp_kms": KEY}})
    path = str(h.config_path)
    assert main(["keys", "init", "--config", path]) == 0 and "in Cloud KMS" in capsys.readouterr().out
    assert main(["keys", "init", "--config", path]) == 1 and "already has versions" in capsys.readouterr().err
    assert main(["keys", "rotate", "--config", path]) == 0
    assert len(kms.versions) == 2


def test_connect_uses_application_default_credentials(tmp_path, monkeypatch):
    pytest.importorskip("google.auth")
    import google.auth
    import google.auth.transport.requests as transport

    seen = {}

    class Session:
        def __init__(self, credentials):
            seen["credentials"] = credentials

        def request(self, *args, **kwargs):
            return FakeKms().request(*args, **kwargs)

    monkeypatch.setattr(google.auth, "default", lambda scopes: (seen.setdefault("scopes", scopes) and "creds", "p"))
    monkeypatch.setattr(transport, "AuthorizedSession", Session)
    GcpKmsKeyBackend.connect(KEY, records=SqliteStore(tmp_path / "s.db"))
    assert seen == {"scopes": ["https://www.googleapis.com/auth/cloudkms"], "credentials": "creds"}


@pytest.mark.parametrize("keys,match", [
    ({"gcp_kms": "projects/x/keyRings/y"}, "projects/P/locations/L"),
    ({"gcp_kms": KEY, "file": "keys.json"}, "not both"),
])
def test_kms_config(tmp_path, keys, match):
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["keys"] = keys
    with pytest.raises(ConfigError, match=match):
        parse_config(raw, base_dir=tmp_path)


def test_the_fake_signs_a_prehashed_digest_as_kms_does():
    key = ec.generate_private_key(ec.SECP256R1())
    digest = hashlib.sha256(b"x").digest()
    der = key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    key.public_key().verify(der, b"x", ec.ECDSA(hashes.SHA256()))


# --- what else KMS can get wrong --------------------------------------------------------------------------------


def test_a_signature_that_isnt_base64_is_refused(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.tamper = "bad-signature"
    with pytest.raises(KmsError, match="no usable signature"):
        b.sign(record.kid, b"data")
    kms.tamper = None
    kms.faults = [Reply(200, {"name": f"{KEY}/cryptoKeyVersions/1", "verifiedDigestCrc32c": True})]
    with pytest.raises(KmsError, match="no usable signature"):
        b.sign(record.kid, b"data")


@pytest.mark.parametrize("tamper,why", [
    ("pem-crc", "public key from Cloud KMS failed its CRC32C check"),
    ("pem-alg", "isn't EC_SIGN_P256_SHA256"),
    ("p384", "isn't a P-256 key"),
])
def test_a_public_key_that_doesnt_check_out_is_refused(tmp_path, tamper, why):
    b, kms, store = backend(tmp_path)
    kms.tamper = tamper
    now = int(time.time())
    with pytest.raises(KmsError, match=why):
        b.create(now=now, activate_at=now)
    assert store.key_records() == [], "nothing is recorded for a key that didn't check out"


def test_a_refusal_whose_body_isnt_json_still_says_what_failed(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.faults = [Reply(403, ValueError("html"))]
    with pytest.raises(KmsError, match=r"Cloud KMS answered HTTP 403 for POST 1:asymmetricSign: $"):
        b.sign(record.kid, b"data")


def test_an_answer_that_isnt_json_is_refused(tmp_path):
    b, kms, _ = backend(tmp_path)
    now = int(time.time())
    record = b.create(now=now, activate_at=now)
    kms.faults = [Reply(200, ValueError("html"))]
    with pytest.raises(KmsError, match="isn't JSON"):
        b.sign(record.kid, b"data")


def test_a_new_version_under_another_key_is_refused(tmp_path):
    b, kms, store = backend(tmp_path)
    kms.tamper = "other-key"
    with pytest.raises(KmsError, match="under another key"):
        b.create(now=0, activate_at=0)
    assert store.key_records() == []


def test_a_new_version_that_fails_to_generate_is_refused(tmp_path):
    b, kms, _ = backend(tmp_path)
    kms.tamper = "generation-failed"
    with pytest.raises(KmsError, match="the new key version is GENERATION_FAILED, not ENABLED"):
        b.create(now=0, activate_at=0)


def test_creating_gives_up_after_a_minute_pending(tmp_path):
    ticks = iter(range(0, 10_000, 30))
    kms = FakeKms(pending_polls=1000)
    b = GcpKmsKeyBackend(KEY, records=SqliteStore(tmp_path / "s.db"), session=kms, sleep=lambda s: None,
                         cache_seconds=0, clock=lambda: next(ticks))
    with pytest.raises(KmsError, match="PENDING_GENERATION, not ENABLED"):
        b.create(now=0, activate_at=0)
    assert sum(1 for method, path in kms.calls if method == "GET" and path.endswith("/1")) <= 3


def test_a_key_another_replica_made_is_found_past_the_cache(tmp_path):
    """Records are cached; a kid that isn't there makes the backend look again before giving up."""
    kms = FakeKms()
    store = SqliteStore(tmp_path / "s.db")
    serving = GcpKmsKeyBackend(KEY, records=store, session=kms, sleep=lambda s: None, cache_seconds=3600)
    operator = GcpKmsKeyBackend(KEY, records=store, session=kms, sleep=lambda s: None, cache_seconds=0)
    assert serving.records() == []  # cached: no keys
    now = int(time.time())
    record = operator.create(now=now, activate_at=now)
    assert serving.records() == [], "still the cached answer"
    assert len(serving.sign(record.kid, b"data")) == 64, "the unknown kid sent it back to the store"
    with pytest.raises(KeyError):
        serving.sign("no-such-kid", b"data")
