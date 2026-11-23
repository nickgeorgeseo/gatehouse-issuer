"""ES256 keys with a kid each, rotation with overlap, the local key file,
and signing."""

import json
import os
import stat

import jwt
import pytest

from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import KeyRing, NoSigningKey, jwk_thumbprint, sign_jwt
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


# --- the ring's edges ------------------------------------------------------------------------------------


@pytest.mark.parametrize("retain,lead", [(0, 300), (-1, 300), (330, -1)])
def test_a_ring_needs_a_positive_retention_and_a_lead_that_isnt_negative(tmp_path, retain, lead):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)
    with pytest.raises(ValueError, match="retain_seconds must be positive"):
        KeyRing(backend, retain_seconds=retain, publish_lead_seconds=lead)
    assert KeyRing(backend, retain_seconds=1, publish_lead_seconds=0).signer(T0)


def test_before_the_first_key_activates_there_is_nothing_to_sign_with(ring):
    with pytest.raises(NoSigningKey, match="no key has activated yet"):
        ring.signer(T0 - 1)
    assert [s.state for s in ring.status(T0 - 1)] == ["next"]
    with pytest.raises(NoSigningKey):
        sign_jwt({}, {"sub": "alice"}, ring=ring, now=T0 - 1)


def test_revoking_an_unknown_kid_is_a_key_error(ring):
    with pytest.raises(KeyError):
        ring.revoke("no-such-kid", T0)
    with pytest.raises(KeyError):
        ring.backend.revoke("no-such-kid", now=T0)


def test_the_rfc_7638_thumbprint_example():
    """RFC 7638 §3.1, for an RSA key."""
    jwk = {
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3"
             "oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdA"
             "ZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-"
             "kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    }
    assert jwk_thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_an_ec_thumbprint_uses_only_the_required_members(tmp_path):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)
    jwk = dict(backend.records()[0].public_jwk)
    assert jwk_thumbprint({**jwk, "kid": "x", "use": "sig", "alg": "ES256"}) == jwk_thumbprint(jwk)


def test_no_thumbprint_for_another_key_type():
    with pytest.raises(ValueError, match="no thumbprint rule for kty 'oct'"):
        jwk_thumbprint({"kty": "oct", "k": "c2VjcmV0"})


# --- the key file's edges -------------------------------------------------------------------------------------


def test_signing_with_an_unknown_kid_is_refused(tmp_path):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=T0)
    with pytest.raises(KeyError, match="no private key for kid nope"):
        backend.sign("nope", b"data")


def test_initialise_makes_the_folder(tmp_path):
    path = tmp_path / "data" / "dev" / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    assert path.exists()


@pytest.mark.parametrize("document", [
    {"format": 2, "keys": []},
    {"keys": []},
    {"format": 1, "keys": {}},
    ["format", 1],
])
def test_a_file_that_isnt_a_key_file_is_refused(tmp_path, document):
    path = tmp_path / "keys.json"
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    with pytest.raises(KeyFileError, match="is not a gatehouse-issuer key file"):
        LocalFileKeyBackend(path)


def test_a_file_that_isnt_json_is_refused(tmp_path):
    path = tmp_path / "keys.json"
    path.write_text("{ not json")
    path.chmod(0o600)
    with pytest.raises(KeyFileError, match=r"is not a readable key file \(JSONDecodeError\)"):
        LocalFileKeyBackend(path)


def test_the_same_key_twice_is_refused(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    document = json.loads(path.read_text())
    document["keys"].append(dict(document["keys"][0]))
    path.write_text(json.dumps(document))
    with pytest.raises(KeyFileError, match="duplicate kid"):
        LocalFileKeyBackend(path)


def test_a_key_with_the_wrong_alg_is_refused(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    document = json.loads(path.read_text())
    document["keys"][0]["alg"] = "HS256"
    path.write_text(json.dumps(document))
    with pytest.raises(KeyFileError, match="malformed"):
        LocalFileKeyBackend(path)


def test_a_key_file_that_disappears_keeps_the_last_good_keys(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    server = LocalFileKeyBackend(path, check_interval=0)
    before = server.records()
    path.unlink()
    assert server.records() == before
    assert len(server.sign(before[0].kid, b"data")) == 64


def test_reloads_are_checked_at_most_every_interval(tmp_path):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    server = LocalFileKeyBackend(path, check_interval=3600)
    server.records()  # the first check
    KeyRing(LocalFileKeyBackend(path), retain_seconds=RETAIN, publish_lead_seconds=LEAD).rotate(T0 + 10)
    assert len(server.records()) == 1, "not re-read inside the interval"


def test_a_failed_write_leaves_the_file_and_no_temporary(tmp_path, monkeypatch):
    path = tmp_path / "keys.json"
    LocalFileKeyBackend.initialise(path, now=T0)
    before = path.read_bytes()
    backend = LocalFileKeyBackend(path)

    def full(src, dst):
        raise OSError("no space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError, match="no space"):
        backend.create(now=T0, activate_at=T0 + LEAD)
    assert path.read_bytes() == before
    assert [p.name for p in tmp_path.iterdir()] == ["keys.json"], "the temporary file was removed"
    assert len(backend.records()) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_every_rewrite_keeps_the_file_private(tmp_path):
    path = tmp_path / "keys.json"
    ring = KeyRing(LocalFileKeyBackend.initialise(path, now=T0), retain_seconds=RETAIN, publish_lead_seconds=LEAD)
    ring.rotate(T0 + 1)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_failed_cleanup_doesnt_hide_why_the_write_failed(tmp_path, monkeypatch):
    path = tmp_path / "keys.json"
    backend = LocalFileKeyBackend.initialise(path, now=T0)

    def refuse(*args):
        raise OSError("read-only file system")

    monkeypatch.setattr(os, "replace", lambda src, dst: refuse() if dst == path else None)
    monkeypatch.setattr(os, "unlink", refuse)
    with pytest.raises(OSError, match="read-only file system"):
        backend.revoke(backend.records()[0].kid, now=T0)
    assert backend.records()[0].revoked_at is None
