"""Config parsing fails closed, reloads keep the last good directory, and
dev mode is marked and contained."""

from __future__ import annotations

import copy
import time

import pytest
import yaml

from gatehouse_issuer import InvalidToken, TokenValidator
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.keys.localfile import KeyFileError
from gatehouse_issuer.server import ConfigError, build_issuer, create_app, load_config, parse_config
from gatehouse_issuer.server.audit import CallableSink

from .server_support import AGENT_AUD, EXCHANGE, ID_TOKEN, ISSUER, Harness, base_config


@pytest.fixture
def raw():
    return base_config(generate_es256(), generate_es256())


def parse(raw, tmp_path, dev=False):
    return parse_config(raw, base_dir=tmp_path, dev=dev)


def broken(raw, tmp_path, change, match, dev=False):
    raw = copy.deepcopy(raw)
    change(raw)
    with pytest.raises(ConfigError, match=match):
        parse(raw, tmp_path, dev=dev)


def test_the_base_config_parses_with_secure_defaults(raw, tmp_path):
    config = parse(raw, tmp_path)
    assert config.tokens.access_seconds == 300
    assert config.tokens.refresh_idle_seconds == 3600
    assert config.tokens.session_max_seconds == 30 * 86400
    assert config.tokens.refresh_grace_seconds == 5
    assert config.tokens.max_bytes == 8192
    assert config.audit_jsonl == "-"
    assert config.keys_file == tmp_path / ".gatehouse-issuer" / "keys.json"
    assert config.directory.member("alice").org == "acme"
    assert config.retain_seconds == 330


@pytest.mark.parametrize(
    "change,match",
    [
        (lambda r: r.pop("issuer"), "issuer"),
        (lambda r: r.__setitem__("issuer", "http://auth.example.com"), "https"),
        (lambda r: r.__setitem__("issuer", "https://auth.example.com/"), "trailing slash"),
        (lambda r: r.__setitem__("audiences", []), "audiences"),
        (lambda r: r.__setitem__("audiences", [ISSUER]), "its own tokens"),
        (lambda r: r.__setitem__("tokens", {"access_seconds": 86400}), "access_seconds"),
        (lambda r: r.__setitem__("tokens", {"refresh_grace_seconds": 120}), "grace"),
        (lambda r: r.__setitem__("tokens", {"acess_seconds": 300}), "unknown key 'acess_seconds'"),
        (lambda r: r.__setitem__("issuerr", "x"), "unknown key 'issuerr'"),
        (lambda r: r["agents"]["support-bot"].pop("ceiling"), "ceiling is required"),
        (lambda r: r["agents"]["support-bot"].__setitem__("ceilng", []), "unknown key 'ceilng'"),
        (lambda r: r["agents"]["support-bot"].__setitem__("audience", "https://nowhere"), "audience"),
        (lambda r: r["agents"]["support-bot"].__setitem__("resources", ["https://nowhere"]), "not one of the issuer's audiences"),
        (lambda r: r["agents"]["support-bot"].__setitem__("ceiling", ["order.own"]), "ceiling"),
        (lambda r: r["agents"]["support-bot"].__setitem__("needs_user_pin", ["order.own"]), "needs_user_pin"),
        (lambda r: r["agents"]["support-bot"].__setitem__("needs_user_pin", ["-order.*.cancel"]), "grants, not denials"),
        (lambda r: r["agents"]["support-bot"].__setitem__("needs_user_pin", "order.*.cancel"), "needs_user_pin must be a list"),
        (lambda r: r["agents"]["support-bot"]["jwk"].__setitem__("d", "AAAA"), "private key material"),
        (lambda r: r["agents"]["support-bot"].pop("jwk"), "exactly one of jwk"),
        (lambda r: r["agents"]["support-bot"].update(jwks_url="http://keys.example.com") or r["agents"]["support-bot"].pop("jwk"), "https"),
        (lambda r: r["clients"]["web"].__setitem__("audiences", ["https://nowhere"]), "not one of the issuer's audiences"),
        (lambda r: r["clients"]["web"].__setitem__("type", "confidential"), "public or service"),
        (lambda r: r["clients"]["web"].__setitem__("scopes", ["has space"]), "not a valid OAuth scope"),
        (lambda r: r["clients"].__setitem__("support-bot", {"type": "public", "audiences": [AGENT_AUD]}), "share the ID"),
        (lambda r: r["permission_sets"]["buyer-basic"].append("Order.own.read"), "permission_sets.buyer-basic"),
        (lambda r: r["groups"]["buyers"].append("ghost-set"), "no permission set named 'ghost-set'"),
        (lambda r: r["members"][0]["groups"].append("ghosts"), "no group named 'ghosts'"),
        (lambda r: r["members"].append(dict(r["members"][0])), "used twice"),
        (lambda r: r["members"].append({**r["members"][0], "id": "alice2"}), "mapped twice"),
        (lambda r: r["members"][0].__setitem__("id", "has space"), "not a valid ID"),
        (lambda r: r["members"][0].pop("sub_from_upstream"), "sub_from_upstream"),
        (lambda r: r.__setitem__("upstream", {"oidc": "https://idp", "firebase": "p"}), "exactly one"),
        (lambda r: r.__setitem__("upstream", {"oidc": "https://idp"}), "client_id is required"),
        (lambda r: r.__setitem__("upstream", {"oidc": "https://idp", "client_id": "x", "algorithms": ["HS256"]}), "isn't allowed"),
        (lambda r: r.__setitem__("upstream", {"dev": True}), "only runs with --dev"),
        (lambda r: r.__setitem__("admission", ["nowhere.module:hook"]), "can't load"),
        (lambda r: r.__setitem__("admission", ["no_colon"]), "module:function"),
        (lambda r: r.__setitem__("trusted_proxies", ["not-an-ip"]), "trusted_proxies"),
    ],
)
def test_mistakes_stop_the_load(raw, tmp_path, change, match):
    broken(raw, tmp_path, change, match)


def test_firebase_preset(raw, tmp_path):
    raw["upstream"] = {"firebase": "my-project", "session_claims": ["agreement_version"]}
    config = parse(raw, tmp_path)
    assert config.upstream.issuer == "https://securetoken.google.com/my-project"
    assert config.upstream.client_id == "my-project"
    assert config.upstream.algorithms == ("RS256",)


def test_admission_hooks_load_by_import_path(raw, tmp_path):
    raw["admission"] = ["tests.hooks_for_tests:agreement_v3"]
    config = parse(raw, tmp_path)
    assert config.admission[0].__name__ == "agreement_v3"


def test_yaml_errors_name_the_line(tmp_path):
    path = tmp_path / "issuer.yaml"
    path.write_text("issuer: x\n  bad: [indent\n")
    with pytest.raises(ConfigError, match="line"):
        load_config(path)


# --- reloads -----------------------------------------------------------------------------


def test_a_broken_edit_keeps_the_last_good_directory(tmp_path, capsys):
    h = Harness(tmp_path)
    assert h.sign_in().status_code == 200
    time.sleep(0.01)
    h.config_path.write_text("issuer: [this is not\n")
    assert h.sign_in().status_code == 200  # still the old, good directory
    assert h.events("config_reload_failed")
    assert "keeping the last good directory" in capsys.readouterr().err


def test_a_good_edit_applies_without_a_restart(tmp_path):
    h = Harness(tmp_path)
    assert h.sign_in(sub="fb-new").json()["error"] == "access_denied"
    h.edit_config(lambda raw: raw["members"].append({"id": "nina", "sub_from_upstream": "fb-new", "groups": ["buyers"]}))
    assert h.sign_in(sub="fb-new").status_code == 200


def test_edits_outside_the_directory_need_a_restart(tmp_path, capsys):
    h = Harness(tmp_path)
    h.edit_config(lambda raw: raw.__setitem__("tokens", {"access_seconds": 600}))
    assert h.sign_in().json()["expires_in"] == 300
    assert "restart to apply changes to tokens" in capsys.readouterr().err


# --- dev mode ---------------------------------------------------------------------------------


def dev_config(tmp_path, raw):
    raw = copy.deepcopy(raw)
    raw["issuer"] = "http://localhost:8001"
    raw["upstream"] = {"dev": True}
    raw["members"][0]["sub_from_upstream"] = "alice@dev"
    path = tmp_path / "dev.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def test_dev_mode_needs_the_flag(raw, tmp_path):
    path = dev_config(tmp_path, raw)
    with pytest.raises(ConfigError):
        load_config(path)  # the fake upstream only runs with --dev
    assert load_config(path, dev=True).dev


def test_dev_mode_generates_keys_and_marks_every_token(raw, tmp_path):
    from starlette.testclient import TestClient

    from gatehouse_issuer.server.upstream.dev import DevUpstream

    path = dev_config(tmp_path, raw)
    config = load_config(path, dev=True)
    assert not config.keys_file.exists()
    audit = []
    issuer = build_issuer(config, audit=CallableSink(audit.append))
    assert config.keys_file.exists()  # generated, because --dev
    http = TestClient(create_app(issuer))
    upstream = issuer.upstream
    assert isinstance(upstream, DevUpstream)
    body = http.post("/token", data={
        "grant_type": EXCHANGE, "subject_token": upstream.mint("alice@dev"), "subject_token_type": ID_TOKEN,
        "client_id": "web", "resource": AGENT_AUD,
    }).json()
    keys = StaticKeys(http.get("/.well-known/jwks.json").json())
    with pytest.raises(InvalidToken, match="dev-mode token refused"):
        TokenValidator("http://localhost:8001", AGENT_AUD, keys=keys, dev=False).verify(body["access_token"])
    assert TokenValidator("http://localhost:8001", AGENT_AUD, keys=keys, dev=True).verify(body["access_token"]).dev
    assert all(e.get("dev") is True for e in audit)


def test_dev_mode_keeps_its_keys_and_sessions_apart(raw, tmp_path):
    """What dev mode generated (its signing key, sessions the fake provider
    started) is never what a production run in the same folder uses."""
    path = dev_config(tmp_path, raw)
    dev = load_config(path, dev=True)
    assert dev.data_dir == tmp_path / ".gatehouse-issuer" / "dev"
    assert dev.keys_file.parent == dev.sqlite_path.parent == dev.upstream.key_file.parent == dev.data_dir
    build_issuer(dev, audit=CallableSink(lambda r: None))
    production = parse(raw, tmp_path)
    assert production.keys_file == tmp_path / ".gatehouse-issuer" / "keys.json"
    assert production.sqlite_path == tmp_path / ".gatehouse-issuer" / "issuer.db"
    with pytest.raises(KeyFileError, match="keys init"):
        build_issuer(production, audit=CallableSink(lambda r: None))


def test_outside_dev_mode_a_missing_key_file_refuses_to_start(raw, tmp_path):
    config = parse(raw, tmp_path)
    with pytest.raises(KeyFileError, match="keys init"):
        build_issuer(config, audit=CallableSink(lambda r: None))


def test_a_plain_http_issuer_needs_dev_mode(raw, tmp_path):
    raw["issuer"] = "http://issuer:8000"
    with pytest.raises(ConfigError, match="https"):
        parse(raw, tmp_path)
    assert parse(raw, tmp_path, dev=True).issuer == "http://issuer:8000"
