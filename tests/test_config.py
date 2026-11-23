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


# --- more mistakes, each named where it is ------------------------------------------------------------------


@pytest.mark.parametrize(
    "change,match",
    [
        (lambda r: r.__setitem__("tokens", {"agent_seconds": 20}), "tokens.agent_seconds must be between 30 and"),
        (lambda r: r.__setitem__("tokens", {"agent_seconds": 600}), "tokens.agent_seconds must be between 30 and"),
        (lambda r: r.__setitem__("tokens", {"refresh_idle_seconds": 30}), "tokens.refresh_idle_seconds"),
        (lambda r: r.__setitem__("tokens", {"refresh_idle_seconds": 7200, "session_max_seconds": 3600}),
         "at most session_max_seconds"),
        (lambda r: r.__setitem__("tokens", {"leeway_seconds": 301}), "tokens.leeway_seconds"),
        (lambda r: r.__setitem__("tokens", {"leeway_seconds": -1}), "tokens.leeway_seconds"),
        (lambda r: r.__setitem__("tokens", {"max_bytes": 512}), "tokens.max_bytes"),
        (lambda r: r.__setitem__("tokens", {"max_bytes": 32768}), "tokens.max_bytes"),
        (lambda r: r.__setitem__("tokens", {"access_seconds": "300"}), "tokens.access_seconds must be a whole number"),
        (lambda r: r.__setitem__("tokens", {"access_seconds": 300.0}), "tokens.access_seconds must be a whole number"),
        (lambda r: r.__setitem__("tokens", {"access_seconds": True}), "tokens.access_seconds must be a whole number"),
        (lambda r: r.__setitem__("tokens", ["access_seconds"]), "tokens must be a mapping"),
        (lambda r: r.__setitem__("upstream", {"dev": "yes"}), "upstream.dev must be true"),
        (lambda r: r.__setitem__("upstream", {"firebase": ""}), "upstream.firebase must be the Firebase project ID"),
        (lambda r: r.__setitem__("upstream", {"firebase": 42}), "upstream.firebase must be the Firebase project ID"),
        (lambda r: r.__setitem__("upstream", {"oidc": "http://idp.example.com", "client_id": "x"}),
         "upstream.oidc must be the identity provider's https issuer URL"),
        (lambda r: r.__setitem__("upstream", {"oidc": "https://idp.example.com", "client_id": "x",
                                              "login": {"client_id": 5, "client_secret_file": "s"}}),
         "upstream.login.client_id must be the issuer's client ID"),
        (lambda r: r.__setitem__("upstream", {"oidc": "https://idp.example.com", "client_id": "x",
                                              "login": {"private_key_file": ""}}),
         "upstream.login.private_key_file must be a path"),
        (lambda r: r.__setitem__("upstream", None), "upstream: give exactly one of oidc, firebase or dev"),
        (lambda r: r.__setitem__("admission", ["os:sep"]), "admission: 'os:sep' isn't callable"),
        (lambda r: r.__setitem__("admission", ["os:no_such_thing"]), r"can't load 'os:no_such_thing' \(AttributeError\)"),
        (lambda r: r.__setitem__("admission", "tests.hooks_for_tests:agreement_v3"), "admission must be a list"),
        (lambda r: r.__setitem__("keys", {"file": 5}), "paths must be strings"),
        (lambda r: r.__setitem__("keys", {"file": ""}), "paths must be strings"),
        (lambda r: r.__setitem__("keys", {"jwks_cache_seconds": 30}), "keys.jwks_cache_seconds must be between 60"),
        (lambda r: r.__setitem__("keys", {"jwks_cache_seconds": 7200}), "keys.jwks_cache_seconds must be between 60"),
        (lambda r: r.__setitem__("keys", {"jwks_url": "x"}), "keys: unknown key 'jwks_url'"),
        (lambda r: r.__setitem__("store", {"postgres": ""}), "store.postgres must be a Postgres connection string"),
        (lambda r: r.__setitem__("store", {"postgres": "postgresql://u:hunter2@db/x"}), "keep the password out"),
        (lambda r: r.__setitem__("store", {"postgres": "postgresql://u@db/x", "sqlite": "x.db"}), "not both"),
        (lambda r: r.__setitem__("store", {"schema": "issuer"}), "store.schema is for the Postgres store"),
        (lambda r: r.__setitem__("store", {"postgres": "postgresql://u@db/x", "schema": "Bad-Name"}),
         "store.schema must be a lower-case SQL identifier"),
        (lambda r: r.__setitem__("audit", {"jsonl": ""}), "audit.jsonl must be a path, or - for stdout"),
        (lambda r: r.__setitem__("audit", {"jsonl": 1}), "audit.jsonl must be a path, or - for stdout"),
        (lambda r: r.__setitem__("audit", {"syslog": True}), "audit: unknown key 'syslog'"),
        (lambda r: r.__setitem__("revocations", {"enabled": "yes"}), "revocations.enabled must be true or false"),
        (lambda r: r.__setitem__("admin_ui", "yes"), "admin_ui must be true or false"),
        (lambda r: r.__setitem__("issuer", "https://auth.example.com?x=1"), "no query, fragment or trailing slash"),
        (lambda r: r.__setitem__("issuer", 42), "issuer: the issuer's public URL is required"),
    ],
)
def test_more_mistakes_stop_the_load(raw, tmp_path, change, match):
    broken(raw, tmp_path, change, match)


def test_the_config_must_be_a_mapping(tmp_path):
    path = tmp_path / "issuer.yaml"
    path.write_text("- issuer: https://auth.example.com\n")
    with pytest.raises(ConfigError, match="the config must be a mapping"):
        load_config(path)


def test_a_config_that_cant_be_read_says_so(tmp_path):
    with pytest.raises(ConfigError, match=r"can't read .*nope\.yaml \(FileNotFoundError\)"):
        load_config(tmp_path / "nope.yaml")
    with pytest.raises(ConfigError, match=r"can't read .* \(IsADirectoryError\)"):
        load_config(tmp_path)


def test_a_login_secret_must_be_a_file(raw, tmp_path):
    folder = tmp_path / "secret.d"
    folder.mkdir(mode=0o700)
    raw["upstream"]["login"] = {"client_secret_file": "secret.d"}
    with pytest.raises(ConfigError, match=r"upstream.login.client_secret_file: .*secret.d isn't a file"):
        parse(raw, tmp_path)


# --- paths ----------------------------------------------------------------------------------------------------


def test_paths_are_relative_to_the_config_file(raw, tmp_path, monkeypatch):
    monkeypatch.delenv("GATEHOUSE_ISSUER_DATA_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "conf"
    folder.mkdir()
    raw.update(keys={"file": "k/keys.json"}, store={"sqlite": "s/issuer.db"}, audit={"jsonl": "audit.jsonl"})
    (folder / "issuer.yaml").write_text(yaml.safe_dump(raw))
    config = load_config("conf/issuer.yaml")
    assert config.source == folder / "issuer.yaml"
    assert config.keys_file == folder / "k" / "keys.json"
    assert config.sqlite_path == folder / "s" / "issuer.db"
    assert config.audit_jsonl == str(folder / "audit.jsonl")
    assert config.data_dir == folder / ".gatehouse-issuer"


def test_paths_may_be_absolute_or_under_home(raw, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    raw.update(data_dir="~/issuer-data", keys={"file": str(tmp_path / "abs" / "keys.json")})
    config = parse(raw, tmp_path / "elsewhere")
    assert config.data_dir == tmp_path / "home" / "issuer-data"
    assert config.keys_file == tmp_path / "abs" / "keys.json"
    assert config.sqlite_path == tmp_path / "home" / "issuer-data" / "issuer.db", "store defaults follow data_dir"


def test_the_data_dir_from_the_environment(raw, tmp_path, monkeypatch):
    """The container sets GATEHOUSE_ISSUER_DATA_DIR, so a read-only config still has somewhere to write."""
    monkeypatch.setenv("GATEHOUSE_ISSUER_DATA_DIR", str(tmp_path / "volume"))
    config = parse(raw, tmp_path / "etc")
    assert config.keys_file == tmp_path / "volume" / "keys.json"
    assert config.sqlite_path == tmp_path / "volume" / "issuer.db"
    assert parse(raw, tmp_path / "etc", dev=True).data_dir == tmp_path / "volume" / "dev"
    raw["data_dir"] = "mine"
    assert parse(raw, tmp_path / "etc").data_dir == tmp_path / "etc" / "mine", "data_dir in the config wins"


def test_the_audit_trail_goes_to_stdout_unless_named(raw, tmp_path):
    assert parse(raw, tmp_path).audit_jsonl == "-"
    raw["audit"] = {"jsonl": "-"}
    assert parse(raw, tmp_path).audit_jsonl == "-"


# --- the live directory, used directly ----------------------------------------------------------------------


def source_for(tmp_path, raw, **kwargs):
    from gatehouse_issuer.server.config import ConfigSource

    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path, ConfigSource(load_config(path), check_interval=0, **kwargs)


def test_a_broken_edit_without_a_listener_keeps_the_last_good_directory(raw, tmp_path, capsys):
    path, source = source_for(tmp_path, raw)
    before = source.directory()
    time.sleep(0.01)
    path.write_text("issuer: [this is not\n")
    assert source.directory() is before
    assert "config reload failed, keeping the last good directory" in capsys.readouterr().err


def test_a_deleted_config_keeps_the_last_good_directory(raw, tmp_path):
    path, source = source_for(tmp_path, raw)
    before = source.directory()
    path.unlink()
    assert source.directory() is before


def test_moving_members_to_the_store_needs_a_restart(raw, tmp_path, capsys):
    heard = []
    path, source = source_for(tmp_path, raw, on_error=heard.append)
    before = source.directory()
    time.sleep(0.01)
    path.write_text(yaml.safe_dump({**raw, "membership": "store", "members": []}))
    assert source.directory() is before
    assert heard == ["membership: changed; restart the issuer to apply it"]
    assert "config reload refused" in capsys.readouterr().err


def test_moving_members_without_a_listener_is_refused_too(raw, tmp_path, capsys):
    path, source = source_for(tmp_path, raw)
    before = source.directory()
    time.sleep(0.01)
    path.write_text(yaml.safe_dump({**raw, "membership": "store", "members": []}))
    assert source.directory() is before and "restart the issuer" in capsys.readouterr().err


def test_a_config_from_code_has_no_file_to_reload(raw, tmp_path):
    from gatehouse_issuer.server.config import ConfigSource

    config = parse(raw, tmp_path)
    assert config.source is None
    source = ConfigSource(config, check_interval=0)
    assert source.directory() is config.directory


def test_reloads_are_checked_at_most_every_interval(raw, tmp_path):
    from gatehouse_issuer.server.config import ConfigSource

    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    source = ConfigSource(load_config(path), check_interval=3600)
    before = source.directory()
    time.sleep(0.01)
    edited = copy.deepcopy(raw)
    edited["members"].append({"id": "nina", "sub_from_upstream": "fb-new", "groups": ["buyers"]})
    path.write_text(yaml.safe_dump(edited))
    assert source.directory() is before, "not checked again inside the interval"
