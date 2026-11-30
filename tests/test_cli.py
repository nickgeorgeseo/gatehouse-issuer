"""The command line: keys, sessions, client keys, dev tokens."""

from __future__ import annotations

import json
import os
import stat

import pytest
import yaml

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server.cli import main

from .server_support import Harness, base_config


@pytest.fixture
def config_path(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["audit"] = {"jsonl": "audit.jsonl"}
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_check(capsys, config_path):
    code, out, _ = run(capsys, "check", "--config", str(config_path))
    assert code == 0 and "members: 3" in out


def test_keys_lifecycle(capsys, config_path):
    assert run(capsys, "keys", "init", "--config", str(config_path))[0] == 0
    code, _, err = run(capsys, "keys", "init", "--config", str(config_path))
    assert code == 1 and "already exists" in err
    code, out, _ = run(capsys, "keys", "list", "--config", str(config_path))
    assert code == 0 and "signing" in out
    code, out, _ = run(capsys, "keys", "rotate", "--config", str(config_path))
    assert "after one JWKS cache period" in out
    code, _, err = run(capsys, "keys", "rotate", "--config", str(config_path))
    assert code == 1 and "already pending" in err
    code, out, _ = run(capsys, "keys", "list", "--config", str(config_path))
    assert "next" in out
    code, out, _ = run(capsys, "keys", "rotate", "--now", "--config", str(config_path))
    assert "emergency rotation" in out
    kid = out.split()[1].rstrip(";")
    code, out, _ = run(capsys, "keys", "revoke", f"--kid={kid}", "--config", str(config_path))
    assert code == 0 and "never signs again" in out
    code, out, _ = run(capsys, "keys", "prune", "--config", str(config_path))
    assert code == 0


def test_a_kid_that_starts_with_a_dash_can_be_revoked(capsys, config_path):
    """One kid in 64 starts with "-"; the runbook's --kid=KID form must take it."""
    assert run(capsys, "keys", "init", "--config", str(config_path))[0] == 0
    code, _, err = run(capsys, "keys", "revoke", "--kid=-NotAKidYet", "--config", str(config_path))
    assert code == 1 and "-NotAKidYet" in err, "parsed as a kid, then refused as unknown, not as an option"
    code, _, err = run(capsys, "keys", "revoke", "--config", str(config_path))
    assert code == 2 and "--kid=KID" in err


def test_keys_need_a_key_file(capsys, config_path):
    code, _, err = run(capsys, "keys", "list", "--config", str(config_path))
    assert code == 1 and "keys init" in err


def test_sessions_list_and_revoke(capsys, tmp_path):
    h = Harness(tmp_path)
    raw = dict(h.raw, audit={"jsonl": "audit.jsonl"})
    h.write_config(raw)
    body = h.sign_in().json()
    h.sign_in().json()
    path = str(h.config_path)
    code, out, _ = run(capsys, "sessions", "list", "--config", path)
    sids = [line.split()[0] for line in out.splitlines()]
    assert code == 0 and len(sids) == 2
    code, out, _ = run(capsys, "sessions", "revoke", sids[0], "--config", path)
    assert code == 0 and "expire within 300 s" in out
    assert run(capsys, "sessions", "revoke", sids[0], "--config", path)[0] == 1
    code, out, _ = run(capsys, "sessions", "revoke-member", "alice", "--config", path)
    assert "revoked 1 session(s)" in out
    assert h.refresh(body["refresh_token"]).status_code == 400
    lines = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [line["by"] for line in lines] == ["cli", "cli"]
    assert lines[1]["count"] == 1


def test_client_key(capsys, tmp_path):
    out_path = tmp_path / "bot.pem"
    code, out, _ = run(capsys, "client-key", "support-bot", "--out", str(out_path))
    assert code == 0
    if os.name == "posix":
        assert stat.S_IMODE(out_path.stat().st_mode) == 0o600
    jwk = json.loads(out.split("jwk: ", 1)[1])
    assert jwk["kty"] == "EC" and "d" not in jwk and jwk["kid"]
    assert run(capsys, "client-key", "support-bot", "--out", str(out_path))[0] == 1


def test_dev_id_token(capsys, tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["upstream"] = {"dev": True}
    path = tmp_path / "dev.yaml"
    path.write_text(yaml.safe_dump(raw))
    code, _, err = run(capsys, "dev", "id-token", "alice@dev", "--config", str(path))
    assert code != 0
    code, out, _ = run(capsys, "dev", "id-token", "alice@dev", "--claim", "agreement_version=3", "--config", str(path), "--dev")
    assert code == 0
    import jwt

    claims = jwt.decode(out.strip(), options={"verify_signature": False})
    assert claims["sub"] == "alice@dev" and claims["agreement_version"] == 3
    assert claims["iss"] == "https://dev-upstream.invalid"


# --- finding the config, as a new user would -----------------------------------------------------------------


@pytest.fixture
def no_env(monkeypatch):
    monkeypatch.delenv("GATEHOUSE_ISSUER_CONFIG", raising=False)
    monkeypatch.delenv("GATEHOUSE_ISSUER_DATA_DIR", raising=False)


def test_a_missing_config_says_how_to_name_one(capsys, tmp_path, monkeypatch, no_env):
    monkeypatch.chdir(tmp_path)
    code, _, err = run(capsys, "check")
    assert code == 1
    assert err == "gatehouse-issuer: no config at issuer.yaml: pass --config PATH, or set GATEHOUSE_ISSUER_CONFIG\n"
    code, _, err = run(capsys, "keys", "init", "--config", "elsewhere.yaml")
    assert code == 1 and "no config at elsewhere.yaml" in err
    assert not (tmp_path / ".gatehouse-issuer").exists(), "nothing is created for a config that isn't there"


def test_without_config_it_reads_issuer_yaml_here(capsys, config_path, monkeypatch, no_env):
    monkeypatch.chdir(config_path.parent)
    code, out, _ = run(capsys, "check")
    assert code == 0 and out.startswith("ok: http://localhost:9100")


def test_without_config_it_reads_the_environment(capsys, config_path, tmp_path, monkeypatch, no_env):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setenv("GATEHOUSE_ISSUER_CONFIG", str(config_path))
    code, out, _ = run(capsys, "check")
    assert code == 0 and "members: 3" in out
    code, _, err = run(capsys, "check", "-c", str(elsewhere / "nope.yaml"))
    assert code == 1 and "nope.yaml" in err, "--config wins over the environment"


def test_the_data_dir_from_the_environment_holds_the_keys_and_store(capsys, config_path, tmp_path, monkeypatch, no_env):
    """The Dockerfile's way: the config mounted read-only, keys and store in a volume."""
    data = tmp_path / "volume"
    monkeypatch.setenv("GATEHOUSE_ISSUER_CONFIG", str(config_path))
    monkeypatch.setenv("GATEHOUSE_ISSUER_DATA_DIR", str(data))
    code, out, _ = run(capsys, "keys", "init")
    assert code == 0 and out == f"created {data / 'keys.json'} with one signing key\n"
    code, out, _ = run(capsys, "check")
    assert f"keys: {data / 'keys.json'}\n" in out
    assert run(capsys, "sessions", "list")[0] == 0 and (data / "issuer.db").exists()
    assert not (config_path.parent / ".gatehouse-issuer").exists()


def test_check_says_where_the_keys_are(capsys, config_path):
    code, out, _ = run(capsys, "check", "--config", str(config_path))
    assert "keys: none yet at" in out and "run gatehouse-issuer keys init before serve" in out
    run(capsys, "keys", "init", "--config", str(config_path))
    code, out, _ = run(capsys, "check", "--config", str(config_path))
    assert code == 0 and out.splitlines()[-1] == f"  keys: {config_path.parent / '.gatehouse-issuer' / 'keys.json'}"


def test_check_in_dev_mode_says_the_key_will_be_generated(capsys, tmp_path):
    path = dev_config(tmp_path)
    code, out, _ = run(capsys, "check", "--config", str(path), "--dev")
    assert code == 0 and "upstream: dev" in out and "(generated on the first serve, in dev mode)" in out
    code, _, err = run(capsys, "check", "--config", str(path))
    assert code == 1 and "only runs with --dev" in err


def test_check_names_kms_the_catalog_and_the_store(capsys, tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw.update(membership="store", members=[], keys={"gcp_kms": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
               resources={"order": {"actions": ["read", "cancel", "note"], "fields": ["cost"]},
                          "invoice": {"actions": ["read"]}})
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    code, out, _ = run(capsys, "check", "--config", str(path))
    assert code == 0
    assert "  in the store: members\n" in out
    assert "  catalog: 2 resource(s); permissions are checked against it\n" in out
    assert "  keys: Cloud KMS projects/p/locations/l/keyRings/r/cryptoKeys/k\n" in out


def test_a_broken_config_is_one_line_naming_the_problem(capsys, tmp_path):
    path = tmp_path / "issuer.yaml"
    path.write_text("issuer: https://auth.example.com\nissuerr: typo\n")
    code, out, err = run(capsys, "check", "--config", str(path))
    assert code == 1 and out == "" and err == "gatehouse-issuer: the config: unknown key 'issuerr'\n"
    path.write_text("")
    code, _, err = run(capsys, "check", "--config", str(path))
    assert code == 1 and "issuer: the issuer's public URL is required" in err


def test_version(capsys):
    from gatehouse_issuer import __version__

    with pytest.raises(SystemExit) as exit:
        main(["--version"])
    assert exit.value.code == 0 and capsys.readouterr().out == f"gatehouse-issuer {__version__}\n"


@pytest.mark.filterwarnings("ignore:'gatehouse_issuer.server.cli' found in sys.modules:RuntimeWarning")
def test_it_runs_as_a_module(capsys, config_path, monkeypatch):
    import runpy
    import sys

    monkeypatch.setattr(sys, "argv", ["gatehouse-issuer", "check", "--config", str(config_path)])
    with pytest.raises(SystemExit) as exit:
        runpy.run_module("gatehouse_issuer.server.cli", run_name="__main__")
    assert exit.value.code == 0 and "ok: " in capsys.readouterr().out


# --- serve ------------------------------------------------------------------------------------------------------


@pytest.fixture
def served(monkeypatch):
    """What serve hands uvicorn, without listening on a port."""
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: calls.append((app, kwargs)))
    return calls


def test_serve_runs_uvicorn_with_no_access_log_and_no_proxy_headers(capsys, config_path, served):
    from starlette.applications import Starlette

    run(capsys, "keys", "init", "--config", str(config_path))
    code, _, err = run(capsys, "serve", "--config", str(config_path), "--port", "9100")
    assert code == 0
    (app, kwargs), = served
    assert isinstance(app, Starlette) and app.state.issuer.config.issuer == "http://localhost:9100"
    assert kwargs == {"host": "127.0.0.1", "port": 9100, "access_log": False, "log_level": "warning",
                      "proxy_headers": False, "server_header": False}, "the settings docs/embedding.md lists"
    assert err == "gatehouse-issuer: starting http://localhost:9100 on 127.0.0.1:9100\n"


def test_serve_takes_host_and_port(capsys, config_path, served):
    run(capsys, "keys", "init", "--config", str(config_path))
    run(capsys, "serve", "--config", str(config_path), "--host", "0.0.0.0", "--port", "9100")
    assert served[0][1]["host"] == "0.0.0.0" and served[0][1]["port"] == 9100


def test_serve_warns_when_the_port_isnt_the_one_in_issuer(capsys, config_path, served):
    """The quickstart's trap: issuer: says one port, --port another."""
    run(capsys, "keys", "init", "--config", str(config_path))
    code, _, err = run(capsys, "serve", "--config", str(config_path))  # --port defaults to 8000
    assert code == 0 and served, "a warning, not a refusal"
    assert ("warning: issuer: says port 9100, but this serves on 8000; tokens and metadata will name the wrong URL"
            in err)


def test_serve_doesnt_warn_for_a_public_issuer(capsys, tmp_path, served):
    """Behind a proxy, the public URL's port is the proxy's, not this one."""
    raw = base_config(generate_es256(), generate_es256())
    raw["issuer"] = "https://auth.example.com"
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    run(capsys, "keys", "init", "--config", str(path))
    code, _, err = run(capsys, "serve", "--config", str(path), "--port", "8080")
    assert code == 0 and "warning" not in err


def test_serve_without_a_key_file_says_to_run_keys_init(capsys, config_path, served):
    code, _, err = run(capsys, "serve", "--config", str(config_path), "--port", "9100")
    assert code == 1 and not served
    assert "no key file at" in err and "run `gatehouse-issuer keys init --config ...` first" in err


def test_serve_in_dev_mode_generates_its_key_and_says_dev_mode(capsys, tmp_path, served):
    path = dev_config(tmp_path)
    code, _, err = run(capsys, "serve", "--config", str(path), "--dev", "--port", "8001")
    assert code == 0 and served
    assert "DEV MODE" in err and (tmp_path / ".gatehouse-issuer" / "dev" / "keys.json").exists()
    assert not (tmp_path / ".gatehouse-issuer" / "keys.json").exists()


def dev_config(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["issuer"] = "http://localhost:8001"
    raw["upstream"] = {"dev": True}
    raw["members"][0]["sub_from_upstream"] = "alice@dev"
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


# --- keys, sessions, members, policy: the edges ----------------------------------------------------------------


def test_keys_revoke_takes_the_kid_as_an_argument_too(capsys, config_path):
    run(capsys, "keys", "init", "--config", str(config_path))
    kid = "-"
    while kid.startswith("-"):  # one kid in 64 needs --kid=
        code, out, _ = run(capsys, "keys", "rotate", "--now", "--config", str(config_path))
        kid = out.split()[1].rstrip(";")
    code, out, _ = run(capsys, "keys", "revoke", kid, "--config", str(config_path))
    assert code == 0 and out == f"revoked {kid}: it's out of the JWKS and never signs again\n"
    code, out, _ = run(capsys, "keys", "list", "--config", str(config_path))
    assert f"{kid}  revoked" in out


def test_keys_prune_names_what_it_removed(capsys, config_path):
    import time

    from gatehouse_issuer.keys.localfile import LocalFileKeyBackend

    path = config_path.parent / ".gatehouse-issuer" / "keys.json"
    backend = LocalFileKeyBackend.initialise(path, now=int(time.time()) - 10_000)
    old = backend.records()[0].kid
    backend.create(now=int(time.time()) - 5_000, activate_at=int(time.time()) - 5_000)
    code, out, _ = run(capsys, "keys", "prune", "--config", str(config_path))
    assert code == 0 and out == f"removed 1 key(s): {old}\n"
    code, out, _ = run(capsys, "keys", "prune", "--config", str(config_path))
    assert out == "removed 0 key(s)\n"


def test_sessions_list_for_one_member(capsys, tmp_path):
    h = Harness(tmp_path)
    h.sign_in()
    h.sign_in("fb-dana")
    code, out, _ = run(capsys, "sessions", "list", "dana", "--config", str(h.config_path))
    assert code == 0 and len(out.splitlines()) == 1 and "  dana  via web  since " in out


def test_sessions_revoke_needs_an_id(capsys, config_path):
    for action in ("revoke", "revoke-member"):
        code, _, err = run(capsys, "sessions", action, "--config", str(config_path))
        assert code == 2 and err == f"gatehouse-issuer: sessions {action} needs an ID\n"


def test_members_commands_need_membership_store(capsys, config_path):
    code, _, err = run(capsys, "members", "list", "--config", str(config_path))
    assert code == 2 and "members live in the config (membership: yaml)" in err


def store_config(tmp_path, **extra):
    raw = base_config(generate_es256(), generate_es256())
    raw.update({"membership": "store", "policy": "store", "groups": {}, "permission_sets": {}, "members": [], **extra})
    raw["clients"]["billing"].pop("groups")
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def test_members_import_needs_a_file(capsys, tmp_path):
    code, _, err = run(capsys, "members", "import", "--config", str(store_config(tmp_path)))
    assert code == 2 and "members import needs a YAML file with a members: list" in err


def test_policy_import_and_replace_need_a_file_with_policy_in_it(capsys, tmp_path):
    path = str(store_config(tmp_path))
    for action in ("import", "replace"):
        code, _, err = run(capsys, "policy", action, "--config", path)
        assert code == 2 and f"policy {action} needs a YAML file" in err
    other = tmp_path / "people.yaml"
    other.write_text(yaml.safe_dump({"members": []}))
    code, _, err = run(capsys, "policy", "import", str(other), "--config", path)
    assert code == 2 and "has no resources:, permission_sets: or groups:" in err
    other.write_text("- just\n- a list\n")
    code, _, err = run(capsys, "policy", "import", str(other), "--config", path)
    assert code == 2 and "has no resources:" in err
    code, _, err = run(capsys, "policy", "import", str(tmp_path / "missing.yaml"), "--config", path)
    assert code == 1 and "can't read" in err and "missing.yaml" in err


def test_policy_import_that_loses_a_race_says_run_it_again(capsys, tmp_path, monkeypatch):
    from gatehouse_issuer.server import store as store_module

    path = str(store_config(tmp_path))
    seed = tmp_path / "policy.yaml"
    seed.write_text(yaml.safe_dump({"permission_sets": {"basic": ["order.own.read"]}}))

    def lost(self, *args, **kwargs):
        raise store_module.PolicyConflict("someone else saved first")

    monkeypatch.setattr(store_module.SqlStore, "save_policy", lost)
    code, out, err = run(capsys, "policy", "import", str(seed), "--config", path)
    assert code == 1 and out == "" and "the policy changed while this ran; run it again" in err


def test_policy_schema_reads_against_the_stored_catalog(capsys, tmp_path):
    import sqlite3

    shop = tmp_path / "shop.db"
    with sqlite3.connect(shop) as db:
        db.execute("create table orders (id integer primary key, owner_id text, status text)")
    path = str(store_config(tmp_path, schema_sources={"shop": {"sqlite": str(shop)}}))
    seed = tmp_path / "policy.yaml"
    seed.write_text(yaml.safe_dump({"resources": {"order": {"actions": ["read", "cancel"]}},
                                    "permission_sets": {"basic": ["order.own.read"]}}))
    assert run(capsys, "policy", "import", str(seed), "--config", path)[0] == 0
    code, out, _ = run(capsys, "policy", "schema", "shop", "--config", path)
    assert code == 0 and out.startswith("# 1 resource(s) from ")
    assert "order" in yaml.safe_load(out)["resources"]


def test_policy_schema_says_what_it_left_out(capsys, tmp_path):
    import sqlite3

    shop = tmp_path / "shop.db"
    with sqlite3.connect(shop) as db:
        db.executescript('create table orders (id integer, "é" text); create table "注文" (id integer);')
    raw = base_config(generate_es256(), generate_es256())
    raw["schema_sources"] = {"shop": {"sqlite": str(shop)}}
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    code, out, _ = run(capsys, "policy", "schema", "shop", "--config", str(path))
    assert code == 0
    assert "#   table 注文: no a-z or 0-9 in its name to make a resource name from\n" in out
    assert "#   from orders, the column(s) é: not a usable field name\n" in out
    assert list(yaml.safe_load(out)["resources"]) == ["order"], "the comments leave it pasteable"


def test_policy_schema_on_a_source_that_cant_be_read(capsys, tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["schema_sources"] = {"shop": {"sqlite": "shop.db"}}
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    code, out, err = run(capsys, "policy", "schema", "shop", "--config", str(path))
    assert code == 1 and out == "" and "no SQLite file at" in err


def test_dev_id_token_needs_the_dev_upstream(capsys, config_path):
    code, _, err = run(capsys, "dev", "id-token", "alice@dev", "--config", str(config_path), "--dev")
    assert code == 2 and "the config's upstream isn't the dev upstream" in err


def test_dev_id_token_claims_that_arent_json_are_strings(capsys, tmp_path):
    import jwt

    path = str(dev_config(tmp_path))
    code, out, _ = run(capsys, "dev", "id-token", "alice@dev", "--claim", "tier=gold", "--claim", "beta=true",
                       "--claim", "groups=[1, 2]", "--config", path, "--dev")
    claims = jwt.decode(out.strip(), options={"verify_signature": False})
    assert code == 0 and (claims["tier"], claims["beta"], claims["groups"]) == ("gold", True, [1, 2])


def test_a_dev_id_token_signs_alice_in_as_the_quickstart_says(capsys, tmp_path):
    """The README's "What these did", end to end: serve --dev, dev id-token, then /token."""
    from starlette.testclient import TestClient

    from gatehouse_issuer.server import build_issuer, create_app, load_config
    from gatehouse_issuer.server.audit import CallableSink

    from .server_support import AGENT_AUD, EXCHANGE, ID_TOKEN

    path = dev_config(tmp_path)
    code, id_token, _ = run(capsys, "dev", "id-token", "alice@dev", "--config", str(path), "--dev")
    assert code == 0
    issuer = build_issuer(load_config(path, dev=True), audit=CallableSink(lambda r: None))
    r = TestClient(create_app(issuer)).post("/token", data={
        "grant_type": EXCHANGE, "subject_token_type": ID_TOKEN, "client_id": "web", "resource": AGENT_AUD,
        "subject_token": id_token.strip()})
    assert r.status_code == 200 and r.json()["token_type"] == "Bearer"


def test_a_client_key_signs_assertions_the_issuer_accepts(capsys, tmp_path):
    """README: client-key makes a pair and prints the JWK for the config."""
    from cryptography.hazmat.primitives import serialization

    from .server_support import API, ASSERTION

    pem = tmp_path / "billing.pem"
    code, out, _ = run(capsys, "client-key", "billing", "--out", str(pem))
    assert code == 0 and "# paste under clients.billing or agents.billing:" in out
    jwk = json.loads(out.split("jwk: ", 1)[1])
    h = Harness(tmp_path / "issuer")
    h.edit_config(lambda raw: raw["clients"]["billing"].__setitem__("jwk", jwk))
    key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": h.assertion("billing", key=key), "resource": API})
    assert r.status_code == 200, r.json()
    assert pem.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


def test_serve_takes_https_localhost_to_mean_port_443(capsys, tmp_path, served):
    raw = base_config(generate_es256(), generate_es256())
    raw["issuer"] = "https://localhost"
    path = tmp_path / "issuer.yaml"
    path.write_text(yaml.safe_dump(raw))
    run(capsys, "keys", "init", "--config", str(path))
    _, _, err = run(capsys, "serve", "--config", str(path), "--port", "8443")
    assert "says port 443, but this serves on 8443" in err
    _, _, err = run(capsys, "serve", "--config", str(path), "--port", "443")
    assert "warning" not in err


def test_revoking_an_unknown_kid_says_so_in_a_sentence(capsys, config_path):
    run(capsys, "keys", "init", "--config", str(config_path))
    code, _, err = run(capsys, "keys", "revoke", "--kid=UNKNOWN", "--config", str(config_path))
    assert code == 1
    assert err == "gatehouse-issuer: no key with kid 'UNKNOWN': `keys list` shows them\n"


def test_a_path_it_cant_write_is_one_line_not_a_traceback(capsys, tmp_path):
    code, _, err = run(capsys, "client-key", "bot", "--out", str(tmp_path / "missing" / "bot.pem"))
    assert code == 1
    assert err.startswith("gatehouse-issuer: No such file or directory: ") and str(tmp_path / "missing") in err
    assert "Traceback" not in err and err.count("\n") == 1


# --- init and dev token: the quickstart's commands ---------------------------------------------------------------


def test_init_writes_the_quickstart_config_and_it_loads_in_dev_mode(capsys, tmp_path, monkeypatch, no_env):
    from gatehouse_issuer.server import load_config
    from gatehouse_issuer.server.cli import QUICKSTART_CONFIG

    monkeypatch.chdir(tmp_path)
    code, out, err = run(capsys, "init")
    assert code == 0 and err == ""
    assert out == ("wrote issuer.yaml: an issuer at http://localhost:8000 with the fake IdP, one client (web) and "
                   "one member (alice@dev)\nnext, to run it: gatehouse-issuer serve --dev\n")
    assert (tmp_path / "issuer.yaml").read_text() == QUICKSTART_CONFIG
    config = load_config(tmp_path / "issuer.yaml", dev=True)
    d = config.directory
    assert config.issuer == "http://localhost:8000" and config.upstream.kind == "dev"
    assert set(d.clients) == {"web"} and d.audiences == {"http://localhost:9000/mcp"}
    assert d.members["alice"].upstream_subject == "alice@dev"


def test_the_readme_quickstart_config_is_the_one_init_writes():
    """The README shows the config init writes; the two must not drift."""
    from pathlib import Path

    from gatehouse_issuer.server.cli import QUICKSTART_CONFIG

    readme = (Path(__file__).parent.parent / "README.md").read_text()
    blocks = [b.split("```", 1)[0] for b in readme.split("```yaml\n")[1:]]
    assert QUICKSTART_CONFIG in blocks


def test_init_takes_a_port_and_a_path_and_names_them_in_the_next_command(capsys, tmp_path, monkeypatch, no_env):
    from gatehouse_issuer.server import load_config

    monkeypatch.chdir(tmp_path)
    code, out, _ = run(capsys, "init", "--port", "8765", "--config", "dev.yaml")
    assert code == 0 and out.endswith("next, to run it: gatehouse-issuer serve --config dev.yaml --port 8765 --dev\n")
    config = load_config(tmp_path / "dev.yaml", dev=True)
    assert config.issuer == "http://localhost:8765"
    assert config.directory.audiences == {"http://localhost:9000/mcp"}, "the MCP server's port stays"
    monkeypatch.setenv("GATEHOUSE_ISSUER_CONFIG", "dev2.yaml")
    code, out, _ = run(capsys, "init")
    assert code == 0 and out.endswith("next, to run it: gatehouse-issuer serve --dev\n"), "serve reads it from there too"


def test_init_never_overwrites_a_file(capsys, tmp_path):
    path = tmp_path / "issuer.yaml"
    path.write_text("issuer: mine\n")
    code, out, err = run(capsys, "init", "--config", str(path))
    assert code == 1 and out == ""
    assert err == f"gatehouse-issuer: {path} exists; not overwriting it\n"
    assert path.read_text() == "issuer: mine\n"


def test_init_refuses_a_port_that_isnt_one(capsys, tmp_path):
    code, _, err = run(capsys, "init", "--port", "0", "--config", str(tmp_path / "issuer.yaml"))
    assert code == 2 and err == "gatehouse-issuer: --port 0 isn't a port (1 to 65535)\n"
    assert not (tmp_path / "issuer.yaml").exists()


class DevServed:
    """``init`` then ``serve --dev`` on a free port, over real HTTP; the audit
    lines collect in ``audit`` instead of stdout."""

    def __init__(self, capsys, tmp_path, edit=None):
        from examples.support import free_port

        self.capsys = capsys
        self.port = free_port()
        self.url = f"http://localhost:{self.port}"
        self.path = tmp_path / "issuer.yaml"
        assert run(capsys, "init", "--port", str(self.port), "--config", str(self.path))[0] == 0
        if edit is not None:
            raw = yaml.safe_load(self.path.read_text())
            edit(raw)
            self.path.write_text(yaml.safe_dump(raw))
        self.audit: list[dict] = []

    def __enter__(self):
        from examples.support import Background
        from gatehouse_issuer.server import build_issuer, create_app, load_config
        from gatehouse_issuer.server.audit import CallableSink

        issuer = build_issuer(load_config(self.path, dev=True), audit=CallableSink(self.audit.append))
        self._server = Background(create_app(issuer), self.port)
        self._server.__enter__()
        self.capsys.readouterr()  # the server's DEV MODE banner, not the command's
        return self

    def __exit__(self, *exc):
        self._server.__exit__(*exc)

    def token(self, capsys, *argv):
        return run(capsys, "dev", "token", *argv, "--config", str(self.path), "--dev")


def test_dev_token_signs_in_at_the_running_issuer_and_prints_the_access_token_alone(capsys, tmp_path, no_env):
    from gatehouse_issuer import TokenValidator

    with DevServed(capsys, tmp_path) as served:
        code, out, err = served.token(capsys, "alice@dev")
        assert code == 0 and err == ""
        token = out.removesuffix("\n")
        assert "\n" not in token and "." in token, "the access token and nothing else, for $(...)"
        verified = TokenValidator(served.url, "http://localhost:9000/mcp", dev=True).verify(token)
        assert (verified.subject, verified.client_id, verified.perms.allows("order.own.cancel")) == ("alice", "web", True)
        issued = [a for a in served.audit if a.get("event") == "token_issued"]
        assert len(issued) == 1 and issued[0]["sub"] == "alice", "a real sign-in, audited by the issuer"
        code, out, _ = run(capsys, "sessions", "list", "--config", str(served.path), "--dev")
        assert code == 0 and " alice  via web " in out, "a real session, with a refresh token behind it"


def test_dev_token_needs_dev(capsys, tmp_path):
    with DevServed(capsys, tmp_path) as served:
        code, out, err = run(capsys, "dev", "token", "alice@dev", "--config", str(served.path))
    assert code == 2 and out == "" and err == "gatehouse-issuer: dev commands need --dev: they use the fake identity provider\n"
    assert not served.audit


def test_dev_token_needs_the_dev_upstream(capsys, config_path):
    code, _, err = run(capsys, "dev", "token", "alice@dev", "--config", str(config_path), "--dev")
    assert code == 2 and "the config's upstream isn't the dev upstream" in err


def test_dev_token_says_when_nothing_answers(capsys, tmp_path, no_env):
    served = DevServed(capsys, tmp_path)  # written, never served
    code, out, err = served.token(capsys, "alice@dev")
    assert code == 1 and out == ""
    assert err == (f"gatehouse-issuer: nothing answered at {served.url}; is `gatehouse-issuer serve --dev` "
                   "running?\n")


def test_dev_token_passes_on_the_issuers_oauth_error(capsys, tmp_path, no_env):
    with DevServed(capsys, tmp_path) as served:
        code, out, err = served.token(capsys, "alice@dev", "--resource", "http://localhost:9999/other")
        assert code == 1 and out == ""
        assert err == ("gatehouse-issuer: the issuer refused: invalid_target: this client may not get tokens for "
                       "that resource\n")
        code, out, err = served.token(capsys, "mallory@dev")
        assert code == 1 and out == "" and err.startswith("gatehouse-issuer: the issuer refused: ")
        assert err.count("\n") == 1


@pytest.mark.parametrize(("status", "body"), [(200, b"<html>my app</html>"), (404, b"<html>Not Found</html>"),
                                              (404, b'{"detail": "Not Found"}'), (200, b'{"ok": true}')])
def test_dev_token_says_when_something_else_is_on_the_port(capsys, tmp_path, no_env, status, body):
    import http.server
    import threading

    served = DevServed(capsys, tmp_path)

    class Other(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", served.port), Other)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        code, out, err = served.token(capsys, "alice@dev")
    finally:
        server.shutdown()
        server.server_close()
    assert code == 1 and out == "" and err.count("\n") == 1
    assert err.startswith(f"gatehouse-issuer: {served.url} ") and err.endswith("something else seems to be on that port\n")


def test_dev_token_says_when_something_that_isnt_http_is_on_the_port(capsys, tmp_path, no_env):
    import socket
    import threading

    served = DevServed(capsys, tmp_path)
    listener = socket.socket()
    listener.bind(("127.0.0.1", served.port))
    listener.listen()

    def banner():
        conn, _ = listener.accept()
        with conn:
            conn.recv(65536)  # the whole request first, so the client reads the banner rather than a reset
            conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            while conn.recv(65536):  # and keep the line open until the client hangs up
                pass

    threading.Thread(target=banner, daemon=True).start()
    try:
        code, out, err = served.token(capsys, "alice@dev")
    finally:
        listener.close()
    assert code == 1 and out == ""
    assert err == f"gatehouse-issuer: {served.url} didn't answer like the issuer; something else seems to be on that port\n"


def test_dev_token_says_when_something_on_the_port_drops_the_connection(capsys, tmp_path, no_env):
    """A reset means something took the connection: not "nothing answered"."""
    import socket
    import struct
    import threading

    served = DevServed(capsys, tmp_path)
    listener = socket.socket()
    listener.bind(("127.0.0.1", served.port))
    listener.listen()

    def reset():
        conn, _ = listener.accept()
        conn.recv(65536)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with a RST
        conn.close()

    threading.Thread(target=reset, daemon=True).start()
    try:
        code, out, err = served.token(capsys, "alice@dev")
    finally:
        listener.close()
    assert code == 1 and out == ""
    assert err == f"gatehouse-issuer: {served.url} didn't answer like the issuer; something else seems to be on that port\n"


def two_clients(raw):
    """A second public client with two audiences, and a service client, which never counts."""
    raw["audiences"].append("http://localhost:9001/api")
    raw["clients"]["app"] = {"type": "public", "audiences": ["http://localhost:9000/mcp", "http://localhost:9001/api"]}
    raw["clients"]["billing"] = {"type": "service", "audiences": ["http://localhost:9001/api"],
                                 "jwk": jwk_for(generate_es256())}


def jwk_for(key):
    from .server_support import jwk_for as made

    return made(key)


def test_dev_token_picks_the_client_and_audience_only_when_theres_one(capsys, tmp_path, no_env):
    from gatehouse_issuer import TokenValidator

    with DevServed(capsys, tmp_path, edit=two_clients) as served:
        code, out, err = served.token(capsys, "alice@dev")
        assert code == 1 and out == ""
        assert err == "gatehouse-issuer: the config has 2 public clients (app, web); pick one with --client\n"
        code, out, err = served.token(capsys, "alice@dev", "--client", "app")
        assert code == 1 and err == ("gatehouse-issuer: the config has 2 audiences (http://localhost:9000/mcp, "
                                     "http://localhost:9001/api); pick one with --resource\n")
        assert not served.audit, "nothing reached the issuer"
        code, out, _ = served.token(capsys, "alice@dev", "--client", "web")
        assert code == 0
        assert TokenValidator(served.url, "http://localhost:9000/mcp", dev=True).verify(out.strip()).client_id == "web"
        code, out, _ = served.token(capsys, "alice@dev", "--client", "app", "--resource", "http://localhost:9001/api")
        assert code == 0
        token = TokenValidator(served.url, "http://localhost:9001/api", dev=True).verify(out.strip())
        assert (token.subject, token.client_id) == ("alice", "app")


def with_admin_ui(raw: dict) -> None:
    raw["admin_ui"] = True
    raw["audiences"].append(raw["issuer"] + "/admin")


def test_dev_token_doesnt_count_the_admin_portals_own_client(capsys, tmp_path, no_env):
    """admin_ui adds a public client of its own; web is still the config's only one to sign in as."""
    from gatehouse_issuer import TokenValidator

    with DevServed(capsys, tmp_path, edit=with_admin_ui) as served:
        code, out, err = served.token(capsys, "alice@dev")
        assert code == 0 and err == ""
        assert TokenValidator(served.url, "http://localhost:9000/mcp", dev=True).verify(out.strip()).client_id == "web"


# --- without the server extra ------------------------------------------------------------------


def test_without_the_server_extra_the_command_says_what_to_install():
    """The entry point is gatehouse_issuer._cli, so a bare install hears which extra it lacks."""
    import subprocess
    import sys

    code = ("import sys; sys.modules['anyio'] = None\n"
            "from gatehouse_issuer._cli import main; sys.exit(main(['--version']))")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1, r.stderr
    assert r.stderr == ("gatehouse-issuer: the command needs the server extra (anyio isn't installed): "
                        "pip install 'gatehouse-issuer[server]'\n")


def test_with_it_the_entry_point_is_the_cli(capsys):
    from gatehouse_issuer import __version__
    from gatehouse_issuer._cli import main

    with pytest.raises(SystemExit):
        main(["--version"])
    assert __version__ in capsys.readouterr().out


def test_a_missing_module_that_isnt_the_extras_is_raised(monkeypatch):
    import builtins

    from gatehouse_issuer import _cli

    real = builtins.__import__

    def fake(name, *args, **kwargs):
        if name == "server.cli" or name.endswith("server.cli"):
            raise ModuleNotFoundError("No module named 'mystery'", name="mystery")
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake)
    with pytest.raises(ModuleNotFoundError, match="mystery"):
        _cli.main([])
