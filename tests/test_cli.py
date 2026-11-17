"""Step 4: the command line: keys, sessions, client keys, dev tokens."""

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
