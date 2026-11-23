"""How the server is put together from its config: the store, the upstream,
the keys and the audit sink build_issuer wires, the routes create_app turns
on, and how the JSON endpoints read a form."""

from __future__ import annotations

import json
import time

import pytest
from starlette.testclient import TestClient

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.keys.localfile import LocalFileKeyBackend
from gatehouse_issuer.server import (
    CallableSink,
    SqliteStore,
    build_issuer,
    create_app,
    key_ring,
    load_config,
    parse_config,
    store_for,
    upstream_for,
)
from gatehouse_issuer.server.upstream.dev import DevUpstream
from gatehouse_issuer.server.upstream.firebase import FirebaseUpstream
from gatehouse_issuer.server.upstream.oidc import OidcUpstream
from gatehouse_issuer.server.web import retry_after

from .admin_support import ADMIN
from .server_support import AGENT_AUD, API, EXCHANGE, ID_TOKEN, IDP, IDP_CLIENT, MCP, FakeIdP, Harness, base_config


@pytest.fixture
def raw():
    return base_config(generate_es256(), generate_es256())


def quiet():
    return CallableSink(lambda record: None)


# --- store_for and upstream_for ------------------------------------------------------------------------


def test_the_store_is_sqlite_under_the_data_dir_by_default(raw, tmp_path):
    config = parse_config(raw, base_dir=tmp_path)
    store = store_for(config)
    assert isinstance(store, SqliteStore)
    assert config.sqlite_path == tmp_path / ".gatehouse-issuer" / "issuer.db" and config.sqlite_path.exists()


def test_store_sqlite_is_relative_to_the_config(raw, tmp_path):
    raw["store"] = {"sqlite": "state/issuer.db"}
    path = tmp_path / "conf" / "issuer.yaml"
    path.parent.mkdir()
    path.write_text(json.dumps(raw))  # JSON is YAML
    config = load_config(path)
    assert config.sqlite_path == tmp_path / "conf" / "state" / "issuer.db"


def test_store_postgres_is_the_postgres_store(raw, tmp_path, monkeypatch):
    from gatehouse_issuer.server import postgres

    made = []

    class FakePostgres:
        def __init__(self, dsn, *, schema=None):
            made.append((dsn, schema))

    monkeypatch.setattr(postgres, "PostgresStore", FakePostgres)
    raw["store"] = {"postgres": "postgresql://issuer@db.internal/issuer", "schema": "gatehouse"}
    store = store_for(parse_config(raw, base_dir=tmp_path))
    assert isinstance(store, FakePostgres) and made == [("postgresql://issuer@db.internal/issuer", "gatehouse")]


def test_the_upstream_the_config_names(raw, tmp_path):
    raw["tokens"] = {"leeway_seconds": 12}
    raw["upstream"] = {"oidc": IDP + "/", "client_id": IDP_CLIENT, "algorithms": ["ES256"]}
    oidc = upstream_for(parse_config(raw, base_dir=tmp_path))
    assert type(oidc) is OidcUpstream
    assert (oidc.issuer, oidc.client_id, oidc.algorithms, oidc.leeway) == (IDP, IDP_CLIENT, ("ES256",), 12)

    raw["upstream"] = {"firebase": "my-project"}
    firebase = upstream_for(parse_config(raw, base_dir=tmp_path))
    assert isinstance(firebase, FirebaseUpstream)
    assert (firebase.issuer, firebase.client_id, firebase.algorithms) == (
        "https://securetoken.google.com/my-project", "my-project", ("RS256",))

    raw["upstream"] = {"dev": True}
    assert isinstance(upstream_for(parse_config(raw, base_dir=tmp_path, dev=True)), DevUpstream)


# --- key_ring ------------------------------------------------------------------------------------------------


def test_the_key_ring_reads_the_key_file_with_the_configs_timings(raw, tmp_path):
    raw["keys"] = {"file": "secrets/keys.json", "jwks_cache_seconds": 120}
    raw["tokens"] = {"access_seconds": 600, "agent_seconds": 200, "leeway_seconds": 10}
    config = parse_config(raw, base_dir=tmp_path)
    assert config.keys_file == tmp_path / "secrets" / "keys.json"
    LocalFileKeyBackend.initialise(config.keys_file)
    ring = key_ring(config)
    assert isinstance(ring.backend, LocalFileKeyBackend) and ring.backend.path == config.keys_file
    assert ring.retain_seconds == 610, "the longest token lifetime plus leeway"
    assert ring.publish_lead_seconds == 120, "one JWKS cache period"


def test_on_kms_the_key_ring_keeps_its_timestamps_in_the_configs_store(raw, tmp_path, monkeypatch):
    from gatehouse_issuer.keys.gcpkms import GcpKmsKeyBackend

    seen = []
    monkeypatch.setattr(GcpKmsKeyBackend, "connect",
                        classmethod(lambda cls, key_name, *, records: seen.append((key_name, records)) or "backend"))
    raw["keys"] = {"gcp_kms": "projects/p/locations/l/keyRings/r/cryptoKeys/k"}
    config = parse_config(raw, base_dir=tmp_path)
    assert key_ring(config).backend == "backend"
    assert seen[0][0] == "projects/p/locations/l/keyRings/r/cryptoKeys/k" and isinstance(seen[0][1], SqliteStore)
    mine = object()
    key_ring(config, store=mine)
    assert seen[1][1] is mine, "build_issuer's store, when it passes one"


# --- build_issuer ----------------------------------------------------------------------------------------------


def test_the_default_audit_sink_is_the_configs_jsonl_file(raw, tmp_path):
    raw["audit"] = {"jsonl": "logs/audit.jsonl"}
    (tmp_path / "logs").mkdir()
    config = parse_config(raw, base_dir=tmp_path)
    LocalFileKeyBackend.initialise(config.keys_file, now=int(time.time()) - 60)
    idp = FakeIdP(tmp_path)
    issuer = build_issuer(config, upstream=OidcUpstream(IDP, IDP_CLIENT, keys=idp.keys))
    http = TestClient(create_app(issuer))
    r = http.post("/token", data={"grant_type": EXCHANGE, "subject_token": idp.id_token(),
                                  "subject_token_type": ID_TOKEN, "client_id": "web", "resource": AGENT_AUD})
    assert r.status_code == 200
    (line,) = (tmp_path / "logs" / "audit.jsonl").read_text().splitlines()
    assert json.loads(line)["event"] == "token_issued" and json.loads(line)["sub"] == "alice"


def test_dev_mode_says_so_when_the_issuer_is_built(raw, tmp_path, capsys):
    config = parse_config(raw, base_dir=tmp_path)
    LocalFileKeyBackend.initialise(config.keys_file)
    build_issuer(config, audit=quiet())
    assert "DEV MODE" not in capsys.readouterr().err
    build_issuer(parse_config(raw, base_dir=tmp_path, dev=True), audit=quiet())
    assert "DEV MODE" in capsys.readouterr().err


def test_hooks_in_code_run_after_the_configs(raw, tmp_path):
    raw["admission"] = ["tests.hooks_for_tests:agreement_v3"]
    config = parse_config(raw, base_dir=tmp_path)
    LocalFileKeyBackend.initialise(config.keys_file)

    def mine(claims, member, stage):
        return None

    issuer = build_issuer(config, audit=quiet(), hooks=[mine])
    assert [h.__name__ for h in issuer.hooks] == ["agreement_v3", "mine"]


def test_a_store_passed_in_is_the_one_used(raw, tmp_path):
    config = parse_config(raw, base_dir=tmp_path)
    LocalFileKeyBackend.initialise(config.keys_file)
    store = SqliteStore(tmp_path / "elsewhere.db")
    issuer = build_issuer(config, audit=quiet(), store=store)
    assert issuer.sessions is store and not config.sqlite_path.exists()


def test_two_issuers_in_one_process_share_nothing(raw, tmp_path):
    """Nothing is a module-level singleton (the server package's docstring)."""
    a_dir, b_dir = tmp_path / "a", tmp_path / "b"
    issuers = []
    for base in (a_dir, b_dir):
        base.mkdir()
        config = parse_config(raw, base_dir=base)
        LocalFileKeyBackend.initialise(config.keys_file)
        issuers.append(build_issuer(config, audit=quiet()))
    a, b = (TestClient(create_app(i)).get("/.well-known/jwks.json").json()["keys"] for i in issuers)
    assert a[0]["kid"] != b[0]["kid"]


# --- create_app --------------------------------------------------------------------------------------------------


def paths(app):
    return {route.path for route in app.routes}


def test_the_base_routes_are_always_there(tmp_path):
    h = Harness(tmp_path)
    app = create_app(h.issuer)
    assert {"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/.well-known/jwks.json",
            "/token", "/revoke", "/introspect", "/healthz"} <= paths(app)
    assert not {p for p in paths(app) if p.startswith(("/authorize", "/admin", "/cookie", "/revocations"))}
    assert app.state.issuer is h.issuer


def test_optional_routes_come_with_their_config(tmp_path):
    from .authorize_support import authorize_overrides

    raw = authorize_overrides(audiences=[AGENT_AUD, MCP, API, ADMIN], revocations={"enabled": True},
                              cookies={"clients": ["web"]})
    h = Harness(tmp_path, overrides=raw)
    found = paths(create_app(h.issuer))
    assert {"/authorize", "/revocations", "/cookie/sign-in", "/cookie/refresh", "/cookie/sign-out"} <= found
    assert any(p.startswith("/admin/") for p in found)
    assert not any(p.startswith("/admin/ui") for p in found), "the admin UI needs admin_ui: true as well"


def test_well_known_documents_are_cacheable_and_tokens_are_not(tmp_path):
    h = Harness(tmp_path, overrides={"keys": {"jwks_cache_seconds": 120}})
    assert h.http.get("/.well-known/oauth-authorization-server").headers["cache-control"] == "public, max-age=300"
    assert h.http.get("/.well-known/jwks.json").headers["cache-control"] == "public, max-age=120"
    health = h.http.get("/healthz")
    assert health.headers["cache-control"] == "no-store" and health.json()["status"] == "ok"
    r = h.sign_in()
    assert r.headers["cache-control"] == "no-store" and r.headers["pragma"] == "no-cache"
    assert r.headers["x-content-type-options"] == "nosniff"


def test_an_empty_answer_still_carries_no_store(tmp_path):
    h = Harness(tmp_path)
    r = h.post("/revoke", {"token": "unknown", "client_id": "web"})
    assert r.status_code == 200 and r.content == b""
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"


def test_an_unexpected_failure_is_a_bare_500(tmp_path, capsys):
    h = Harness(tmp_path)

    async def broken(form):
        raise RuntimeError("secret detail gir_abc")

    h.issuer.introspect = broken
    r = TestClient(create_app(h.issuer)).post("/introspect", data={"token": "x"})
    assert r.status_code == 500 and r.json() == {"error": "server_error", "error_description": "internal error"}
    err = capsys.readouterr().err
    assert "/introspect failed: RuntimeError" in err and "gir_abc" not in err


# --- reading the form ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [b"grant_type=refresh_token&\xff=1", b"grant_type", b"a=1&&b=2"])
def test_a_body_that_doesnt_parse_is_refused(tmp_path, body):
    h = Harness(tmp_path)
    r = h.http.post("/token", content=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400 and r.json() == {"error": "invalid_request",
                                                 "error_description": "the form body doesn't parse"}


def test_a_charset_on_the_content_type_is_fine(tmp_path):
    h = Harness(tmp_path)
    r = h.http.post("/revoke", content="token=x&client_id=web",
                    headers={"Content-Type": "Application/X-WWW-Form-Urlencoded; charset=utf-8"})
    assert r.status_code == 200


def test_an_empty_body_is_an_empty_form(tmp_path):
    h = Harness(tmp_path)
    r = h.http.post("/token", content=b"", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    assert "doesn't parse" not in r.json()["error_description"]


@pytest.mark.parametrize("wait,header", [(0.0, "1"), (0.01, "1"), (1.0, "1"), (1.2, "2"), (59.5, "60")])
def test_retry_after_is_whole_seconds_and_at_least_one(wait, header):
    assert retry_after(wait) == header
