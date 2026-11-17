"""Phase 2: RFC 7662 introspection and strict-mode validators (B22), and
check-resource (B21)."""

from __future__ import annotations

import time
import urllib.parse

import anyio
import pytest

from gatehouse_issuer import Introspector, InvalidToken, TokenValidator
from gatehouse_issuer.client import make_client_assertion
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.resource_check import check_resource, metadata_url

from .authorize_support import authorize_overrides
from .server_support import AGENT_AUD, API, ASSERTION, ISSUER, MCP, TOKEN, Harness, base_config, jwk_for

RS = "orders-rs"


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


def with_resource_server(h: Harness, introspects=(API, MCP)):
    key = generate_es256()
    h.edit_config(lambda raw: raw["clients"].__setitem__(
        RS, {"type": "service", "introspects": list(introspects), "jwk": jwk_for(key)}))
    return key


def introspect(h, token, key, client_id=RS, **extra):
    form = {"token": token, "client_assertion_type": ASSERTION,
            "client_assertion": make_client_assertion(key, client_id, TOKEN), **extra}
    return h.post("/introspect", form)


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


@pytest.fixture
def rs_key(h):
    return with_resource_server(h)


# --- the endpoint ------------------------------------------------------------------------------


def test_metadata_names_the_introspection_endpoint(h):
    meta = h.http.get("/.well-known/oauth-authorization-server").json()
    assert meta["introspection_endpoint"] == ISSUER + "/introspect"
    assert meta["introspection_endpoint_auth_methods_supported"] == ["private_key_jwt"]


def test_a_live_token_is_active(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    r = introspect(h, token, rs_key)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["active"] is True and body["token_type"] == "Bearer"
    assert body["sub"] == "alice" and body["aud"] == API and body["client_id"] == "web" and body["iss"] == ISSUER
    assert body["jti"] and body["sid"] and "order.own.read" in body["perms"] and body["perms_v"] == 1


def test_a_revoked_session_is_inactive_at_once(h, rs_key):
    body = h.sign_in(resource=API).json()
    assert introspect(h, body["access_token"], rs_key).json()["active"] is True
    assert h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"}).status_code == 200
    assert introspect(h, body["access_token"], rs_key).json() == {"active": False}


def test_tokens_for_audiences_the_caller_doesnt_serve_are_inactive(h):
    key = with_resource_server(h, introspects=[MCP])
    token = h.sign_in(resource=API).json()["access_token"]
    assert introspect(h, token, key).json() == {"active": False}, "RFC 7662 §4: nothing about other resources"


@pytest.mark.parametrize("token", ["garbage", "a.b.c", "gir_refresh"])
def test_anything_unrecognised_is_inactive(h, rs_key, token):
    r = introspect(h, token, rs_key)
    assert r.status_code == 200 and r.json() == {"active": False}


def test_no_token_is_a_bad_request(h, rs_key):
    r = introspect(h, "", rs_key)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"


def test_an_expired_token_is_inactive_with_no_leeway(tmp_path):
    clock = Clock()
    h = Harness(tmp_path, clock=clock)
    key = with_resource_server(h)
    token = h.sign_in(resource=API).json()["access_token"]
    clock.now += 301
    assert introspect(h, token, key).json() == {"active": False}


def test_a_removed_member_is_inactive(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    assert introspect(h, token, rs_key).json() == {"active": False}


def test_client_credentials_tokens_live_while_their_client_does(h, rs_key):
    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": h.assertion("billing"), "resource": API})
    token = r.json()["access_token"]
    assert introspect(h, token, rs_key).json()["sub"] == "billing"
    h.edit_config(lambda raw: raw["clients"].pop("billing"))
    assert introspect(h, token, rs_key).json() == {"active": False}


def test_agent_tokens_follow_the_users_session_and_the_agent(h, rs_key):
    user = h.sign_in(resource=AGENT_AUD).json()
    agent = h.agent_exchange(user["access_token"]).json()["access_token"]
    assert introspect(h, agent, rs_key).json()["act"] == {"sub": "agent:support-bot"}
    h.edit_config(lambda raw: raw["agents"].pop("support-bot"))
    assert introspect(h, agent, rs_key).json() == {"active": False}


@pytest.mark.parametrize("form,status,error", [
    ({}, 401, "invalid_client"),
    ({"client_id": "web"}, 401, "invalid_client"),
])
def test_callers_must_authenticate_as_service_clients(h, rs_key, form, status, error):
    token = h.sign_in(resource=API).json()["access_token"]
    r = h.post("/introspect", {"token": token, **form})
    assert r.status_code == status and r.json()["error"] == error
    assert h.events("introspection_refused")


def test_a_service_client_without_introspects_may_not(h):
    token = h.sign_in(resource=API).json()["access_token"]
    r = h.post("/introspect", {"token": token, "client_assertion_type": ASSERTION,
                               "client_assertion": h.assertion("billing")})
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"


def test_an_assertion_works_once(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    assertion = make_client_assertion(rs_key, RS, TOKEN)
    form = {"token": token, "client_assertion_type": ASSERTION, "client_assertion": assertion}
    assert h.post("/introspect", form).status_code == 200
    assert h.post("/introspect", form).status_code == 401


def test_introspects_must_name_the_issuers_audiences(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["clients"]["rs"] = {"type": "service", "introspects": ["https://elsewhere.example.com"],
                            "jwk": jwk_for(generate_es256())}
    with pytest.raises(ConfigError, match="introspects"):
        parse_config(raw, base_dir=tmp_path)
    raw["clients"]["rs"]["introspects"] = [MCP]
    assert parse_config(raw, base_dir=tmp_path).directory.client("rs").introspects == {MCP}, \
        "a resource server needs no audiences of its own"


# --- strict-mode validators ---------------------------------------------------------------------


class Through:
    """An Introspector post() that goes to the harness's issuer."""

    def __init__(self, h):
        self.h = h
        self.calls = 0
        self.down = False

    def __call__(self, url, form):
        self.calls += 1
        if self.down:
            raise OSError("connection refused")
        assert url == ISSUER + "/introspect"
        r = self.h.http.post("/introspect", content=urllib.parse.urlencode(form),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        return r.status_code, r.content


def strict_validator(h, key, **kwargs):
    through = Through(h)
    clock = kwargs.pop("clock", time.time)
    introspector = Introspector(ISSUER, client_id=RS, private_key=key, post=through, clock=clock, **kwargs)
    keys = StaticKeys(h.http.get("/.well-known/jwks.json").json())
    return TokenValidator(ISSUER, API, keys=keys, introspect=introspector), through


def test_a_strict_validator_sees_a_revocation_at_once(h, rs_key):
    validator, _ = strict_validator(h, rs_key, cache_seconds=0)
    body = h.sign_in(resource=API).json()
    assert validator.verify(body["access_token"]).subject == "alice"
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    with pytest.raises(InvalidToken, match="no longer active"):
        validator.verify(body["access_token"])
    plain = h.validator(API)
    assert plain.verify(body["access_token"]).subject == "alice", "offline validation can't see it"


def test_answers_are_cached_briefly(h, rs_key):
    clock = Clock()
    validator, through = strict_validator(h, rs_key, cache_seconds=10, clock=clock)
    token = h.sign_in(resource=API).json()["access_token"]
    for _ in range(5):
        validator.verify(token)
    assert through.calls == 1
    clock.now += 11
    validator.verify(token)
    assert through.calls == 2


def test_a_strict_validator_fails_closed(h, rs_key):
    validator, through = strict_validator(h, rs_key, cache_seconds=0)
    token = h.sign_in(resource=API).json()["access_token"]
    through.down = True
    with pytest.raises(InvalidToken, match="couldn't be reached"):
        validator.verify(token)


def test_a_wrong_or_garbled_answer_is_refused(h, rs_key):
    keys = StaticKeys(h.http.get("/.well-known/jwks.json").json())
    token = h.sign_in(resource=API).json()["access_token"]
    for status, body, why in [(200, b'{"active": true, "jti": "other"}', "no longer active"),
                              (500, b"{}", "HTTP 500"), (200, b"not json", "didn't confirm"),
                              (200, b'{"active": "true"}', "no longer active")]:
        introspector = Introspector(ISSUER, client_id=RS, private_key=rs_key,
                                    post=lambda url, form, s=status, b=body: (s, b))
        with pytest.raises(InvalidToken, match=why):
            TokenValidator(ISSUER, API, keys=keys, introspect=introspector).verify(token)


def test_cache_seconds_stays_short():
    with pytest.raises(ValueError, match="between 0 and 60"):
        Introspector(ISSUER, client_id=RS, private_key=generate_es256(), cache_seconds=300)


def test_the_mcp_verifier_in_strict_mode(h, rs_key):
    from gatehouse_issuer.gatehouse import IssuerTokenVerifier

    through = Through(h)
    verifier = IssuerTokenVerifier(
        ISSUER, API, keys=StaticKeys(h.http.get("/.well-known/jwks.json").json()),
        introspect=Introspector(ISSUER, client_id=RS, private_key=rs_key, post=through, cache_seconds=0),
    )
    body = h.sign_in(resource=API).json()
    assert anyio.run(verifier.verify_token, body["access_token"]).subject == "alice"
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    assert anyio.run(verifier.verify_token, body["access_token"]) is None


# --- check-resource ---------------------------------------------------------------------------


def desk_app(issuer=ISSUER, resource=MCP + "/mcp", scopes=("orders:read",)):
    from mcp.server.mcpserver import MCPServer
    from starlette.testclient import TestClient

    from gatehouse_issuer.gatehouse import IssuerTokenVerifier

    verifier = IssuerTokenVerifier(issuer, resource, keys=StaticKeys({"keys": []}))
    mcp = MCPServer("t", token_verifier=verifier, auth=verifier.auth_settings(scopes=list(scopes)))
    return TestClient(mcp.streamable_http_app(), base_url=MCP)


def router(h, desk):
    def fetch(url):
        for base, client in ((ISSUER, h.http), (MCP, desk)):
            if url.startswith(base):
                r = client.get(url[len(base):])
                return r.status_code, r.content
        raise OSError("no route")
    return fetch


def checked(tmp_path, *, desk=None, **overrides):
    raw = authorize_overrides(**overrides)
    raw["audiences"] = [AGENT_AUD, MCP + "/mcp", API, MCP]
    raw["clients"]["partner"]["audiences"] = [MCP + "/mcp"]
    raw["client_metadata"] = {"audiences": [MCP + "/mcp"]}
    h = Harness(tmp_path, overrides=raw)
    findings = check_resource(MCP + "/mcp", h.config, fetch=router(h, desk or desk_app()))
    return {(f.level, f.message) for f in findings}, h


def levels(findings, level):
    return [m for lv, m in findings if lv == level]


def test_metadata_url_follows_rfc_9728():
    assert metadata_url("https://mcp.example.com/mcp") == "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
    assert metadata_url("https://mcp.example.com") == "https://mcp.example.com/.well-known/oauth-protected-resource"


def test_a_server_and_issuer_that_agree(tmp_path):
    findings, _ = checked(tmp_path)
    assert levels(findings, "problem") == [] and levels(findings, "warning") == []
    assert any("names this issuer" in m for m in levels(findings, "ok"))
    assert any("PKCE (S256)" in m for m in levels(findings, "ok"))


def test_a_server_pointing_at_another_issuer(tmp_path):
    findings, _ = checked(tmp_path, desk=desk_app(issuer="https://other-issuer.example.com"))
    assert any("not this issuer" in m for m in levels(findings, "problem"))


def test_a_resource_the_issuer_doesnt_mint_for(tmp_path):
    raw = authorize_overrides()
    h = Harness(tmp_path, overrides=raw)
    findings = check_resource(MCP + "/mcp", h.config, fetch=router(h, desk_app()))
    problems = [f.message for f in findings if f.level == "problem"]
    assert any("isn't in the issuer's audiences" in m for m in problems)


def test_a_scope_with_no_ceiling_is_a_warning(tmp_path):
    findings, _ = checked(tmp_path, desk=desk_app(scopes=("orders:admin",)))
    assert any("'orders:admin' has no ceiling" in m for m in levels(findings, "warning"))


def test_no_metadata_is_a_problem(tmp_path):
    from starlette.applications import Starlette
    from starlette.testclient import TestClient

    findings, _ = checked(tmp_path, desk=TestClient(Starlette(), base_url=MCP))
    assert any("no protected resource metadata" in m and "auth_settings()" in m for m in levels(findings, "problem"))


def test_without_authorize_it_warns(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["audiences"].append(MCP + "/mcp")
    h = Harness(tmp_path, overrides={"audiences": raw["audiences"]})
    findings = {(f.level, f.message) for f in check_resource(MCP + "/mcp", h.config, fetch=router(h, desk_app()))}
    assert any("/authorize is off" in m for m in levels(findings, "warning"))


def test_the_cli_command(tmp_path, capsys, monkeypatch):
    from gatehouse_issuer.server import resource_check
    from gatehouse_issuer.server.cli import main

    raw = authorize_overrides()
    raw["audiences"] = [AGENT_AUD, MCP + "/mcp", API, MCP]
    h = Harness(tmp_path, overrides=raw)
    monkeypatch.setattr(resource_check, "_fetch", router(h, desk_app(issuer="https://other.example.com")))
    monkeypatch.setattr(resource_check.check_resource, "__kwdefaults__", {"fetch": resource_check._fetch})
    code = main(["check-resource", MCP + "/mcp", "--config", str(h.config_path)])
    out = capsys.readouterr().out
    assert code == 1 and "PROBLEM" in out and "not this issuer" in out


# --- found in review: a metadata-document client must still be accepted -------------------------


def test_a_metadata_clients_token_goes_inactive_when_the_policy_drops_it(tmp_path):
    from .authorize_support import CIMD_CB, CIMD_URL, Flow

    raw = authorize_overrides()
    f = Flow(Harness(tmp_path, overrides=raw))
    key = with_resource_server(f.h, introspects=[MCP])
    page, verifier = f.sign_in(CIMD_URL, CIMD_CB)
    token = f.redeem(f.returned(page)["code"], verifier, CIMD_URL, CIMD_CB).json()["access_token"]
    assert introspect(f.h, token, key).json()["active"] is True
    f.h.edit_config(lambda r: r.__setitem__("client_metadata", {"audiences": [MCP], "allow_hosts": ["claude.ai"]}))
    assert introspect(f.h, token, key).json() == {"active": False}
    f.h.edit_config(lambda r: r.pop("client_metadata"))
    assert introspect(f.h, token, key).json() == {"active": False}
