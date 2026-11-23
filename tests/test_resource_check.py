"""check-resource: whether an MCP server and the issuer agree on each other,
read off the server's protected resource metadata (B21)."""

from __future__ import annotations

import json

import pytest
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.testclient import TestClient

from gatehouse_issuer.gatehouse import IssuerTokenVerifier
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import parse_config, resource_check
from gatehouse_issuer.server.cli import main
from gatehouse_issuer.server.resource_check import check_resource, metadata_url

from .authorize_support import authorize_overrides
from .server_support import AGENT_AUD, API, ISSUER, MCP, Harness, base_config


def desk_app(issuer=ISSUER, resource=MCP + "/mcp", scopes=("orders:read",)):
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
    findings, _ = checked(tmp_path, desk=TestClient(Starlette(), base_url=MCP))
    assert any("no protected resource metadata" in m and "auth_settings()" in m for m in levels(findings, "problem"))


def test_without_authorize_it_warns(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["audiences"].append(MCP + "/mcp")
    h = Harness(tmp_path, overrides={"audiences": raw["audiences"]})
    findings = {(f.level, f.message) for f in check_resource(MCP + "/mcp", h.config, fetch=router(h, desk_app()))}
    assert any("/authorize is off" in m for m in levels(findings, "warning"))


def test_the_cli_command(tmp_path, capsys, monkeypatch):
    raw = authorize_overrides()
    raw["audiences"] = [AGENT_AUD, MCP + "/mcp", API, MCP]
    h = Harness(tmp_path, overrides=raw)
    monkeypatch.setattr(resource_check, "_fetch", router(h, desk_app(issuer="https://other.example.com")))
    monkeypatch.setattr(resource_check.check_resource, "__kwdefaults__", {"fetch": resource_check._fetch})
    code = main(["check-resource", MCP + "/mcp", "--config", str(h.config_path)])
    out = capsys.readouterr().out
    assert code == 1 and "PROBLEM" in out and "not this issuer" in out


# --- what the two documents can get wrong ---------------------------------------------------------------------

RESOURCE = MCP + "/mcp"
PRM_URL = MCP + "/.well-known/oauth-protected-resource/mcp"
META_URL = ISSUER + "/.well-known/oauth-authorization-server"


def good_prm(**changes):
    doc = {"resource": RESOURCE, "authorization_servers": [ISSUER], "bearer_methods_supported": ["header"],
           "scopes_supported": ["orders:read"]}
    doc.update(changes)
    return doc


def good_meta(**changes):
    doc = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
           "code_challenge_methods_supported": ["S256"]}
    doc.update(changes)
    return doc


def answers(prm=None, meta=None):
    """A fetch over fixed answers: a dict is JSON, bytes are sent as they are, an exception is raised."""
    table = {PRM_URL: good_prm() if prm is None else prm, META_URL: good_meta() if meta is None else meta}

    def fetch(url):
        answer = table[url]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, tuple):
            return answer
        return 200, answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    return fetch


@pytest.fixture
def config(tmp_path):
    raw = authorize_overrides()
    raw["audiences"] = [AGENT_AUD, RESOURCE, API, MCP]
    raw["client_metadata"] = {"audiences": [RESOURCE]}
    return parse_config({**base_config(generate_es256(), generate_es256()), **raw}, base_dir=tmp_path)


def findings(config, **kwargs):
    return [(f.level, f.message) for f in check_resource(RESOURCE, config, fetch=answers(**kwargs))]


def problems(config, **kwargs):
    return [m for level, m in findings(config, **kwargs) if level == "problem"]


def test_fixed_answers_that_agree_have_no_problem(config):
    assert problems(config) == []
    assert [level for level, _ in findings(config)] == ["ok", "ok", "ok", "ok"]


@pytest.mark.parametrize("answer,why", [
    ((404, b"not here"), PRM_URL + " answered HTTP 404"),
    (b"<html>", PRM_URL + " isn't JSON"),
    (b"[1, 2]", PRM_URL + " isn't a JSON object"),
])
def test_metadata_the_server_doesnt_serve_is_a_problem_with_the_fix(config, answer, why):
    (first, *_) = problems(config, prm=answer)
    assert first == f"no protected resource metadata: {why}. Pass auth=verifier.auth_settings() to the MCP server."


@pytest.mark.parametrize("answer,why", [
    (OSError("connection refused"), "couldn't fetch " + PRM_URL + " (OSError)"),
    (ValueError("key URLs must be https (or http to localhost), not 'http://mcp.example.com/'"),
     "couldn't fetch " + PRM_URL + ": key URLs must be https (or http to localhost), not 'http://mcp.example.com/'"),
])
def test_metadata_that_cant_be_fetched_says_why_without_wrong_advice(config, answer, why):
    (first, *_) = problems(config, prm=answer)
    assert first == f"no protected resource metadata: {why}."


def test_a_resource_that_names_another_url_is_a_problem(config):
    """MCP clients refuse metadata whose resource isn't the URL they asked about (RFC 9728 §3.3)."""
    assert problems(config, prm=good_prm(resource=MCP)) == [
        f"its resource is {MCP!r}, not {RESOURCE!r}: MCP clients refuse the mismatch"]


def test_a_server_that_takes_no_authorization_header_is_a_problem(config):
    assert problems(config, prm=good_prm(bearer_methods_supported=["body"])) == [
        "it doesn't accept the Authorization header (bearer_methods_supported)"]
    assert problems(config, prm={k: v for k, v in good_prm().items() if k != "bearer_methods_supported"}) == [], \
        "leaving it out means the header (RFC 9728)"


def test_no_authorization_servers_is_a_problem(config):
    (problem,) = problems(config, prm=good_prm(authorization_servers=None))
    assert "it names [] as authorization servers, not this issuer" in problem


def test_an_issuer_that_cant_be_reached_is_a_problem(config):
    assert problems(config, meta=OSError("down")) == [f"the issuer's metadata: couldn't fetch {META_URL} (OSError)"]


def test_issuer_metadata_naming_another_issuer_is_a_problem(config):
    assert problems(config, meta=good_meta(issuer="https://other.example.com")) == [
        f"the issuer's metadata names 'https://other.example.com', not {ISSUER!r}"]


def test_authorize_without_s256_is_a_problem(config):
    expected = ["the issuer doesn't advertise PKCE with S256; MCP clients refuse to sign in without it"]
    assert problems(config, meta=good_meta(code_challenge_methods_supported=["plain"])) == expected
    assert problems(config, meta=good_meta(code_challenge_methods_supported=None)) == expected


def test_no_client_that_may_sign_in_is_a_warning(tmp_path):
    raw = {**base_config(generate_es256(), generate_es256()), **authorize_overrides()}
    raw["audiences"] = [AGENT_AUD, RESOURCE, API, MCP]
    raw.pop("client_metadata")
    config = parse_config(raw, base_dir=tmp_path)
    warnings = [m for level, m in findings(config) if level == "warning"]
    assert warnings == ["no client may sign in for it: give a client redirect_uris and this audience, or list it under "
                        "client_metadata.audiences"]


def test_the_real_fetch_is_bounded_and_https_only(monkeypatch):
    seen = []
    monkeypatch.setattr(resource_check, "request", lambda url, **kwargs: seen.append((url, kwargs)) or (200, b"{}"))
    assert resource_check._fetch("https://mcp.example.com/x") == (200, b"{}")
    assert resource_check._fetch("http://localhost:9000/x") == (200, b"{}")
    assert seen[0] == ("https://mcp.example.com/x", {"timeout": 10, "max_bytes": 256 * 1024,
                                                      "headers": {"Accept": "application/json"}})
    with pytest.raises(ValueError):
        resource_check._fetch("http://mcp.internal/x")
    assert len(seen) == 2, "a plain-http URL that isn't loopback is never fetched"
