"""check-resource: whether an MCP server and the issuer agree on each other,
read off the server's protected resource metadata (B21)."""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.testclient import TestClient

from gatehouse_issuer.gatehouse import IssuerTokenVerifier
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import resource_check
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
