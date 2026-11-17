"""Phase 2: an MCP client signs a user in directly. The MCP SDK's own OAuth
client finds the issuer through the order desk's protected resource
metadata, runs /authorize with PKCE, checks iss, and calls the tools, over
real HTTP. Also pins what the SDK serves for auth_settings() (B21)."""

from __future__ import annotations

import jwt
import pytest

from examples.mcp_client_login.run import run


@pytest.fixture(scope="module")
def outcome(tmp_path_factory):
    return run(workdir=tmp_path_factory.mktemp("mcp-client"), quiet=True)


def test_the_sdk_opened_authorize_as_the_mcp_spec_says(outcome):
    opened = outcome["authorize"]
    assert opened["client_id"] == "desk-cli" and opened["response_type"] == "code"
    assert opened["code_challenge_method"] == "S256" and len(opened["code_challenge"]) == 43
    assert opened["resource"].endswith("/mcp"), "RFC 8707, from the protected resource metadata"
    assert opened["scope"] == "orders:read", "the scope the order desk's metadata lists"
    assert opened["state"]


def test_alice_saw_a_consent_page_for_the_client(outcome):
    assert "Allow Order desk CLI?" in outcome["consent_page"]


def test_the_token_is_narrow_and_names_the_client(outcome):
    claims = jwt.decode(outcome["access_token"], options={"verify_signature": False})
    assert claims["sub"] == "alice" and claims["client_id"] == "desk-cli"
    assert claims["act"] == {"sub": "client:desk-cli"}
    assert claims["scope"] == "orders:read" and claims["aud"].endswith("/mcp")
    assert claims["perms"] == ["-order.own.read.cost", "order.own.read"]


def test_the_order_desk_allowed_reads_and_refused_the_rest(outcome):
    results = {s["tool"]: s["error"] for s in outcome["steps"]}
    assert results == {"list_orders": False, "lookup_order": False, "add_note": True, "cancel_order": True}
    lines = outcome["gatehouse"]
    assert [(line["tool"], line["outcome"]) for line in lines] == [
        ("list_orders", "ok"), ("lookup_order", "ok"), ("add_note", "denied"), ("cancel_order", "denied")]
    for line in lines:
        assert line["caller"]["subject"] == "alice" and line["caller"]["client_id"] == "desk-cli"
    assert lines[2]["reason"] == "policy: no grant for order.own.note"


def test_the_issuer_logged_the_sign_in(outcome):
    events = [line["event"] for line in outcome["issuer"]]
    assert events == ["consent_granted", "code_issued", "token_issued"]
    assert outcome["issuer"][-1]["grant"] == "authorization_code"


def test_protected_resource_metadata_from_auth_settings():
    """What B21 relies on: the SDK serves RFC 9728 metadata from
    auth_settings(), with the issuer and the scopes, and points every 401
    at it."""
    from mcp.server.mcpserver import MCPServer
    from starlette.testclient import TestClient

    from gatehouse_issuer.gatehouse import IssuerTokenVerifier

    verifier = IssuerTokenVerifier("https://auth.example.com", "https://mcp.example.com/mcp",
                                   keys=_no_keys())
    mcp = MCPServer("t", token_verifier=verifier, auth=verifier.auth_settings(scopes=["orders:read"]))
    http = TestClient(mcp.streamable_http_app(), base_url="https://mcp.example.com")
    doc = http.get("/.well-known/oauth-protected-resource/mcp").json()
    assert doc["resource"] == "https://mcp.example.com/mcp"
    assert doc["authorization_servers"] == ["https://auth.example.com"]
    assert doc["scopes_supported"] == ["orders:read"] and doc["bearer_methods_supported"] == ["header"]
    r = http.post("/mcp", json={})
    assert r.status_code == 401
    assert 'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"' in \
        r.headers["www-authenticate"]


def _no_keys():
    from gatehouse_issuer.jwks import StaticKeys

    return StaticKeys({"keys": []})
