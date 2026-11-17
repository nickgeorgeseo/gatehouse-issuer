"""The mcp_client_login example: an MCP client signs a user in directly.
The MCP SDK's own OAuth client finds the issuer through the order desk's
protected resource metadata, runs /authorize with PKCE, checks iss, and
calls the tools, over real HTTP."""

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

