"""The config /authorize needs: redirect URIs (B16), first-party clients and
ceilings (B15, B23), scope ceilings, the policy for clients with a metadata
document (B16, B24), per-client lifetimes (B17) and upstream sign-in (B14).
All of it fails closed."""

from __future__ import annotations

import copy
import os

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.clients.redirects import check_redirect_uri, is_loopback_redirect, redirect_matches

from .server_support import API, IDP, MCP, base_config

# --- redirect URIs ----------------------------------------------------------------------------


@pytest.mark.parametrize("uri", [
    "https://claude.ai/api/mcp/auth_callback",
    "https://app.example.com/cb?tenant=a",
    "http://127.0.0.1/callback",
    "http://127.0.0.1:33418/callback",
    "http://[::1]:8080/cb",
    "http://localhost:3000/callback",
])
def test_acceptable_redirect_uris(uri):
    assert check_redirect_uri(uri) == uri


@pytest.mark.parametrize("uri,why", [
    ("cursor://anysphere.cursor/oauth", "https, or http to"),
    ("http://app.example.com/cb", "https, or http to"),
    ("https://app.example.com/cb#frag", "fragment"),
    ("https://user@app.example.com/cb", "user info"),
    ("https://127.0.0.1/cb", "loopback redirect URIs use http"),
    ("http://127.0.0.1:0/cb", "port 0"),
    ("https://app.example.com/c b", "spaces"),
    ("https://app.example.com/café", "non-ASCII"),
    ("", "non-empty"),
    ("https://" + "a" * 2050, "2048"),
    ("javascript:alert(1)", "https, or http to"),
    ("https://app.example.com:99999/cb", "isn't a URL"),
    ("http://127.0.0.1:port/cb", "isn't a URL"),
    ("http://[::1/cb", "isn't a URL"),
])
def test_unacceptable_redirect_uris(uri, why):
    with pytest.raises(ValueError, match=why):
        check_redirect_uri(uri)


def test_https_redirect_uris_match_exactly():
    registered = ["https://app.example.com/cb"]
    assert redirect_matches(registered, "https://app.example.com/cb")
    for near_miss in ["https://app.example.com/cb/", "https://APP.example.com/cb", "https://app.example.com/cb?x=1",
                      "https://app.example.com:443/cb", "https://app.example.com/CB"]:
        assert not redirect_matches(registered, near_miss), near_miss


def test_loopback_redirect_uris_match_on_any_port():
    registered = ["http://127.0.0.1/callback", "http://localhost:3000/cb"]
    assert redirect_matches(registered, "http://127.0.0.1:53117/callback")
    assert redirect_matches(registered, "http://127.0.0.1/callback")
    assert redirect_matches(registered, "http://localhost:9999/cb")
    # Host, path and query still have to match.
    assert not redirect_matches(registered, "http://localhost:53117/callback")
    assert not redirect_matches(registered, "http://127.0.0.1:53117/callback/")
    assert not redirect_matches(registered, "http://[::1]:53117/callback")
    assert not redirect_matches(registered, "http://127.0.0.1:53117/callback?x=1")
    assert is_loopback_redirect("http://[::1]:1/x") and not is_loopback_redirect("https://a.example/x")


def test_an_unacceptable_request_never_matches():
    assert not redirect_matches(["cursor://x/cb"], "cursor://x/cb")
    assert not redirect_matches(["https://a.example/cb"], "https://a.example/cb#x")


# --- clients ----------------------------------------------------------------------------------


@pytest.fixture
def raw():
    raw = base_config(generate_es256(), generate_es256())
    raw["scopes"] = {"orders:read": ["order.own.read"], "orders:write": ["order.own.note", "order.own.cancel"]}
    raw["clients"]["spa"] = {"type": "public", "audiences": [API], "redirect_uris": ["https://app.example.com/cb"],
                             "first_party": True}
    raw["clients"]["partner"] = {
        "type": "public", "name": "Partner Desk", "audiences": [MCP], "scopes": ["orders:read"],
        "redirect_uris": ["https://partner.example.com/cb", "http://127.0.0.1/cb"],
        "ceiling": ["order.own.read"], "tokens": {"refresh_idle_seconds": 7200},
    }
    raw["client_metadata"] = {"audiences": [MCP], "allow_hosts": ["claude.ai", "*.example.com"]}
    return raw


def parse(raw, tmp_path, dev=False):
    return parse_config(raw, base_dir=tmp_path, dev=dev)


def broken(raw, tmp_path, change, match, dev=False):
    raw = copy.deepcopy(raw)
    change(raw)
    with pytest.raises(ConfigError, match=match):
        parse(raw, tmp_path, dev=dev)


def test_authorize_clients_parse(raw, tmp_path):
    d = parse(raw, tmp_path).directory
    spa, partner, web = d.client("spa"), d.client("partner"), d.client("web")
    assert spa.first_party and spa.ceiling is None and spa.display_name == "spa"
    assert not partner.first_party and partner.display_name == "Partner Desk"
    assert partner.redirect_uris == ("https://partner.example.com/cb", "http://127.0.0.1/cb")
    assert partner.ceiling.allows("order.own.read") and not partner.ceiling.allows("order.own.cancel")
    assert partner.tokens.refresh_idle_seconds == 7200 and partner.tokens.session_max_seconds is None
    # A phase 1 client is unchanged: no redirect URIs, so no /authorize.
    assert web.redirect_uris == () and not web.first_party


def test_scope_ceilings(raw, tmp_path):
    d = parse(raw, tmp_path).directory
    assert d.scope_ceiling(["orders:read"]).allows("order.own.read")
    both = d.scope_ceiling(["orders:read", "orders:write"])
    assert both.allows("order.own.cancel") and not both.allows("order.org.cancel")
    # A scope with no ceiling, or no scope at all, adds nothing.
    assert not d.scope_ceiling([]).allows("order.own.read")
    assert not d.scope_ceiling(["unknown"]).allows("order.own.read")


def test_the_metadata_document_policy(raw, tmp_path):
    policy = parse(raw, tmp_path).directory.client_metadata
    assert policy.enabled and policy.audiences == {MCP}
    assert policy.scopes == {"orders:read", "orders:write"}, "defaults to every scope with a ceiling"
    assert policy.tokens.refresh_idle_seconds == 86400, "24 hours idle by default (B17)"
    assert policy.host_allowed("claude.ai") and policy.host_allowed("mcp.example.com")
    assert policy.host_allowed("CLAUDE.AI")
    assert not policy.host_allowed("example.com"), "*.example.com is subdomains only"
    assert not policy.host_allowed("evilclaude.ai") and not policy.host_allowed("claude.ai.evil.net")


def test_metadata_documents_are_off_unless_audiences_are_listed(raw, tmp_path):
    del raw["client_metadata"]
    policy = parse(raw, tmp_path).directory.client_metadata
    assert not policy.enabled and policy.audiences == frozenset()


def test_metadata_tokens_keep_the_idle_default_under_a_shorter_maximum(raw, tmp_path):
    raw["client_metadata"]["tokens"] = {"session_max_seconds": 3600}
    tokens = parse(raw, tmp_path).directory.client_metadata.tokens
    assert (tokens.refresh_idle_seconds, tokens.session_max_seconds) == (3600, 3600)


def test_authorize_settings(raw, tmp_path):
    d = parse(raw, tmp_path).directory
    assert d.authorize.default_scopes == () and d.authorize.consent_days == 30
    raw["authorize"] = {"default_scopes": ["orders:read"], "consent_days": 0}
    d = parse(raw, tmp_path).directory
    assert d.authorize.default_scopes == ("orders:read",) and d.authorize.consent_days == 0


@pytest.mark.parametrize("change,match", [
    (lambda r: r["clients"]["partner"].__setitem__("redirect_uris", ["cursor://x/cb"]), "https, or http to"),
    (lambda r: r["clients"]["partner"].__setitem__("redirect_uris", ["https://a.example/cb"] * 2), "listed twice"),
    (lambda r: r["clients"]["partner"].__setitem__("first_party", "yes"), "true or false"),
    (lambda r: r["clients"]["spa"].__setitem__("ceiling", ["order.own.read"]), "first-party client has no ceiling"),
    (lambda r: r["clients"]["partner"].__setitem__("ceiling", ["order.own"]), "ceiling"),
    (lambda r: r["clients"]["partner"].__setitem__("scopes", ["profile"]), "has no ceiling under scopes"),
    (lambda r: r["clients"]["web"].__setitem__("first_party", True), "applies only at /authorize"),
    (lambda r: r["clients"]["web"].__setitem__("ceiling", ["*"]), "applies only at /authorize"),
    (lambda r: r["clients"]["partner"].__setitem__("name", "x" * 101), "short printable name"),
    (lambda r: r["clients"]["partner"].__setitem__("name", "bad\nname"), "short printable name"),
    (lambda r: r["clients"]["partner"].__setitem__("tokens", {"refresh_idle_seconds": 30}), "between 60"),
    (lambda r: r["clients"]["partner"].__setitem__("tokens", {"refresh_idle_seconds": 7200,
                                                              "session_max_seconds": 3600}), "longer than"),
    (lambda r: r["clients"]["partner"].__setitem__("tokens", {"access_seconds": 60}), "unknown key"),
    (lambda r: r["clients"]["partner"].__setitem__("redirect", []), "unknown key"),
    (lambda r: r["clients"]["billing"].__setitem__("redirect_uris", ["https://a.example/cb"]), "unknown key"),
    (lambda r: r.__setitem__("scopes", {"bad scope": ["*"]}), "not a valid OAuth scope"),
    (lambda r: r.__setitem__("scopes", {"orders:read": ["order.own"]}), "scopes.orders:read"),
    (lambda r: r["client_metadata"].__setitem__("audiences", ["https://elsewhere.example.com"]),
     "not one of the issuer's audiences"),
    (lambda r: r["client_metadata"].__setitem__("scopes", ["profile"]), "has no ceiling"),
    (lambda r: r["client_metadata"].__setitem__("allow_hosts", ["Claude.AI"]), "lower-case host"),
    (lambda r: r["client_metadata"].__setitem__("allow_hosts", ["https://claude.ai"]), "lower-case host"),
    (lambda r: r["client_metadata"].__setitem__("first_party", True), "unknown key"),
    (lambda r: (r.pop("scopes"), r["clients"].pop("partner")), "define scopes: first"),
    (lambda r: r.__setitem__("authorize", {"consent_days": 400}), "consent_days"),
    (lambda r: r.__setitem__("authorize", {"default_scopes": ["bad scope"]}), "not a valid OAuth scope"),
    (lambda r: r.__setitem__("authorize", {"login_url": "x"}), "unknown key"),
])
def test_bad_authorize_config_fails_closed(raw, tmp_path, change, match):
    broken(raw, tmp_path, change, match)


# --- upstream sign-in -------------------------------------------------------------------------


def secret(tmp_path, name="upstream.secret", mode=0o600):
    path = tmp_path / name
    path.write_text("s3cret\n")
    os.chmod(path, mode)
    return name


def test_no_login_means_no_authorize(raw, tmp_path):
    assert parse(raw, tmp_path).upstream.login is None


def test_oidc_login_with_a_private_key(raw, tmp_path):
    raw["upstream"]["login"] = {"private_key_file": secret(tmp_path, "upstream.pem"), "scopes": ["openid", "email"]}
    login = parse(raw, tmp_path).upstream.login
    assert login.kind == "oidc" and login.client_id == raw["upstream"]["client_id"], "defaults to upstream.client_id"
    assert login.private_key_file == tmp_path / "upstream.pem" and login.client_secret_file is None
    assert login.scopes == ("openid", "email")
    assert "s3cret" not in repr(login), "only the path is kept"


def test_oidc_login_with_a_client_secret_and_its_own_client_id(raw, tmp_path):
    raw["upstream"]["login"] = {"client_id": "issuer-rp", "client_secret_file": secret(tmp_path)}
    login = parse(raw, tmp_path).upstream.login
    assert login.client_id == "issuer-rp" and login.scopes == ("openid",)


def test_a_handoff_page(raw, tmp_path):
    raw["upstream"] = {"firebase": "my-project", "login": {"handoff": "https://app.example.com/issuer-login"}}
    login = parse(raw, tmp_path).upstream.login
    assert login.kind == "handoff" and login.handoff_url == "https://app.example.com/issuer-login"


def test_dev_signs_in_with_its_own_form(raw, tmp_path):
    raw["upstream"] = {"dev": True}
    assert parse(raw, tmp_path, dev=True).upstream.login.kind == "dev"


@pytest.mark.parametrize("login,match", [
    ({}, "exactly one of private_key_file"),
    ({"private_key_file": "a.pem", "client_secret_file": "b"}, "exactly one of private_key_file"),
    ({"private_key_file": "missing.pem"}, "no file at"),
    ({"client_secret_file": "upstream.secret", "scopes": ["email"]}, "must include openid"),
    ({"client_secret_file": "upstream.secret", "redirect_uri": "x"}, "unknown key"),
    ({"handoff": "http://app.example.com/login"}, "https URL of your sign-in page"),
    ({"handoff": "https://app.example.com/login", "client_id": "x"}, "unknown key"),
])
def test_bad_upstream_login_fails_closed(raw, tmp_path, login, match):
    secret(tmp_path)
    raw["upstream"]["login"] = login
    with pytest.raises(ConfigError, match=match):
        parse(raw, tmp_path)


def test_a_secret_others_can_read_is_refused(raw, tmp_path):
    raw["upstream"]["login"] = {"client_secret_file": secret(tmp_path, mode=0o644)}
    with pytest.raises(ConfigError, match="readable by others"):
        parse(raw, tmp_path)


def test_firebase_needs_a_handoff_page(raw, tmp_path):
    raw["upstream"] = {"firebase": "my-project", "login": {"client_secret_file": secret(tmp_path)}}
    with pytest.raises(ConfigError, match="use handoff"):
        parse(raw, tmp_path)


def test_the_dev_upstream_takes_no_login(raw, tmp_path):
    raw["upstream"] = {"dev": True, "login": {"handoff": "http://localhost:3000/login"}}
    with pytest.raises(ConfigError, match="its own form"):
        parse(raw, tmp_path, dev=True)


def test_handoff_over_http_is_for_localhost_or_dev(raw, tmp_path):
    raw["upstream"] = {"oidc": IDP, "client_id": "x", "login": {"handoff": "http://localhost:3000/login"}}
    assert parse(raw, tmp_path).upstream.login.handoff_url == "http://localhost:3000/login"
