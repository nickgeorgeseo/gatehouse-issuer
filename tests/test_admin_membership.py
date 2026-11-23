"""The membership part of the config: clients, agents, audiences and members,
as the admin API and portal read them (B19)."""

from __future__ import annotations

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config

from .server_support import API, MCP, base_config, jwk_for


def raw_config():
    return base_config(generate_es256(), generate_es256())


@pytest.mark.parametrize("change,message", [
    (lambda r: r["clients"]["billing"].__setitem__("org", ""), r"clients\.billing\.org must be a non-empty string"),
    (lambda r: r["clients"]["billing"].__setitem__("org", 5), r"clients\.billing\.org must be a non-empty string"),
    (lambda r: r["clients"]["billing"].__setitem__("audiences", []), "list the audiences this client may get"),
    (lambda r: r["clients"]["web"].__setitem__("audiences", []), "list the audiences this client may get"),
    (lambda r: r["clients"]["billing"].__setitem__("type", "robot"), "type must be public or service"),
    (lambda r: r["clients"]["billing"].pop("jwk") and r["clients"]["billing"].__setitem__("jwks", [1]),
     "jwks must be a JWK Set"),
    (lambda r: r["clients"]["billing"].pop("jwk") and r["clients"]["billing"].__setitem__("jwks", {"keys": "x"}),
     "jwks must be a JWK Set"),
    (lambda r: r["clients"]["billing"]["jwk"].pop("kid"), "no usable public key"),
    (lambda r: r["clients"]["billing"].__setitem__("jwks", {"keys": []}), "exactly one of jwk, jwks or jwks_url"),
    (lambda r: r["agents"]["support-bot"].__setitem__("resources", []), "list the MCP servers or services"),
    (lambda r: r["agents"]["support-bot"].pop("ceiling"), "ceiling is required"),
    (lambda r: r["agents"]["support-bot"].__setitem__("audience", "https://elsewhere.example"),
     "audience must be one of the issuer's audiences"),
    (lambda r: r.__setitem__("audiences", "https://api.example.com"), "audiences must be a list"),
    (lambda r: r.pop("audiences"), "audiences: list at least one"),
    (lambda r: r.__setitem__("audiences", []), "audiences: list at least one"),
    (lambda r: r.__setitem__("audiences", [API, API]), "listed twice"),
    (lambda r: r.__setitem__("audiences", [{"url": API, "perms_by_reference": "yes"}]), "true or false"),
    (lambda r: r.__setitem__("audiences", [{"url": ""}]), r"audiences\[0\] must be a URL"),
    (lambda r: r.__setitem__("audiences", [{"url": API, "colour": "red"}]), "unknown key"),
    (lambda r: r.__setitem__("members", {"alice": {}}), "members must be a list"),
    (lambda r: r["members"][0].__setitem__("org", ""), r"members\[0\]\.org must be a non-empty string"),
    (lambda r: r["members"][1].__setitem__("id", "alice"), "member ID 'alice' is used twice"),
    (lambda r: r["members"][1].__setitem__("sub_from_upstream", "fb-alice"), "mapped twice"),
    (lambda r: r["members"][0].__setitem__("sub_from_upstream", ""), "sub_from_upstream must be"),
])
def test_the_membership_config_is_checked(tmp_path, change, message):
    raw = raw_config()
    change(raw)
    with pytest.raises(ConfigError, match=message):
        parse_config(raw, base_dir=tmp_path)


def test_an_audience_can_be_written_as_a_url_or_an_entry(tmp_path):
    raw = raw_config()
    raw["audiences"] = [raw["audiences"][0], {"url": MCP}, {"url": API, "perms_by_reference": False}]
    d = parse_config(raw, base_dir=tmp_path).directory
    assert {MCP, API} <= d.audiences and not d.reference_audiences


def test_a_service_client_that_only_introspects_needs_no_audiences(tmp_path):
    raw = raw_config()
    raw["clients"]["billing"].update(audiences=[], introspects=[API])
    client = parse_config(raw, base_dir=tmp_path).directory.clients["billing"]
    assert client.audiences == frozenset() and client.introspects == frozenset({API})


def test_a_service_client_with_a_jwks(tmp_path):
    raw = raw_config()
    key = jwk_for(generate_es256())
    raw["clients"]["billing"].pop("jwk")
    raw["clients"]["billing"]["jwks"] = {"keys": [key]}
    client = parse_config(raw, base_dir=tmp_path).directory.clients["billing"]
    assert client.keys.get(key["kid"]) is not None and client.org == "acme"


def test_client_metadata_scopes_must_have_ceilings(tmp_path):
    raw = raw_config()
    raw["scopes"] = {"orders:read": ["order.own.read"], "orders:write": ["order.own.note"]}
    raw["client_metadata"] = {"audiences": [MCP], "scopes": ["orders:read"]}
    policy = parse_config(raw, base_dir=tmp_path).directory.client_metadata
    assert policy.scopes == frozenset({"orders:read"}) and policy.audiences == frozenset({MCP})
    raw["client_metadata"]["scopes"] = ["orders:read", "orders:admin"]
    with pytest.raises(ConfigError, match="'orders:admin' has no ceiling"):
        parse_config(raw, base_dir=tmp_path)


def test_client_metadata_defaults_to_every_scope_with_a_ceiling(tmp_path):
    raw = raw_config()
    raw["scopes"] = {"orders:read": ["order.own.read"], "orders:write": ["order.own.note"]}
    raw["client_metadata"] = {"audiences": [MCP]}
    policy = parse_config(raw, base_dir=tmp_path).directory.client_metadata
    assert policy.scopes == frozenset({"orders:read", "orders:write"})
    assert policy.tokens.refresh_idle_seconds == 86400, "24 hours idle by default (B17)"
    raw["client_metadata"]["tokens"] = {"session_max_seconds": 3600}
    policy = parse_config(raw, base_dir=tmp_path).directory.client_metadata
    assert policy.tokens.refresh_idle_seconds == 3600, "never longer than the session"


@pytest.mark.parametrize("hosts,message", [
    (["Claude.AI"], "lower-case host name"),
    (["*"], "lower-case host name"),
    (["https://claude.ai"], "lower-case host name"),
])
def test_client_metadata_allow_hosts_are_host_names(tmp_path, hosts, message):
    raw = raw_config()
    raw["scopes"] = {"orders:read": ["order.own.read"]}
    raw["client_metadata"] = {"audiences": [MCP], "allow_hosts": hosts}
    with pytest.raises(ConfigError, match=message):
        parse_config(raw, base_dir=tmp_path)


def test_client_metadata_without_scopes_is_refused(tmp_path):
    raw = raw_config()
    raw["client_metadata"] = {"audiences": [MCP]}
    with pytest.raises(ConfigError, match="define scopes: first"):
        parse_config(raw, base_dir=tmp_path)
