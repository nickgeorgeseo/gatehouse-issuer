"""The mcp-gatehouse adapter: the token verifier and what its auth_settings()
make the SDK serve (B21), decisions on the record, and deny reasons specific
enough to explain each refusal in the audit log."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

import anyio
import pytest
from mcp.server.auth.provider import AccessToken, principal_components
from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import AccessTier, Allow, AuthorizationRequest, Caller, Deny
from pydantic import BaseModel
from starlette.testclient import TestClient

from gatehouse_issuer import ConfigurationError
from gatehouse_issuer.gatehouse import IssuerTokenVerifier, Visibility, fields_allowed, permits, redact, visible_scope
from gatehouse_issuer.jwks import StaticKeys

from .support import AUD, ISS


class Order(BaseModel):
    id: str
    owner: str
    org_id: str
    status: str
    total: float
    cost: float


MINE = Order(id="4417", owner="alice", org_id="acme", status="packed", total=812.0, cost=500.0)
COLLEAGUES = Order(id="4418", owner="bob", org_id="acme", status="picking", total=240.0, cost=100.0)
STRANGERS = Order(id="4420", owner="dana", org_id="globex", status="packed", total=95.0, cost=40.0)


def request(perms, record=None, *, action="call", org="acme", subject="alice", **claims):
    full = {"iss": ISS, "sub": subject, "perms": perms, "perms_v": 1, "client_id": "web", **claims}
    if org is not None:
        full["org"] = org
    return AuthorizationRequest(
        caller=Caller(client_id=full["client_id"], subject=subject, issuer=ISS),
        tool="t",
        tier=AccessTier.WRITE,
        action=action,
        arguments=MappingProxyType({}),
        resources=MappingProxyType({} if record is None or action == "read" else {"order": record}),
        resource=record if action == "read" else None,
        claims=MappingProxyType(full),
    )


can_cancel = permits("order", "cancel", owner="owner", org="org_id")


def reason(decision):
    assert isinstance(decision, Deny), decision
    return decision.reason


# --- the verifier ------------------------------------------------------------------------------


def test_the_verifier_fills_the_sdk_access_token(minter):
    verifier = IssuerTokenVerifier(ISS, AUD, keys=minter.keys)
    token = minter.token(scope="orders:read", org="acme", act={"sub": "agent:support-bot"}, client_id="support-bot")
    access = anyio.run(verifier.verify_token, token)
    assert isinstance(access, AccessToken)
    assert access.client_id == "support-bot"
    assert access.subject == "alice"
    assert access.scopes == ["orders:read"]
    assert access.resource == AUD
    assert access.claims["act"] == {"sub": "agent:support-bot"}
    assert access.claims["perms"] == ["order.own.read"]
    # mcp-gatehouse names the caller from exactly these.
    assert principal_components(access) == ("support-bot", ISS, "alice")


def test_the_verifier_refuses_with_none_and_logs_the_reason(minter, caplog):
    verifier = IssuerTokenVerifier(ISS, AUD, keys=minter.keys)
    token = minter.token(aud="https://api.example.com")
    with caplog.at_level("INFO", logger="gatehouse_issuer"):
        assert anyio.run(verifier.verify_token, token) is None
    assert "wrong audience" in caplog.text
    assert token not in caplog.text


@pytest.mark.parametrize("audience", ["", "  ", None])
def test_a_verifier_without_an_audience_refuses_to_start(audience):
    with pytest.raises(ConfigurationError):
        IssuerTokenVerifier(ISS, audience)


def test_auth_settings_switch_on_the_sdks_audience_check(minter):
    settings = IssuerTokenVerifier(ISS, AUD, keys=minter.keys).auth_settings()
    assert str(settings.issuer_url).rstrip("/") == ISS
    assert str(settings.resource_server_url).rstrip("/") == AUD
    assert settings.validate_token_resource is True


def test_protected_resource_metadata_from_auth_settings():
    """What B21 relies on: the SDK serves RFC 9728 metadata from
    auth_settings(), with the issuer and the scopes, and points every 401
    at it."""
    verifier = IssuerTokenVerifier("https://auth.example.com", "https://mcp.example.com/mcp",
                                   keys=StaticKeys({"keys": []}))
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


# --- permits() on a record -----------------------------------------------------------------------


def test_own_grant_on_your_own_record():
    assert can_cancel(request(["order.own.cancel"], MINE)) == Allow()


def test_own_grant_on_someone_elses_record_says_whose():
    assert reason(can_cancel(request(["order.own.cancel"], COLLEAGUES))) == (
        "has order.own.cancel; order 4418 belongs to someone else in your org"
    )
    assert reason(can_cancel(request(["order.own.cancel"], STRANGERS))) == (
        "has order.own.cancel; order 4420 belongs to someone outside your org"
    )
    assert reason(can_cancel(request(["order.own.cancel"], STRANGERS, org=None))) == (
        "has order.own.cancel; order 4420 belongs to someone else"
    )


def test_org_grant_reaches_colleagues_not_strangers():
    perms = ["order.org.cancel"]
    assert can_cancel(request(perms, MINE)) == Allow()
    assert can_cancel(request(perms, COLLEAGUES)) == Allow()
    assert reason(can_cancel(request(perms, STRANGERS))) == "has order.org.cancel; order 4420 belongs to someone outside your org"


def test_without_an_org_claim_the_org_scope_never_applies():
    assert reason(can_cancel(request(["order.org.cancel"], COLLEAGUES, org=None))) == (
        "has order.org.cancel; order 4418 belongs to someone else"
    )


def test_a_denial_names_itself():
    perms = ["order.any.cancel", "-order.own.cancel"]
    assert reason(can_cancel(request(perms, MINE))) == "-order.own.cancel denies order.own.cancel on order 4417"
    assert can_cancel(request(perms, COLLEAGUES)) == Allow()


def test_no_grant_at_all():
    assert reason(can_cancel(request(["order.own.read"], MINE))) == "no grant for order.own.cancel"


def test_without_an_owner_getter_nothing_is_your_own():
    policy = permits("order", "cancel")
    assert reason(policy(request(["order.own.cancel"], MINE))) == "has order.own.cancel; order 4417 belongs to someone else"


def test_getters_by_callable_and_for_mappings():
    policy = permits("order", "cancel", owner=lambda o: o["owner"], id=lambda o: o["number"])
    record = {"owner": "alice", "number": 7}
    assert policy(request(["order.own.cancel"], record)) == Allow()
    assert reason(policy(request(["order.own.cancel"], {"owner": "bob", "number": 8}))) == (
        "has order.own.cancel; order 8 belongs to someone else"
    )


def test_a_failing_getter_denies():
    policy = permits("order", "cancel", owner=lambda o: o.missing)
    assert "couldn't read the record's owner (AttributeError)" == reason(policy(request(["order.own.cancel"], MINE)))


def test_several_loaded_records_need_record_eq():
    req = request(["order.own.cancel"], MINE)
    req = AuthorizationRequest(**{**req.__dict__, "resources": MappingProxyType({"a": MINE, "b": COLLEAGUES})})
    assert "say which" in reason(can_cancel(req))
    assert permits("order", "cancel", owner="owner", record="a")(req) == Allow()
    assert "no loaded record named 'c'" == reason(permits("order", "cancel", owner="owner", record="c")(req))


def test_field_checks_for_tools_that_name_a_field():
    policy = permits("order", "update", owner="owner", field=lambda r: r.arguments.get("field", "notes"))
    perms = ["order.own.update.notes"]
    assert policy(request(perms, MINE)) == Allow()
    perms_cost = ["order.own.update", "-order.own.update.cost"]
    req = request(perms_cost, MINE)
    req = AuthorizationRequest(**{**req.__dict__, "arguments": MappingProxyType({"field": "cost"})})
    assert reason(policy(req)) == "-order.own.update.cost denies order.own.update.cost on order 4417"


# --- callers and tokens permits() refuses ----------------------------------------------------


def test_the_local_caller_has_no_perms():
    req = request(["order.own.cancel"], MINE)
    req = AuthorizationRequest(**{**req.__dict__, "claims": MappingProxyType({})})
    assert reason(can_cancel(req)) == "no gatehouse-issuer permissions on this caller (no perms claim)"


@pytest.mark.parametrize("perms,v", [(["order.own"], 1), ("order.own.cancel", 1), (["order.own.cancel"], 2)])
def test_malformed_perms_deny(perms, v):
    req = request(perms, MINE, perms_v=v)
    assert reason(can_cancel(req)) in ("malformed perms claim", "unsupported perms_v")


def test_agents_can_be_refused_per_tool():
    user_only = permits("order", "cancel", owner="owner", agents=False)
    assert user_only(request(["order.own.cancel"], MINE)) == Allow()
    agent = request(["order.own.cancel"], MINE, act={"sub": "agent:support-bot"})
    assert reason(user_only(agent)) == (
        "agent:support-bot acting for the user may not cancel this order; the user must do it directly"
    )
    assert can_cancel(agent) == Allow()


def test_bad_resource_and_action_names_fail_at_definition():
    with pytest.raises(ValueError):
        permits("Order", "cancel")
    with pytest.raises(ValueError):
        permits("order", "can cel")


# --- authorization_details pins ------------------------------------------------------------------


def pinned(*details):
    return {"authorization_details": [dict(d) for d in details]}


def test_a_pinned_token_reaches_only_its_record():
    pin = pinned({"type": "order", "identifier": "4417", "actions": ["cancel"]})
    assert can_cancel(request(["order.org.cancel"], MINE, **pin)) == Allow()
    assert reason(can_cancel(request(["order.org.cancel"], COLLEAGUES, **pin))) == (
        "token is pinned to order 4417; this is order 4418"
    )


def test_a_pin_for_another_action_or_resource_names_nothing_here():
    pin = pinned({"type": "order", "identifier": "4417", "actions": ["read"]})
    assert reason(can_cancel(request(["order.own.cancel"], MINE, **pin))) == (
        "token is pinned by authorization_details and names no order cancel"
    )
    pin = pinned({"type": "invoice", "identifier": "9"})
    assert "names no order cancel" in reason(can_cancel(request(["order.own.cancel"], MINE, **pin)))


def test_a_pin_without_identifier_narrows_actions_only():
    pin = pinned({"type": "order", "actions": ["cancel"]})
    assert can_cancel(request(["order.own.cancel"], MINE, **pin)) == Allow()


def test_a_pinned_token_cant_act_on_a_list():
    pin = pinned({"type": "order", "identifier": "4417", "actions": ["read"]})
    assert reason(permits("order", "read")(request(["order.own.read"], **pin))) == (
        "token is pinned to order 4417; it can't act on a list"
    )


def test_the_record_id_must_be_readable_to_check_a_pin():
    pin = pinned({"type": "order", "identifier": "4417"})
    policy = permits("order", "cancel", owner=lambda r: r["owner"])
    assert "can't be read" in reason(policy(request(["order.own.cancel"], {"owner": "alice"}, **pin)))


def test_the_pin_is_checked_only_after_the_permission():
    pin = pinned({"type": "order", "identifier": "4418", "actions": ["cancel"]})
    assert reason(can_cancel(request(["order.own.cancel"], COLLEAGUES, **pin))).startswith("has order.own.cancel")


# --- lists: permits() with no record, items, visible_scope() ---------------------------------------


def test_a_list_call_needs_the_action_at_some_scope():
    policy = permits("order", "read")
    assert policy(request(["order.own.read"])) == Allow()
    assert reason(policy(request(["invoice.own.read"]))) == "no grant for order.*.read"


def test_items_are_decided_one_by_one():
    items = permits("order", "read", owner="owner", org="org_id")
    perms = ["order.own.read"]
    assert items(request(perms, MINE, action="read")) == Allow()
    assert reason(items(request(perms, COLLEAGUES, action="read"))) == (
        "has order.own.read; order 4418 belongs to someone else in your org"
    )


@pytest.mark.parametrize(
    "perms,scope,owner,org,scopes",
    [
        (["order.own.read"], "own", "alice", None, ("own",)),
        (["order.org.read"], "org", None, "acme", ("own", "org")),
        (["order.any.read"], "any", None, None, ("own", "org", "any")),
        (["order.any.read", "-order.own.read"], "any", None, None, ("org", "any")),
    ],
)
def test_visible_scope(perms, scope, owner, org, scopes):
    visible = visible_scope("order", owner="owner", org="org_id")(request(perms))
    assert isinstance(visible, Visibility)
    assert (visible.scope, visible.owner, visible.org, visible.scopes) == (scope, owner, org, scopes)


def test_visibility_admits_exactly():
    visible = visible_scope("order", owner="owner", org="org_id")(request(["order.any.read", "-order.own.read"]))
    assert [visible.admits(o) for o in (MINE, COLLEAGUES, STRANGERS)] == [False, True, True]


def test_visible_scope_with_no_grant_raises():
    with pytest.raises(PermissionError):
        visible_scope("order")(request(["invoice.own.read"]))


def test_visible_scope_with_malformed_perms_raises_permission_error_too():
    with pytest.raises(PermissionError, match="malformed perms"):
        visible_scope("order")(request(None))


# --- fields ----------------------------------------------------------------------------------------


def test_fields_allowed_and_redact():
    req = request(["order.own.read", "-order.own.read.cost"], MINE)
    assert fields_allowed("order", "read", MINE, request=req, owner="owner") == ["id", "owner", "org_id", "status", "total"]
    assert redact(MINE, req, "order", "read", owner="owner") == {
        "id": "4417", "owner": "alice", "org_id": "acme", "status": "packed", "total": 812.0,
    }


def test_the_denial_is_per_scope():
    req = request(["order.org.read", "-order.own.read.cost"], COLLEAGUES)
    assert "cost" in fields_allowed("order", "read", COLLEAGUES, request=req, owner="owner", org="org_id")


def test_fields_that_cant_be_permission_segments_are_never_allowed():
    @dataclass
    class Row:
        id: str
        createdAt: str

    req = request(["*"])
    assert fields_allowed("order", "read", Row("1", "today"), request=req) == ["id"]
    assert redact({"id": "1", "Secret": "x"}, req, "order") == {"id": "1"}


def test_fields_allowed_reads_the_current_sdk_token(minter):
    from mcp.server.auth.middleware.auth_context import auth_context_var
    from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser

    verifier = IssuerTokenVerifier(ISS, AUD, keys=minter.keys)
    access = anyio.run(verifier.verify_token, minter.token(perms=["order.own.read", "-order.own.read.cost"]))
    reset = auth_context_var.set(AuthenticatedUser(access))
    try:
        assert fields_allowed("order", "read", MINE, owner="owner") == ["id", "owner", "org_id", "status", "total"]
    finally:
        auth_context_var.reset(reset)
    with pytest.raises(PermissionError):
        fields_allowed("order", "read", MINE, owner="owner")
