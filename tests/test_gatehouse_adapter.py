"""The mcp-gatehouse adapter: the token verifier and what its auth_settings()
make the SDK serve (B21), decisions on the record, and deny reasons specific
enough to explain each refusal in the audit log; then all of it on the real
mcp-gatehouse, over streamable HTTP."""

from __future__ import annotations

import io
import json
import time
from dataclasses import dataclass
from types import MappingProxyType, SimpleNamespace
from typing import Annotated

import anyio
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.auth.provider import AccessToken, principal_components
from mcp.server.mcpserver import MCPServer
from mcp_gatehouse import (
    AccessTier,
    Allow,
    AuditLog,
    AuthorizationRequest,
    Caller,
    ConditionalWrite,
    Deny,
    Gatehouse,
    Load,
    Policy,
    Scope,
)
from pydantic import BaseModel
from starlette.testclient import TestClient

from examples.support import Background, free_port, tool_result_text
from gatehouse_issuer import ConfigurationError
from gatehouse_issuer.gatehouse import IssuerTokenVerifier, Visibility, fields_allowed, permits, redact, visible_scope
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import KeyRing
from gatehouse_issuer.keys.localfile import LocalFileKeyBackend

from .support import AUD, ISS, Minter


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


@pytest.mark.parametrize("dev", ["yes", 1, None])
def test_a_verifiers_dev_is_exactly_true_or_false(minter, dev):
    """Even beside a validator of its own, which it would otherwise ignore dev for (B75)."""
    with pytest.raises(ConfigurationError, match="dev must be True or False"):
        IssuerTokenVerifier(ISS, AUD, keys=minter.keys, dev=dev)
    with pytest.raises(ConfigurationError, match="dev must be True or False"):
        IssuerTokenVerifier(ISS, AUD, validator=minter.validator(), dev=dev)
    assert IssuerTokenVerifier(ISS, AUD, keys=minter.keys, dev=True).validator.dev is True


def test_a_verifiers_leeway_and_jwks_url_are_held_to_the_validators_rules(minter):
    with pytest.raises(ConfigurationError, match="leeway"):
        IssuerTokenVerifier(ISS, AUD, keys=minter.keys, leeway=True)
    with pytest.raises(ConfigurationError, match="^jwks_url is empty$"):
        IssuerTokenVerifier(ISS, AUD, jwks_url="")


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


def test_an_id_getter_that_fails_denies():
    policy = permits("order", "cancel", owner="owner", id=lambda o: o.number)
    assert reason(policy(request(["order.own.cancel"], MINE))) == "couldn't read the record's id (AttributeError)"


def test_a_record_with_no_readable_id_is_this_order():
    """The default id getter is a convenience: a record without ``id`` is
    still decided, and the reason calls it "this order"."""
    policy = permits("order", "cancel", owner="owner")
    assert reason(policy(request(["order.own.cancel"], SimpleNamespace(owner="bob")))) == (
        "has order.own.cancel; this order belongs to someone else"
    )
    assert policy(request(["order.own.cancel"], SimpleNamespace(owner="alice"))) == Allow()


def test_a_long_record_id_is_cut_short_in_the_reason():
    policy = permits("order", "cancel", owner="owner", id=lambda o: "x" * 100)
    assert reason(policy(request(["order.own.cancel"], COLLEAGUES))) == (
        "has order.own.cancel; order " + "x" * 61 + "... belongs to someone else"
    )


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


def test_a_field_that_cant_be_a_permission_segment_is_denied():
    policy = permits("order", "update", owner="owner", field=lambda r: r.arguments["field"])
    req = request(["order.own.update"], MINE)
    req = AuthorizationRequest(**{**req.__dict__, "arguments": MappingProxyType({"field": "createdAt"})})
    assert reason(policy(req)) == "the requested field 'createdAt' can't be a permission segment"


def test_a_fixed_field_check_on_a_list_call():
    policy = permits("order", "update", field="notes")
    assert policy(request(["order.org.update.notes"])) == Allow()
    assert reason(policy(request(["order.org.update.status"]))) == "no grant for order.*.update.notes"


# --- callers and tokens permits() refuses ----------------------------------------------------


def test_the_local_caller_has_no_perms():
    req = request(["order.own.cancel"], MINE)
    req = AuthorizationRequest(**{**req.__dict__, "claims": MappingProxyType({})})
    assert reason(can_cancel(req)) == "no gatehouse-issuer permissions on this caller (no perms claim)"


@pytest.mark.parametrize("perms,v", [(["order.own"], 1), ("order.own.cancel", 1), (["order.own.cancel"], 2)])
def test_malformed_perms_deny(perms, v):
    req = request(perms, MINE, perms_v=v)
    assert reason(can_cancel(req)) in ("malformed perms claim", "unsupported perms_v")


@pytest.mark.parametrize("details", ["order 4417", [{"type": "order", "locations": ["x"]}], [{}]])
def test_a_malformed_pin_denies(details):
    """IssuerTokenVerifier never lets one through (the validator refuses
    the token), but a server on another verifier, or a hand-made
    AccessToken, can hand permits() anything."""
    assert reason(can_cancel(request(["order.own.cancel"], MINE, authorization_details=details))) == (
        "malformed authorization_details"
    )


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


def test_visibility_admits_nothing_it_cant_place():
    """An owner getter that fails can't place the record, so it's not admitted."""
    visible = visible_scope("order", owner=lambda o: o.missing)(request(["order.own.read"]))
    assert visible.admits(MINE) is False


def test_visibility_without_an_org_claim():
    visible = visible_scope("order", owner="owner", org="org_id")(request(["order.org.read"], org=None))
    assert (visible.scope, visible.org) == ("org", None)
    assert [visible.admits(o) for o in (MINE, COLLEAGUES)] == [True, False], "no org: only your own"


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


def test_redact_takes_a_dataclass_a_mapping_or_a_plain_object():
    req = request(["order.own.read", "-order.own.read.cost"])

    @dataclass
    class Row:
        id: str
        owner: str
        cost: float

    class Plain:
        def __init__(self):
            self.id, self.owner, self.cost, self._cache = "1", "alice", 9.0, "internal"

    expected = {"id": "1", "owner": "alice"}
    assert redact(Row("1", "alice", 9.0), req, "order", owner="owner") == expected
    assert redact({"id": "1", "owner": "alice", "cost": 9.0}, req, "order", owner="owner") == expected
    assert redact(Plain(), req, "order", owner="owner") == expected, "public attributes only"


def test_fields_allowed_can_be_asked_about_named_fields():
    req = request(["order.own.read", "-order.own.read.cost"])
    assert fields_allowed("order", "read", MINE, request=req, owner="owner", fields=["cost", "total", "Bad"]) == ["total"]


def test_fields_on_someone_elses_record_follow_their_scope():
    req = request(["order.own.read"])
    assert fields_allowed("order", "read", COLLEAGUES, request=req, owner="owner") == []
    assert redact(COLLEAGUES, req, "order", owner="owner") == {}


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


# --- on the real mcp-gatehouse, over streamable HTTP --------------------------------------------
#
# README step 5 and examples/order_desk_http, end to end: the SDK's bearer
# auth calls IssuerTokenVerifier, mcp-gatehouse builds its Caller and
# AuthorizationRequest from the AccessToken, and permits(), visible_scope()
# and redact() decide on what the loader returned.


class Row(BaseModel):
    id: str
    owner: str
    org_id: str
    status: str
    total: float
    cost: float
    version: int = 1
    notes: list[str] = []


def rows() -> dict[str, Row]:
    return {r.id: r for r in (
        Row(id="4417", owner="alice", org_id="acme", status="packed", total=812.0, cost=500.0),
        Row(id="4418", owner="alice", org_id="acme", status="picking", total=240.0, cost=100.0),
        Row(id="4419", owner="bob", org_id="acme", status="packed", total=95.0, cost=40.0),
        Row(id="4420", owner="dana", org_id="globex", status="packed", total=60.0, cost=20.0),
    )}


class Desk:
    """An order desk behind the gate, on a free port, and what it saw."""

    def __init__(self, minter):
        self.minter = minter
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.log = io.StringIO()
        self.approvals = []
        self.orders = rows()
        verifier = IssuerTokenVerifier(ISS, self.url, keys=minter.keys)
        self.mcp = MCPServer("desk", token_verifier=verifier, auth=verifier.auth_settings())

        def approver(approval):
            self.approvals.append(approval)
            return True

        gatehouse = Gatehouse(self.mcp, policy=Policy(approver=approver), audit=AuditLog(stream=self.log),
                              consistency=ConditionalWrite())

        def load_order(order_id: str) -> Row | None:
            return self.orders.get(order_id)

        the_order = Load(load_order)
        where = {"owner": "owner", "org": "org_id"}

        # README step 5, as written there: a sync tool, redact() with no request.
        @gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read", **where))
        def lookup_order(order_id: str, order: Annotated[Row, the_order]) -> dict:
            return redact(order, None, "order", "read", **where)

        @gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read"),
                        authorize_items=permits("order", "read", **where))
        async def list_orders(visible: Annotated[Visibility, Scope(visible_scope("order", **where))],
                              everything: bool = False) -> list[dict]:
            return [redact(o, None, "order", "read", **where) for o in self.orders.values()
                    if everything or visible.admits(o)]

        @gatehouse.tool(tier=AccessTier.WRITE, authorize=permits("order", "note", owner="owner"))
        def add_note(order_id: str, note: str, order: Annotated[Row, the_order]) -> str:
            order.notes.append(note)
            return "noted"

        @gatehouse.tool(tier=AccessTier.WRITE,
                        authorize=permits("order", "update", owner="owner", field=lambda r: r.arguments["field"]))
        def update_order(order_id: str, field: str, value: str, order: Annotated[Row, the_order]) -> str:
            return f"{field} updated"

        @gatehouse.tool(tier=AccessTier.DESTRUCTIVE, authorize=permits("order", "cancel", owner="owner"))
        def cancel_order(order_id: str, order: Annotated[Row, the_order]) -> str:
            return f"{order.id} cancelled"

        @gatehouse.tool(tier=AccessTier.WRITE, authorize=permits("order", "refund", owner="owner", agents=False))
        def refund_order(order_id: str, order: Annotated[Row, the_order]) -> str:
            return f"{order.id} refunded"

        @gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read"), scopes={"orders:export"})
        def export_orders() -> str:
            return "exported"

    def token(self, perms, **claims) -> str:
        return self.minter.token(aud=self.url, perms=perms, org="acme", **claims)

    def agent_token(self, perms, **claims) -> str:
        return self.token(perms, client_id="support-bot", act={"sub": "agent:support-bot"}, **claims)

    def call(self, token, *steps):
        """Each (tool, arguments) as one MCP session with ``token``: the results and the gate's lines for them."""

        async def run():
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=30) as http:
                async with Client(streamable_http_client(self.url, http_client=http)) as client:
                    return [await client.call_tool(name, args) for name, args in steps]

        before = len(self.lines())
        results = anyio.run(run)
        return [(r.is_error, tool_result_text(r)) for r in results], self.lines()[before:]

    def lines(self):
        return [json.loads(line) for line in self.log.getvalue().splitlines()]


@pytest.fixture(scope="module")
def desk(tmp_path_factory):
    backend = LocalFileKeyBackend.initialise(tmp_path_factory.mktemp("desk") / "keys.json", now=int(time.time()) - 10)
    served = Desk(Minter(KeyRing(backend, retain_seconds=330, publish_lead_seconds=300)))
    with Background(served.mcp.streamable_http_app(), served.port):
        yield served


def outcomes(lines):
    return [(line["tool"], line["outcome"], line.get("reason")) for line in lines]


def test_every_gate_line_names_the_user_and_the_client_from_the_token(desk):
    (result,), (line,) = desk.call(desk.agent_token(["order.own.read"], scope="orders:read"),
                                   ("lookup_order", {"order_id": "4417"}))
    assert result[0] is False
    assert line["caller"] == {"client_id": "support-bot", "subject": "alice", "issuer": ISS, "scopes": ["orders:read"]}
    assert line["outcome"] == "ok"


def test_lookup_returns_the_record_without_the_denied_field(desk):
    """README step 5: redact() in the tool, on the SDK's token, drops cost."""
    (result,), _ = desk.call(desk.token(["order.own.read", "-order.own.read.cost"]),
                             ("lookup_order", {"order_id": "4417"}))
    record = json.loads(result[1])
    assert record["id"] == "4417" and "cost" not in record and record["total"] == 812.0


def test_someone_elses_order_is_refused_with_the_real_reason_in_the_log_only(desk):
    results, lines = desk.call(desk.token(["order.own.read"]),
                               ("lookup_order", {"order_id": "4419"}), ("lookup_order", {"order_id": "4420"}))
    assert outcomes(lines) == [
        ("lookup_order", "denied", "policy: has order.own.read; order 4419 belongs to someone else in your org"),
        ("lookup_order", "denied", "policy: has order.own.read; order 4420 belongs to someone outside your org"),
    ]
    for is_error, text in results:
        assert is_error and "not permitted" in text and "someone" not in text


def test_an_org_grant_reaches_colleagues(desk):
    _, lines = desk.call(desk.token(["order.org.read"]),
                         ("lookup_order", {"order_id": "4419"}), ("lookup_order", {"order_id": "4420"}))
    assert [line["outcome"] for line in lines] == ["ok", "denied"]


def test_a_list_returns_what_the_caller_may_see_and_the_gate_agrees(desk):
    (result,), (line,) = desk.call(desk.token(["order.own.read", "-order.own.read.cost"]), ("list_orders", {}))
    listed = json.loads(result[1])["result"]
    assert [o["id"] for o in listed] == ["4417", "4418"]
    assert all("cost" not in o for o in listed)
    assert line["outcome"] == "ok" and line["withheld"] == 0 and "scope_mismatch" not in line


def test_items_the_query_let_through_are_withheld_and_flagged(desk):
    (result,), (line,) = desk.call(desk.token(["order.org.read"]), ("list_orders", {"everything": True}))
    assert [o["id"] for o in json.loads(result[1])["result"]] == ["4417", "4418", "4419"]
    assert line["withheld"] == 1 and line["scope_mismatch"] is True


def test_a_list_needs_the_action_at_some_scope(desk):
    _, (line,) = desk.call(desk.token(["invoice.own.read"]), ("list_orders", {}))
    assert line["reason"] == "policy: no grant for order.*.read"


def test_a_write_on_your_own_record(desk):
    results, lines = desk.call(desk.token(["order.own.note"]), ("add_note", {"order_id": "4417", "note": "hi"}),
                               ("add_note", {"order_id": "4419", "note": "hi"}))
    assert outcomes(lines) == [
        ("add_note", "ok", None),
        ("add_note", "denied", "policy: has order.own.note; order 4419 belongs to someone else"),
    ]
    assert lines[0]["consistency"] == "conditional"


def test_a_field_named_in_the_arguments_is_checked(desk):
    _, lines = desk.call(
        desk.token(["order.own.update", "-order.own.update.cost"]),
        ("update_order", {"order_id": "4417", "field": "status", "value": "held"}),
        ("update_order", {"order_id": "4417", "field": "cost", "value": "1"}),
        ("update_order", {"order_id": "4417", "field": "createdAt", "value": "x"}),
    )
    assert outcomes(lines) == [
        ("update_order", "ok", None),
        ("update_order", "denied", "policy: -order.own.update.cost denies order.own.update.cost on order 4417"),
        ("update_order", "denied", "policy: the requested field 'createdAt' can't be a permission segment"),
    ]


def test_a_pinned_token_does_one_thing_on_one_order(desk):
    """The order desk example's last three calls, on the real gate."""
    pin = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]
    token = desk.agent_token(["order.own.cancel"], authorization_details=pin)
    before = len(desk.approvals)
    results, lines = desk.call(token, ("cancel_order", {"order_id": "4417"}), ("lookup_order", {"order_id": "4418"}),
                               ("cancel_order", {"order_id": "4418"}))
    assert outcomes(lines) == [
        ("cancel_order", "denied", "policy: token is pinned to order 4418; this is order 4417"),
        ("lookup_order", "denied", "policy: no grant for order.own.read"),
        ("cancel_order", "ok", None),
    ]
    assert results[2][0] is False and "4418 cancelled" in results[2][1]
    (approval,) = desk.approvals[before:]
    assert (approval.caller.subject, approval.caller.client_id, approval.caller.issuer) == ("alice", "support-bot", ISS)


def test_a_pinned_token_cant_list(desk):
    pin = [{"type": "order", "identifier": "4418", "actions": ["read"]}]
    _, (line,) = desk.call(desk.token(["order.own.read"], authorization_details=pin), ("list_orders", {}))
    assert line["reason"] == "policy: token is pinned to order 4418; it can't act on a list"


def test_a_pin_for_another_action_names_nothing_here(desk):
    pin = [{"type": "order", "identifier": "4417", "actions": ["read"]}]
    _, (line,) = desk.call(desk.token(["order.own.read", "order.own.note"], authorization_details=pin),
                           ("add_note", {"order_id": "4417", "note": "x"}))
    assert line["reason"] == "policy: token is pinned by authorization_details and names no order note"


def test_agents_false_refuses_an_agent_and_lets_the_user_in(desk):
    _, agent = desk.call(desk.agent_token(["order.own.refund"]), ("refund_order", {"order_id": "4417"}))
    _, user = desk.call(desk.token(["order.own.refund"]), ("refund_order", {"order_id": "4417"}))
    assert outcomes(agent) == [("refund_order", "denied", "policy: agent:support-bot acting for the user may not "
                                                          "refund this order; the user must do it directly")]
    assert outcomes(user) == [("refund_order", "ok", None)]


def test_the_tokens_oauth_scopes_reach_the_gates_scope_check(desk):
    _, without = desk.call(desk.token(["order.own.read"], scope="orders:read"), ("export_orders", {}))
    _, with_it = desk.call(desk.token(["order.own.read"], scope="orders:read orders:export"), ("export_orders", {}))
    assert outcomes(without) == [("export_orders", "denied", "missing scope: orders:export")]
    assert outcomes(with_it) == [("export_orders", "ok", None)]


def test_a_token_the_verifier_refuses_never_reaches_the_gate(desk):
    before = len(desk.lines())
    for token in (desk.minter.token(aud="https://other.example.com/mcp"), desk.token(["*"], exp=0), "garbage"):
        r = httpx2.post(desk.url, json={}, headers={"Authorization": f"Bearer {token}",
                                                    "Accept": "application/json, text/event-stream"})
        assert r.status_code == 401
        assert "resource_metadata=" in r.headers["www-authenticate"]
    assert len(desk.lines()) == before


def test_on_stdio_the_local_caller_has_no_permissions():
    """A declared local caller has no token, so permits() refuses it and says why."""
    log = io.StringIO()
    mcp = MCPServer("stdio")
    gatehouse = Gatehouse(mcp, audit=AuditLog(stream=log), local_caller=Caller(client_id="cli", subject="alice"))

    @gatehouse.tool(tier=AccessTier.READ, authorize=permits("order", "read", owner="owner"))
    def lookup_order(order_id: str, order: Annotated[Order, Load(lambda order_id: MINE)]) -> str:
        return "seen"

    async def run():
        async with Client(mcp) as client:
            return await client.call_tool("lookup_order", {"order_id": "4417"})

    assert anyio.run(run).is_error
    (line,) = [json.loads(x) for x in log.getvalue().splitlines()]
    assert line["caller"]["source"] == "local"
    assert line["reason"] == "policy: no gatehouse-issuer permissions on this caller (no perms claim)"
