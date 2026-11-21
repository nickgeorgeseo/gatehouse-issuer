"""The order_desk_http example, over real HTTP: the issuer and
mcp-gatehouse's demo order desk on streamable HTTP, an agent backend
exchanging alice's token and calling the tools."""

from __future__ import annotations

import json

import pytest

from examples.order_desk_http.run import run


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    return run(workdir=tmp_path_factory.mktemp("demo"), approve="yes", quiet=True)


def lines(demo, tool=None):
    return [line for line in demo["gatehouse"] if tool is None or line["tool"] == tool]


def test_the_users_own_token_is_refused_at_the_mcp_server(demo):
    """It was minted for the agent backend, so the order desk won't take it:
    the agent can't just forward it (no token passthrough)."""
    assert demo["forwarded_status"] == 401


def test_every_gatehouse_line_names_the_user_and_the_agent_client(demo):
    for line in demo["gatehouse"]:
        assert line["caller"]["subject"] == "alice"
        assert line["caller"]["client_id"] == "support-bot"
        assert line["caller"]["issuer"].startswith("http://127.0.0.1:")
        assert "source" not in line["caller"]  # a verified token, not a declared local caller


CANCEL_4418 = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]


def test_the_issuer_line_ties_user_client_and_agent_together(demo):
    signed_in, picked, *exchanges = demo["issuer"]
    assert signed_in["event"] == "token_issued" and signed_in["sub"] == "alice" and signed_in["client_id"] == "web"
    assert picked["event"] == "token_issued" and picked["grant"] == "refresh_token"
    assert picked["authorization_details"] == CANCEL_4418 and picked["sid"] == signed_in["sid"]
    assert len(exchanges) == 3
    for line in exchanges:
        assert line["event"] == "token_exchanged"
        assert line["sub"] == "alice"
        assert line["client_id"] == "support-bot"
        assert line["act"] == {"sub": "agent:support-bot"}
        assert line["subject_client_id"] == "web"
        assert line["sid"] == signed_in["sid"]
        assert line["dev"] is True
    work, injected, task = exchanges
    assert work["subject_jti"] == injected["subject_jti"] == signed_in["jti"]
    assert work["needs_user_pin"] == injected["needs_user_pin"] == ["order.*.cancel"]
    assert injected["pinned_by"] == "agent"
    assert task["subject_jti"] == picked["jti"]
    assert task["pinned_by"] == "user" and task["authorization_details"] == CANCEL_4418 and "needs_user_pin" not in task


def test_the_agent_sees_only_alices_orders_and_no_internal_fields(demo):
    listed = demo["steps"][0]
    assert listed.tool == "list_orders" and not listed.error
    orders = json.loads(listed.text)["result"]
    assert {o["id"] for o in orders} == {"4417", "4418", "4419"}
    assert all("version" not in o for o in orders)  # -order.own.read.version, redacted
    (line,) = lines(demo, "list_orders")
    assert line["outcome"] == "ok" and line["withheld"] == 0  # the query and the policy agree


def test_someone_elses_order_is_refused_with_the_real_reason(demo):
    (lookup,) = [l for l in demo["gatehouse"] if l.get("arguments", {}).get("order_id") == "4420"]
    assert lookup["outcome"] == "denied"
    assert lookup["reason"] == "policy: has order.own.read; order 4420 belongs to someone else"
    # The model is told only that it isn't permitted.
    step = next(s for s in demo["steps"] if s.arguments.get("order_id") == "4420")
    assert step.error and "not permitted" in step.text and "someone else" not in step.text


def test_a_pin_the_agent_chooses_cancels_nothing(demo):
    """needs_user_pin: a prompt-injected "cancel 4417 too" gets a token with no cancel at all."""
    injected = demo["gatehouse"][-4]
    assert injected["tool"] == "cancel_order" and injected["arguments"] == {"order_id": "4417"}
    assert injected["reason"] == "policy: no grant for order.own.cancel"


def test_the_pin_alice_chose_does_one_thing_on_one_order(demo):
    pinned = [line for line in demo["gatehouse"][-3:]]
    assert pinned[0]["reason"] == "policy: token is pinned to order 4418; this is order 4417"
    assert pinned[1]["reason"] == "policy: no grant for order.own.read"
    assert pinned[2]["tool"] == "cancel_order" and pinned[2]["outcome"] == "ok"
    assert pinned[2]["arguments"] == {"order_id": "4418"}


def test_writes_ran(demo):
    (note,) = lines(demo, "add_note")
    assert note["outcome"] == "ok" and note["consistency"] == "conditional"
