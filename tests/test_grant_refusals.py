"""The /token grants' refusals that test_server.py doesn't walk through:
each one's error, its description, and the audit line it leaves."""

from __future__ import annotations

import json
import time

import pytest

from gatehouse_issuer.server.membership import Member

from .authorize_support import PARTNER_CB, Flow, authorize_overrides
from .server_support import ACCESS, AGENT_AUD, API, ASSERTION, EXCHANGE, ID_TOKEN, JWT, MCP, Harness
from .support import Clock

REFRESH_TYPE = "urn:ietf:params:oauth:token-type:refresh_token"


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def ok(response):
    assert response.status_code == 200, response.text
    return response.json()


def refused(h, response, status=400):
    """The error and its description, and the one ``token_refused`` line."""
    assert response.status_code == status, response.text
    body = response.json()
    (line,) = h.events("token_refused")
    assert line["reason"] == f"{body['error']}: {body['error_description']}"
    return body["error"], body["error_description"], line


def exchange(h, **form):
    return h.post("/token", {"grant_type": EXCHANGE, **form})


# --- the token exchange: what's asked for ------------------------------------------------------


@pytest.mark.parametrize("requested", [REFRESH_TYPE, ID_TOKEN, JWT, "urn:example:saml2"])
def test_only_access_tokens_are_issued(h, requested):
    code, description, line = refused(h, h.sign_in(requested_token_type=requested))
    assert code == "invalid_request"
    assert description == "only access tokens are issued (requested_token_type ...:access_token)"
    assert line["grant"] == "token_exchange"


def test_asking_for_an_access_token_by_name_is_fine(h):
    user = ok(h.sign_in(requested_token_type=ACCESS))
    assert user["issued_token_type"] == ACCESS
    agent = ok(h.agent_exchange(user["access_token"], requested_token_type=ACCESS))
    assert agent["issued_token_type"] == ACCESS


@pytest.mark.parametrize("kind", [JWT, REFRESH_TYPE, "urn:ietf:params:oauth:token-type:saml2"])
def test_a_subject_token_type_that_isnt_an_id_or_access_token(h, kind):
    code, description, _ = refused(h, h.sign_in(subject_token_type=kind))
    assert code == "invalid_request"
    assert description == (
        "subject_token_type must be urn:ietf:params:oauth:token-type:id_token (sign-in) "
        "or urn:ietf:params:oauth:token-type:access_token (an agent acting for the user)"
    )


def test_subject_token_type_is_required(h):
    code, description, _ = refused(h, h.sign_in(subject_token_type=""))
    assert (code, description) == ("invalid_request", "subject_token_type is required")


# --- sign-in -----------------------------------------------------------------------------------


def test_sign_in_is_for_public_clients_only(h):
    code, description, _ = refused(h, h.sign_in(client_assertion=h.assertion("billing"),
                                                client_assertion_type=ASSERTION))
    assert code == "invalid_request"
    assert description == "sign-in is for public clients: send client_id and no client_assertion"


def test_sign_in_takes_no_authorization_details(h):
    details = json.dumps([{"type": "order", "actions": ["read"]}])
    code, description, _ = refused(h, h.sign_in(authorization_details=details))
    assert code == "invalid_request"
    assert description == "authorization_details is for a refresh or an agent's exchange, not sign-in"


def test_sign_in_takes_no_actor_token_type_either(h):
    code, description, _ = refused(h, h.sign_in(actor_token_type=JWT))
    assert (code, description) == ("invalid_request", "a sign-in exchange takes no actor_token")


def test_audience_names_the_resource_too(h):
    """RFC 8693's ``audience`` works as ``resource`` does, and the two may agree."""
    body = ok(h.sign_in(resource="", audience=AGENT_AUD))
    assert h.validator(AGENT_AUD).verify(body["access_token"]).subject == "alice"
    assert h.sign_in(audience=AGENT_AUD).status_code == 200


def test_audience_and_resource_that_disagree_are_refused(h):
    code, description, line = refused(h, h.sign_in(audience=API))
    assert (code, description) == ("invalid_target", "ask for exactly one resource per token")
    assert line["client_id"] == "web" and line["grant"] == "id_token"


@pytest.mark.parametrize("resource,description", [
    ("", "resource is required: the URL of the service the token is for"),
    (MCP, "this client may not get tokens for that resource"),
    ("https://elsewhere.example.com", "this client may not get tokens for that resource"),
])
def test_the_resource_refusals_say_what_to_fix(h, resource, description):
    code, said, _ = refused(h, h.sign_in(resource=resource))
    assert (code, said) == ("invalid_target", description)


# --- an agent's exchange -----------------------------------------------------------------------


@pytest.fixture
def user(h):
    return ok(h.sign_in())["access_token"]


def agent_form(h, user, **changes):
    form = {"subject_token": user, "subject_token_type": ACCESS, "actor_token": h.assertion(),
            "actor_token_type": JWT, "resource": MCP, **changes}
    return {k: v for k, v in form.items() if v is not None}


def test_an_agent_must_send_its_actor_token(h, user):
    for missing in ({"actor_token": None}, {"actor_token": ""}):
        h.audit.clear()
        code, description, line = refused(h, exchange(h, **agent_form(h, user, **missing)))
        assert code == "invalid_request"
        assert description == "an agent's exchange needs its actor_token (a JWT it signs with its own key)"
        assert line["grant"] == "token_exchange" and "client_id" not in line


@pytest.mark.parametrize("kind", [None, ACCESS, ID_TOKEN, "urn:ietf:params:oauth:token-type:jwt "])
def test_the_actor_token_must_be_typed_as_a_jwt(h, user, kind):
    code, description, _ = refused(h, exchange(h, **agent_form(h, user, actor_token_type=kind)))
    assert (code, description) == ("invalid_request", "actor_token_type must be urn:ietf:params:oauth:token-type:jwt")


def test_an_agent_authenticates_with_its_actor_token_only(h, user):
    form = agent_form(h, user, client_assertion=h.assertion(), client_assertion_type=ASSERTION)
    code, description, _ = refused(h, exchange(h, **form))
    assert code == "invalid_request"
    assert description == "an agent authenticates with its actor_token, not client_assertion"


def test_client_id_must_match_the_actor_token(h, user):
    code, description, line = refused(h, h.agent_exchange(user, client_id="web"), 401)
    assert (code, description) == ("invalid_client", "client_id doesn't match the actor_token")
    assert line["grant"] == "agent_exchange" and line["client_id"] == "support-bot"
    assert ok(h.agent_exchange(user, client_id="support-bot"))["issued_token_type"] == ACCESS


def test_an_unknown_agent_is_named_in_the_audit_line(h, user):
    code, description, line = refused(h, h.agent_exchange(user, actor_token=h.assertion("ghost-bot", key=h.agent_key)),
                                      401)
    assert (code, description) == ("invalid_client", "unknown agent")
    assert line["client_id"] == "ghost-bot"


def test_a_subject_token_from_another_issuer(h, minter):
    code, description, line = refused(h, h.agent_exchange(minter.token()))
    assert (code, description) == ("invalid_grant", "the subject token was refused: unknown kid")
    assert line["client_id"] == "support-bot"


def test_a_subject_token_that_lapses_inside_the_leeway_gets_nothing(tmp_path):
    """The validator lets a token 30 s past its ``exp`` through, but an agent
    token can't outlive the user's, so there's nothing left to issue."""
    clock = Clock()
    h = Harness(tmp_path, clock=clock)
    user = ok(h.sign_in())["access_token"]
    clock.now += 300 + 10
    now = int(clock.now)
    actor = h.assertion(iat=now, exp=now + 60)
    code, description, line = refused(h, h.agent_exchange(user, actor_token=actor))
    assert (code, description) == ("invalid_grant", "the subject token has expired")
    assert line["sub"] == "alice" and line["client_id"] == "support-bot" and line["subject_client_id"] == "web"
    assert h.events("token_exchanged") == []


# --- members kept in the store -----------------------------------------------------------------


@pytest.fixture
def stored(tmp_path):
    """The usual harness, with members in the store (B19) and alice in it."""
    h = Harness(tmp_path, overrides={"membership": "store", "members": []})
    h.issuer.members.put_member(Member("alice", "fb-alice", ("buyers",), "acme"), now=int(time.time()))
    return h


def test_an_agent_gets_nothing_for_a_member_gone_from_the_store(stored):
    user = ok(stored.sign_in())["access_token"]
    assert stored.issuer.members.delete_member("alice")
    code, description, line = refused(stored, stored.agent_exchange(user))
    assert (code, description) == ("invalid_grant", "the user is no longer a member")
    assert line["sub"] == "alice" and line["client_id"] == "support-bot" and line["sid"]


def test_a_refresh_ends_the_session_of_a_member_gone_from_the_store(stored):
    body = ok(stored.sign_in())
    assert stored.issuer.members.delete_member("alice")
    response = stored.refresh(body["refresh_token"])
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_grant", "error_description": "this user is no longer a member"}
    (revoked,) = stored.events("session_revoked")
    assert revoked["reason"] == "member removed" and revoked["sub"] == "alice" and revoked["client_id"] == "web"
    assert stored.events("token_refused") == [], "one line per refusal: the revocation"
    # Back in the store, she still has to sign in again.
    stored.issuer.members.put_member(Member("alice", "fb-alice", ("buyers",), "acme"), now=int(time.time()))
    assert stored.refresh(body["refresh_token"]).status_code == 400
    assert stored.agent_exchange(body["access_token"]).json()["error_description"] == "the user's session has ended"


# --- client_credentials ------------------------------------------------------------------------


def client_credentials(h, assertion, **extra):
    return h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                             "client_assertion": assertion, "resource": API, **extra})


def test_a_public_client_cant_use_client_credentials(h):
    code, description, line = refused(h, client_credentials(h, h.assertion("web", key=h.service_key)))
    assert (code, description) == ("unauthorized_client", "only service clients may use client_credentials")
    assert line["grant"] == "client_credentials" and line["client_id"] == "web"


def test_an_agent_isnt_a_client_for_client_credentials(h):
    code, description, line = refused(h, client_credentials(h, h.assertion("support-bot")), 401)
    assert (code, description) == ("invalid_client", "unknown client")
    assert line["client_id"] == "support-bot"


def test_client_id_must_match_the_client_assertion(h):
    code, description, line = refused(h, client_credentials(h, h.assertion("billing"), client_id="web"), 401)
    assert (code, description) == ("invalid_client", "client_id doesn't match the client_assertion")
    assert line["client_id"] == "billing"
    assert client_credentials(h, h.assertion("billing"), client_id="billing").status_code == 200


def test_client_credentials_names_the_assertion_type_it_needs(h):
    code, description, _ = refused(h, h.post("/token", {"grant_type": "client_credentials", "client_id": "billing",
                                                        "resource": API}), 401)
    assert code == "invalid_client"
    assert description == f"authenticate with private_key_jwt: client_assertion_type={ASSERTION} and client_assertion"


# --- authorization_code ------------------------------------------------------------------------


@pytest.fixture
def flow(tmp_path):
    return Flow(Harness(tmp_path, overrides=authorize_overrides()))


def issued_code(flow):
    page, verifier = flow.sign_in()
    return flow.returned(page)["code"], verifier


def test_a_code_refused_once_is_spent(flow):
    """A redemption that fails after the code was looked up still uses it:
    the retry is reuse, though there's no session to revoke yet."""
    code, verifier = issued_code(flow)
    wrong = flow.redeem(code, verifier, redirect_uri="https://partner.example.com/other")
    assert wrong.json()["error_description"] == "redirect_uri isn't the one this code was issued for"
    retry = flow.redeem(code, verifier)
    assert retry.status_code == 400
    assert retry.json() == {"error": "invalid_grant",
                            "error_description": "the authorization code is invalid, expired or already used"}
    (reuse,) = flow.h.events("code_reuse_detected")
    assert reuse["client_id"] == "partner" and reuse["grant"] == "authorization_code"
    assert flow.h.events("session_revoked") == []
    assert len(flow.h.events("token_refused")) == 1, "the retry is written once, as reuse"


def test_a_resource_taken_from_the_client_after_the_code_was_issued(flow):
    code, verifier = issued_code(flow)
    flow.h.edit_config(lambda raw: raw["clients"]["partner"].__setitem__("audiences", [API]))
    response = flow.redeem(code, verifier)
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_target",
                               "error_description": "this client may no longer get tokens for that resource"}
    line = flow.h.events("token_refused")[-1]
    assert line["client_id"] == "partner" and line["sub"] == "alice"


class RetriedDuringRedemption:
    """The store, with someone trying the same code again just before the
    first redemption notes the session it started."""

    def __init__(self, store):
        self._store = store

    def __getattr__(self, name):
        return getattr(self._store, name)

    def bind_code_session(self, code, sid):
        self.retried = self._store.redeem_code(code, now=int(time.time()))
        return self._store.bind_code_session(code, sid)


def test_a_code_retried_during_its_redemption_ends_the_session_it_started(flow):
    code, verifier = issued_code(flow)
    store = RetriedDuringRedemption(flow.h.issuer.authorizations)
    flow.h.issuer.authorizations = store
    response = flow.redeem(code, verifier)
    assert store.retried.status == "reused"
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_grant",
                               "error_description": "the authorization code is invalid, expired or already used"}
    (revoked,) = flow.h.events("session_revoked")
    assert revoked["reason"] == "authorization code reuse" and revoked["sub"] == "alice"
    (line,) = flow.h.events("token_refused")
    assert line["reason"] == "invalid_grant: code reused during redemption"
    assert line["sid"] == revoked["sid"] and line["client_id"] == "partner"
    assert flow.h.issuer.sessions.session(revoked["sid"]).revoked_at is not None


def test_a_partner_code_carries_its_redirect(flow):
    """The happy path the refusals above stray from, for contrast."""
    code, verifier = issued_code(flow)
    body = ok(flow.redeem(code, verifier, redirect_uri=PARTNER_CB))
    assert body["refresh_token"].startswith("gir_")
