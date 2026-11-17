"""Phase 2, step 3: /authorize with PKCE, consent and the authorization_code
grant (B14 to B16, B23, B24, and the RFC defaults in the design doc)."""

from __future__ import annotations

import html
import json
import urllib.parse

import pytest

from gatehouse_issuer.client import make_client_assertion
from gatehouse_issuer.keys import generate_es256

from .authorize_support import (
    CIMD_CB,
    CIMD_URL,
    HANDOFF,
    PARTNER_CB,
    SPA_CB,
    Flow,
    authorize_overrides,
    cimd_document,
    pkce,
)
from .server_support import API, ISSUER, MCP, TOKEN, Harness, jwk_for


class Clock:
    def __init__(self):
        import time

        self.now = time.time()

    def __call__(self):
        return self.now


@pytest.fixture
def flow(tmp_path):
    return Flow(Harness(tmp_path, overrides=authorize_overrides()))


def make_flow(tmp_path, clock=None, **extra):
    return Flow(Harness(tmp_path, overrides=authorize_overrides(**extra), clock=clock))


# --- metadata -----------------------------------------------------------------------------------


def test_metadata_advertises_the_code_flow(flow):
    meta = flow.h.http.get("/.well-known/oauth-authorization-server").json()
    assert meta["authorization_endpoint"] == ISSUER + "/authorize"
    assert meta["response_types_supported"] == ["code"]
    assert meta["response_modes_supported"] == ["query"]
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["authorization_response_iss_parameter_supported"] is True
    assert meta["client_id_metadata_document_supported"] is True
    assert meta["scopes_supported"] == ["orders:read", "orders:write"]
    assert "authorization_code" in meta["grant_types_supported"]
    assert "registration_endpoint" not in meta, "no dynamic client registration (B16)"


def test_without_a_login_there_is_no_authorize(tmp_path):
    h = Harness(tmp_path)
    meta = h.http.get("/.well-known/oauth-authorization-server").json()
    assert "authorization_endpoint" not in meta and meta["response_types_supported"] == []
    assert "authorization_code" not in meta["grant_types_supported"]
    assert h.http.get("/authorize").status_code == 404


def test_cimd_is_advertised_only_when_the_policy_allows_it(tmp_path):
    f = make_flow(tmp_path, client_metadata={})
    assert f.h.http.get("/.well-known/oauth-authorization-server").json()["client_id_metadata_document_supported"] is False


# --- a client that isn't first-party ----------------------------------------------------------


def test_a_partner_signs_alice_in_with_consent(flow):
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    page = flow.resume(flow.complete(handle))
    assert page.status_code == 200
    assert "Allow Partner Desk?" in page.text and "partner.example.com" in page.text
    assert "order.own.read" in page.text and "order.own.cancel" not in page.text
    assert "Registered with this issuer" in page.text
    back = flow.returned(flow.consent(handle))
    assert back["_to"] == PARTNER_CB and back["state"] == "st-123" and back["iss"] == ISSUER
    assert back["code"].startswith("gic_")

    r = flow.redeem(back["code"], verifier)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "Bearer" and body["scope"] == "orders:read" and body["refresh_token"]
    assert r.headers["cache-control"] == "no-store"
    token = flow.h.validator(MCP).verify(body["access_token"])
    assert token.subject == "alice" and token.client_id == "partner"
    assert token.act == {"sub": "client:partner"}, "an MCP client acting for alice (B15)"
    # alice's permissions ∩ the scope's ceiling ∩ the client's ceiling; her own denial still applies.
    assert token.perms.allows("order.own.read") and not token.perms.allows("order.own.read.cost")
    assert not token.perms.allows("order.own.cancel") and not token.perms.allows("order.own.note")


def test_a_second_scope_widens_only_up_to_the_clients_ceiling(flow):
    body = flow.tokens(scope="orders:read orders:write")
    perms = flow.h.validator(MCP).verify(body["access_token"]).perms
    assert perms.allows("order.own.note"), "orders:write's ceiling, inside the client's ceiling"
    assert not perms.allows("order.own.cancel"), "orders:write would allow it, the client's ceiling doesn't"


def test_refresh_keeps_the_ceilings_and_the_act(flow):
    body = flow.tokens()
    sid = flow.h.validator(MCP).verify(body["access_token"]).claims["sid"]
    assert flow.h.issuer.sessions.session(sid).origin == "authorization_code"
    r = flow.h.refresh(body["refresh_token"], client_id="partner", resource=MCP)
    assert r.status_code == 200, r.text
    token = flow.h.validator(MCP).verify(r.json()["access_token"])
    assert token.act == {"sub": "client:partner"} and not token.perms.allows("order.own.cancel")


def test_refresh_uses_the_clients_own_idle_lifetime(tmp_path):
    clock = Clock()
    f = make_flow(tmp_path, clock=clock)
    body = f.tokens()
    clock.now += 3601  # past the issuer's 1-hour idle default
    r = f.h.refresh(body["refresh_token"], client_id="partner")
    assert r.status_code == 200, "the partner's refresh_idle_seconds is 7200 (B17)"
    clock.now += 7201
    assert f.h.refresh(r.json()["refresh_token"], client_id="partner").status_code == 400


def test_consent_is_remembered(flow):
    flow.tokens()
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    back = flow.returned(flow.resume(flow.complete(handle)))
    assert "code" in back, "no second consent page for the same client, resource and scope"
    assert flow.h.events("consent_granted")[0]["reason"] == "remembered for 30 days"


def test_consent_for_fewer_scopes_is_covered_but_not_more(flow):
    flow.tokens(scope="orders:read orders:write")
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge, scope="orders:read"))
    assert "code" in flow.returned(flow.resume(flow.complete(handle)))


def test_asking_for_more_than_was_consented_asks_again(flow):
    flow.tokens(scope="orders:read")
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge, scope="orders:read orders:write"))
    page = flow.resume(flow.complete(handle))
    assert page.status_code == 200 and "Allow Partner Desk?" in page.text


def test_consent_days_0_asks_every_time(tmp_path):
    f = make_flow(tmp_path, authorize={"consent_days": 0})
    f.tokens()
    _, challenge = pkce()
    handle = f.handle_from_handoff(f.authorize(challenge=challenge))
    assert "Allow Partner Desk?" in f.resume(f.complete(handle)).text
    assert f.h.issuer.sessions.consents(now=f.h.issuer.now()) == []


def test_denying_consent_goes_back_with_access_denied(flow):
    page, _ = flow.sign_in(decision="deny")
    back = flow.returned(page)
    assert back["error"] == "access_denied" and back["state"] == "st-123" and back["iss"] == ISSUER
    assert "code" not in back
    assert flow.h.events("consent_denied")[0]["sub"] == "alice"


def test_no_scope_from_a_partner_is_invalid_scope(flow):
    _, challenge = pkce()
    back = flow.returned(flow.authorize(challenge=challenge, scope=None))
    assert back["error"] == "invalid_scope" and "at least one scope" in back["error_description"]


def test_default_scopes_apply_when_none_are_asked_for(tmp_path):
    f = make_flow(tmp_path, authorize={"default_scopes": ["orders:read"]})
    body = f.tokens(scope=None)
    assert body["scope"] == "orders:read"


# --- a first-party client -----------------------------------------------------------------------


def test_a_first_party_client_gets_the_phase_1_token(flow):
    body = flow.tokens("spa", SPA_CB, scope=None, resource=API)
    token = flow.h.validator(API).verify(body["access_token"])
    assert token.act is None and token.client_id == "spa"
    assert token.perms.allows("order.own.cancel") and token.perms.allows("invoice.own.read"), "full permissions (B23)"
    assert "scope" not in body
    assert flow.h.events("consent_granted") == [], "no consent screen"


def test_a_first_party_client_still_cant_ask_for_scopes_it_may_not_have(flow):
    _, challenge = pkce()
    back = flow.returned(flow.authorize("spa", SPA_CB, scope="orders:write", challenge=challenge, resource=API))
    assert back["error"] == "invalid_scope"


# --- errors that never redirect ----------------------------------------------------------------


@pytest.mark.parametrize("params,text", [
    ({"client_id": None}, "no client_id"),
    ({"client_id": "nobody"}, "isn't registered"),
    ({"client_id": "web"}, "isn't registered"),  # a phase 1 client with no redirect URIs
    ({"redirect_uri": None}, "no redirect_uri"),
    ({"redirect_uri": "https://evil.example/cb"}, "hasn't registered"),
    ({"redirect_uri": PARTNER_CB + "/"}, "hasn't registered"),
    ({"state": "x" * 1025}, "too long"),
    ({"client_id": "https://unknown.example.com/c.json"}, "can't sign in here"),
])
def test_bad_clients_and_redirects_get_a_page_not_a_redirect(flow, params, text):
    _, challenge = pkce()
    r = flow.authorize(challenge=challenge, **params)
    assert r.status_code == 400, r.text
    assert "location" not in r.headers
    assert text in html.unescape(r.text)
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'none'" in r.headers["content-security-policy"]


def test_a_repeated_parameter_is_a_page(flow):
    r = flow.browser.get("/authorize?client_id=partner&client_id=spa")
    assert r.status_code == 400 and "more than once" in r.text


# --- errors that go back to the client ---------------------------------------------------------


@pytest.mark.parametrize("params,error,text", [
    ({"response_type": "token"}, "unsupported_response_type", "response_type=code"),
    ({"code_challenge": None}, "invalid_request", "PKCE is required"),
    ({"code_challenge_method": "plain"}, "invalid_request", "PKCE is required"),
    ({"code_challenge": "short"}, "invalid_request", "isn't a valid S256"),
    ({"response_mode": "fragment"}, "invalid_request", "response_mode=query"),
    ({"request": "eyJ..."}, "invalid_request", "request objects"),
    ({"prompt": "none"}, "login_required", "can't sign in without"),
    ({"resource": None}, "invalid_target", "exactly one resource"),
    ({"resource": [MCP, API]}, "invalid_target", "exactly one resource"),
    ({"resource": API}, "invalid_target", "may not get tokens"),
    ({"scope": "orders:admin"}, "invalid_scope", "orders:admin"),
])
def test_bad_requests_go_back_with_an_error(flow, params, error, text):
    _, challenge = pkce()
    args = {"challenge": challenge, **{k: v for k, v in params.items() if k != "code_challenge"}}
    if "code_challenge" in params:
        args["challenge"] = params["code_challenge"]
    back = flow.returned(flow.authorize(**args))
    assert back["_to"] == PARTNER_CB
    assert back["error"] == error and text in back["error_description"]
    assert back["state"] == "st-123" and back["iss"] == ISSUER
    assert flow.h.events("authorize_refused")[-1]["client_id"] == "partner"


def test_without_state_none_comes_back(flow):
    _, challenge = pkce()
    back = flow.returned(flow.authorize(challenge=challenge, state=None, response_type="token"))
    assert "state" not in back and back["iss"] == ISSUER


# --- the browser binding -----------------------------------------------------------------------


def test_the_binding_cookie(flow):
    _, challenge = pkce()
    r = flow.authorize(challenge=challenge)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-gi_authz=")
    for attribute in ("HttpOnly", "Secure", "Path=/", "SameSite=lax", "Max-Age=600"):
        assert attribute.lower() in cookie.lower()
    assert "domain" not in cookie.lower()


def test_another_browser_cant_continue_the_sign_in(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    done = flow.complete(handle)
    other = flow.new_browser()
    r = flow.resume(done, browser=other)
    assert r.status_code == 403 and "another browser" in r.text


def test_consent_must_come_from_the_issuers_own_page(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    flow.resume(flow.complete(handle))
    assert flow.consent(handle, origin=None).status_code == 403
    assert flow.consent(handle, origin="https://evil.example").status_code == 403
    assert flow.consent(handle, origin=None, site="cross-site").status_code == 403
    back = flow.returned(flow.consent(handle, origin=None, site="same-origin"))
    assert "code" in back


def test_consent_from_another_browser_is_refused(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    flow.resume(flow.complete(handle))
    assert flow.consent(handle, browser=flow.new_browser()).status_code == 403


def test_a_consent_post_works_once(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    flow.resume(flow.complete(handle))
    assert "code" in flow.returned(flow.consent(handle))
    r = flow.consent(handle)
    assert r.status_code == 400 and "already used" in r.text


def test_a_pending_request_expires_after_ten_minutes(tmp_path):
    clock = Clock()
    f = make_flow(tmp_path, clock=clock)
    _, challenge = pkce()
    handle = f.handle_from_handoff(f.authorize(challenge=challenge))
    clock.now += 601
    r = f.complete(handle)
    assert r.status_code == 400 and "expired" in r.text


# --- the hand-off page ------------------------------------------------------------------------


def test_the_handoff_must_come_from_the_sign_in_pages_origin(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    for origin in (None, "https://evil.example", "https://app.example.com.evil.net"):
        r = flow.complete(handle, origin=origin)
        assert r.status_code == 403, origin


def test_a_bad_id_token_goes_back_as_access_denied(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    back = flow.returned(flow.complete(handle, id_token="not.a.token"))
    assert back["_to"] == PARTNER_CB and back["error"] == "access_denied" and "refused" in back["error_description"]


def test_a_user_who_isnt_a_member_is_refused(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    back = flow.returned(flow.resume(flow.complete(handle, sub="fb-stranger")))
    assert back["error"] == "access_denied" and "isn't a member" in back["error_description"]


def test_admission_hooks_run_at_sign_in(tmp_path):
    from gatehouse_issuer.server import Admit, Reject

    def agreement(claims, member, stage):
        assert stage == "login" and set(claims) == {"iss", "sub", "agreement_version"}
        return Admit() if claims.get("agreement_version", 0) >= 3 else Reject("buyer agreement v3 not signed")

    f = Flow(Harness(tmp_path, overrides=authorize_overrides(), hooks=[agreement]))
    _, challenge = pkce()
    handle = f.handle_from_handoff(f.authorize(challenge=challenge))
    back = f.returned(f.resume(f.complete(handle, agreement_version=2, email="a@example.com")))
    assert back["error"] == "access_denied" and back["error_description"] == "buyer agreement v3 not signed"
    assert f.h.events("admission_rejected")[0]["grant"] == "authorization_code"


def test_a_handoff_completes_once(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    assert flow.complete(handle).status_code == 303
    r = flow.complete(handle, sub="fb-dana")
    assert r.status_code == 400 and "already used" in r.text


def test_the_handoff_handle_is_in_the_fragment(flow):
    _, challenge = pkce()
    r = flow.authorize(challenge=challenge)
    location = r.headers["location"]
    assert "?" not in location.split("#")[0][len(HANDOFF):], "nothing in the query a server could log"
    assert r.headers["referrer-policy"] == "no-referrer"


# --- the code ----------------------------------------------------------------------------------


@pytest.fixture
def code(flow):
    page, verifier = flow.sign_in()
    return flow.returned(page)["code"], verifier


@pytest.mark.parametrize("change,error,text", [
    ({"code_verifier": "x" * 43}, "invalid_grant", "code_verifier doesn't match"),
    ({"redirect_uri": "https://partner.example.com/other"}, "invalid_grant", "redirect_uri"),
    ({"resource": None}, "invalid_target", "same single resource"),
    ({"resource": API}, "invalid_target", "same single resource"),
    ({"client_id": "spa"}, "invalid_grant", "invalid, expired or already used"),
    ({"client_id": "nobody"}, "invalid_client", "unknown client"),
    ({"code": "gic_nope"}, "invalid_grant", "invalid, expired or already used"),
    ({"code_verifier": "short"}, "invalid_request", "43 to 128"),
])
def test_a_code_is_bound_to_its_request(flow, code, change, error, text):
    value, verifier = code
    args = {"code": value, "verifier": verifier, **{k: v for k, v in change.items() if k not in ("code", "code_verifier")}}
    if "code" in change:
        args["code"] = change["code"]
    if "code_verifier" in change:
        args["verifier"] = change["code_verifier"]
    r = flow.redeem(args.pop("code"), args.pop("verifier"), **args)
    assert r.status_code in (400, 401), r.text
    assert r.json()["error"] == error and text in r.json()["error_description"]


def test_a_code_used_twice_revokes_its_session(flow, code):
    value, verifier = code
    first = flow.redeem(value, verifier)
    assert first.status_code == 200
    second = flow.redeem(value, verifier)
    assert second.status_code == 400 and second.json()["error"] == "invalid_grant"
    assert flow.h.events("code_reuse_detected")
    r = flow.h.refresh(first.json()["refresh_token"], client_id="partner")
    assert r.status_code == 400, "the first use's session is gone"


def test_a_code_lives_60_seconds(tmp_path):
    clock = Clock()
    f = make_flow(tmp_path, clock=clock)
    page, verifier = f.sign_in()
    clock.now += 61
    r = f.redeem(f.returned(page)["code"], verifier)
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_a_member_removed_before_the_swap_gets_nothing(flow, code):
    value, verifier = code
    flow.h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    r = flow.redeem(value, verifier)
    assert r.status_code == 400 and "no longer a member" in r.json()["error_description"]


# --- loopback clients and metadata documents ---------------------------------------------------


def test_a_loopback_client_on_any_port_with_a_warning(flow):
    verifier, challenge = pkce()
    cb = "http://127.0.0.1:53117/callback"
    handle = flow.handle_from_handoff(flow.authorize("cli", cb, challenge=challenge))
    page = flow.resume(flow.complete(handle))
    assert "only returns to your own computer" in page.text and "127.0.0.1:53117" in page.text
    assert "form-action 'self' http://127.0.0.1:53117" in page.headers["content-security-policy"]
    back = flow.returned(flow.consent(handle))
    assert back["_to"] == cb
    assert flow.redeem(back["code"], verifier, "cli", cb).status_code == 200


def test_a_client_with_a_metadata_document(flow):
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(CIMD_URL, CIMD_CB, challenge=challenge))
    page = flow.resume(flow.complete(handle))
    assert "Allow Example MCP Client?" in page.text and "client.example.com" in page.text
    assert "only returns to your own computer" in page.text
    back = flow.returned(flow.consent(handle))
    r = flow.redeem(back["code"], verifier, CIMD_URL, CIMD_CB)
    assert r.status_code == 200, r.text
    token = flow.h.validator(MCP).verify(r.json()["access_token"])
    assert token.client_id == CIMD_URL and token.act == {"sub": "client:" + CIMD_URL}
    assert token.perms.allows("order.own.read") and not token.perms.allows("order.own.cancel")
    refreshed = flow.h.refresh(r.json()["refresh_token"], client_id=CIMD_URL)
    assert refreshed.status_code == 200, refreshed.text
    assert flow.fetches == [CIMD_URL], "fetched once, then cached"


def test_a_metadata_client_reaches_only_the_policys_audiences(flow):
    _, challenge = pkce()
    back = flow.returned(flow.authorize(CIMD_URL, CIMD_CB, challenge=challenge, resource=API))
    assert back["error"] == "invalid_target"


def test_metadata_clients_are_off_without_audiences(tmp_path):
    f = make_flow(tmp_path, client_metadata={})
    _, challenge = pkce()
    r = f.authorize(CIMD_URL, CIMD_CB, challenge=challenge)
    assert r.status_code == 400 and "doesn't accept clients with metadata documents" in html.unescape(r.text)
    assert f.fetches == [], "nothing is fetched"


def test_a_metadata_client_cant_use_an_unlisted_redirect(flow):
    _, challenge = pkce()
    r = flow.authorize(CIMD_URL, "http://127.0.0.1/elsewhere", challenge=challenge)
    assert r.status_code == 400 and "hasn't registered" in html.unescape(r.text)


def test_names_on_the_consent_page_are_escaped(tmp_path):
    h = Harness(tmp_path, overrides=authorize_overrides())
    f = Flow(h, documents={CIMD_URL: cimd_document(client_name="<script>alert(1)</script>")})
    _, challenge = pkce()
    handle = f.handle_from_handoff(f.authorize(CIMD_URL, CIMD_CB, challenge=challenge))
    page = f.resume(f.complete(handle))
    assert "<script>" not in page.text and "&lt;script&gt;" in page.text


def test_a_private_key_jwt_metadata_client(tmp_path):
    key = generate_es256()
    h = Harness(tmp_path, overrides=authorize_overrides())
    f = Flow(h, documents={CIMD_URL: cimd_document(token_endpoint_auth_method="private_key_jwt",
                                                   jwks={"keys": [jwk_for(key)]})})
    page, verifier = f.sign_in(CIMD_URL, CIMD_CB)
    code = f.returned(page)["code"]
    unauthenticated = f.redeem(code, verifier, CIMD_URL, CIMD_CB)
    assert unauthenticated.status_code == 401 and "private_key_jwt" in unauthenticated.json()["error_description"]

    page, verifier = f.sign_in(CIMD_URL, CIMD_CB)
    code = f.returned(page)["code"]
    r = f.redeem(code, verifier, None, CIMD_CB, client_assertion=make_client_assertion(key, CIMD_URL, TOKEN),
                 client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
    assert r.status_code == 200, r.text
    assert h.validator(MCP).verify(r.json()["access_token"]).client_id == CIMD_URL


def test_a_metadata_client_revokes_its_own_session(flow):
    page, verifier = flow.sign_in(CIMD_URL, CIMD_CB)
    body = flow.redeem(flow.returned(page)["code"], verifier, CIMD_URL, CIMD_CB).json()
    r = flow.h.post("/revoke", {"token": body["refresh_token"], "client_id": CIMD_URL})
    assert r.status_code == 200
    assert flow.h.refresh(body["refresh_token"], client_id=CIMD_URL).status_code == 400


# --- what the audit log shows, and doesn't -----------------------------------------------------


def test_the_audit_trail_and_no_secrets_in_it(flow):
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge, state="st-secret-state"))
    flow.resume(flow.complete(handle))
    back = flow.returned(flow.consent(handle))
    body = flow.redeem(back["code"], verifier).json()
    names = [e["event"] for e in flow.h.audit]
    assert names[-3:] == ["consent_granted", "code_issued", "token_issued"]
    issued = flow.h.events("token_issued")[-1]
    assert issued["grant"] == "authorization_code" and issued["act"] == "client:partner"
    assert issued["sub"] == "alice" and issued["client_id"] == "partner" and issued["aud"] == MCP
    dump = json.dumps(flow.h.audit)
    for secret in (back["code"], verifier, challenge, handle, "st-secret-state", body["access_token"],
                   body["refresh_token"]):
        assert secret not in dump


def test_pages_are_not_cacheable_or_frameable(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    page = flow.resume(flow.complete(handle))
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["x-frame-options"] == "DENY"
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "script-src" not in csp and "default-src 'none'" in csp
    assert f"form-action 'self' {urllib.parse.urlsplit(PARTNER_CB).scheme}://partner.example.com" in csp


# --- found in review: the hand-off must be finished in the browser that started ---------------


def test_a_handoff_link_sent_to_someone_else_cant_be_finished_by_the_sender(flow):
    """The attacker starts a sign-in, sends the hand-off link to alice, whose
    page signs her in and posts her ID token. Neither browser may go on:
    the attacker's has the binding but not the proof, alice's the proof but
    not the binding."""
    attacker, alice = flow.new_browser(), flow.new_browser()
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize("spa", SPA_CB, None, challenge=challenge, resource=API,
                                                     browser=attacker))
    done = flow.complete(handle, sub="fb-alice", browser=alice)
    assert done.status_code == 303
    r = attacker.get(f"/authorize/continue?request={handle}")
    assert r.status_code == 403 and "another browser" in html.unescape(r.text)
    assert flow.resume(done, browser=alice).status_code in (400, 403)
    assert flow.resume(done, browser=attacker).status_code in (400, 403), "the request is spent"
    assert flow.h.events("code_issued") == []


def test_a_wrong_proof_ends_the_request(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    done = flow.complete(handle)
    r = flow.browser.get(f"/authorize/continue?request={handle}&proof=guess")
    assert r.status_code == 403
    assert flow.resume(done).status_code == 400, "a guess kills it; start again"


# --- found in review: a refresh stays on the resource the user consented to ------------------


def test_a_partner_cant_refresh_into_another_resource(tmp_path):
    f = make_flow(tmp_path)
    f.h.edit_config(lambda raw: raw["clients"]["partner"].__setitem__("audiences", [MCP, API]))
    body = f.tokens()
    r = f.h.refresh(body["refresh_token"], client_id="partner", resource=API)
    assert r.status_code == 400 and r.json()["error"] == "invalid_target"
    assert "consented" in r.json()["error_description"]
    assert f.h.refresh(body["refresh_token"], client_id="partner", resource=MCP).status_code == 200


def test_a_first_party_client_may_still_switch_resource(flow):
    body = flow.tokens("spa", SPA_CB, scope=None, resource=API)
    r = flow.h.refresh(body["refresh_token"], client_id="spa", resource=MCP)
    assert r.status_code == 200, "as the phase 1 sign-in allows (B23)"
