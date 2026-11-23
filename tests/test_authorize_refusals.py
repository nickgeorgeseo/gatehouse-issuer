"""What /authorize refuses besides a bad request from the client: rate
limits, oversized or malformed requests and forms, and a sign-in whose
client, member or time runs out between its steps."""

from __future__ import annotations

import html
import urllib.parse

import pytest

from gatehouse_issuer.server import Admit

from .authorize_support import (
    CIMD_CB,
    CIMD_URL,
    HANDOFF_ORIGIN,
    PARTNER_CB,
    SPA_CB,
    Flow,
    authorize_overrides,
    pkce,
)
from .server_support import API, ISSUER, Harness
from .support import Clock

EXPIRED = "This sign-in has expired or was already used. Start again from your app."
FORM = {"Content-Type": "application/x-www-form-urlencoded", "Origin": ISSUER}


@pytest.fixture
def flow(tmp_path):
    return Flow(Harness(tmp_path, overrides=authorize_overrides()))


def at_consent(flow: Flow, **kwargs) -> str:
    """Start a partner sign-in, finish the hand-off, and return the handle the consent page posts."""
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge, **kwargs))
    page = flow.resume(flow.complete(handle))
    assert page.status_code == 200 and "Allow Partner Desk?" in page.text
    return handle


def text(r) -> str:
    return html.unescape(r.text)


# --- rate limits -------------------------------------------------------------------------------


def limited_flow(tmp_path, burst: int) -> Flow:
    return Flow(Harness(tmp_path, overrides=authorize_overrides(
        rate_limits={"per_ip": {"per_minute": 1, "burst": burst}})))


def test_authorize_is_rate_limited_per_ip(tmp_path):
    f = limited_flow(tmp_path, burst=1)
    _, challenge = pkce()
    assert f.authorize(challenge=challenge).status_code == 303
    r = f.authorize(challenge=challenge)
    assert r.status_code == 429 and "Too many requests. Wait a moment and try again." in r.text
    assert int(r.headers["retry-after"]) >= 1 and "location" not in r.headers
    assert r.headers["x-frame-options"] == "DENY"


def test_the_issuers_forms_are_rate_limited_too(tmp_path):
    f = limited_flow(tmp_path, burst=3)  # /authorize, /authorize/complete, /authorize/continue
    handle = at_consent(f)
    r = f.consent(handle)
    assert r.status_code == 429 and "Too many requests" in r.text and "location" not in r.headers
    assert f.h.events("code_issued") == []


# --- requests and forms that don't parse -------------------------------------------------------


def test_a_query_over_8_kb_is_a_page(flow):
    _, challenge = pkce()
    r = flow.authorize(challenge=challenge, state="s" * 1000, login_hint="x" * 8000)
    assert r.status_code == 400 and "The request is too long." in r.text and "location" not in r.headers


def post_consent(flow: Flow, body: bytes, content_type="application/x-www-form-urlencoded"):
    return flow.browser.post("/authorize/consent", content=body, headers={**FORM, "Content-Type": content_type})


@pytest.mark.parametrize("content_type", ["application/json", "multipart/form-data; boundary=x", "text/plain"])
def test_a_form_in_another_encoding_is_refused(flow, content_type):
    handle = at_consent(flow)
    r = post_consent(flow, f"request={handle}&decision=allow".encode(), content_type)
    assert r.status_code == 400 and "Unexpected form encoding." in r.text
    assert "code" in flow.returned(flow.consent(handle)), "the request is untouched"


def test_a_form_with_a_charset_is_still_a_form(flow):
    handle = at_consent(flow)
    r = post_consent(flow, f"request={handle}&decision=allow".encode(),
                     "Application/X-WWW-Form-Urlencoded; charset=utf-8")
    assert "code" in flow.returned(r)


def test_a_form_over_16_kb_is_refused(flow):
    handle = at_consent(flow)
    r = post_consent(flow, f"request={handle}&decision=allow&pad=".encode() + b"x" * (16 * 1024))
    assert r.status_code == 413 and "The form is too large." in r.text


def test_a_form_that_isnt_utf_8_is_refused(flow):
    handle = at_consent(flow)
    r = post_consent(flow, f"request={handle}&decision=allow&x=".encode() + b"\xff\xfe")
    assert r.status_code == 400 and "The form doesn't parse." in text(r)


def test_a_field_sent_twice_is_refused(flow):
    """A second decision can't ride along with the first."""
    handle = at_consent(flow)
    r = post_consent(flow, f"request={handle}&decision=deny&decision=allow".encode())
    assert r.status_code == 400 and "The field decision appears more than once." in r.text
    assert flow.h.events("code_issued") == [] and flow.h.events("consent_denied") == []


def test_a_consent_with_no_request_is_expired(flow):
    r = post_consent(flow, b"decision=allow")
    assert r.status_code == 400 and EXPIRED in text(r)


# --- the hand-off's own endpoints --------------------------------------------------------------


def test_the_handoff_post_must_be_a_form(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    r = flow.browser.post("/authorize/complete", json={"gatehouse_request": handle, "id_token": flow.h.idp.id_token()},
                          headers={"Origin": HANDOFF_ORIGIN})
    assert r.status_code == 400 and "Unexpected form encoding." in r.text
    assert flow.complete(handle).status_code == 303, "the request is still open"


def test_a_handoff_post_for_no_request_is_expired(flow):
    r = flow.browser.post("/authorize/complete", content=urllib.parse.urlencode({"id_token": flow.h.idp.id_token()}),
                          headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": HANDOFF_ORIGIN})
    assert r.status_code == 400 and EXPIRED in text(r)


def test_two_handoff_posts_at_once_sign_in_once(flow):
    """The second of two posts racing on one request finds it signed in
    already, and can't put its own user in."""
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    login = flow.h.issuer.login
    real = login.upstream

    class FirstPostLandsMeanwhile:
        issuer = real.issuer

        async def verify(self, token):
            identity = await real.verify(token)
            flow.h.issuer.authorizations.attach_identity(
                handle, {"upstream": {"iss": real.issuer, "sub": "fb-dana"}, "proof_hash": "x"}, now=flow.h.issuer.now())
            return identity

    login.upstream = FirstPostLandsMeanwhile()
    r = flow.complete(handle, sub="fb-alice")
    assert r.status_code == 400 and EXPIRED in text(r) and "location" not in r.headers
    pending = flow.h.issuer.authorizations.pending(handle)
    assert pending.identity["upstream"]["sub"] == "fb-dana", "the first post's sign-in stands"


def test_a_repeated_parameter_at_continue_is_a_page(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    done = flow.complete(handle)
    location = done.headers["location"][len(ISSUER):]
    r = flow.browser.get(location + "&proof=again")
    assert r.status_code == 400 and "The parameter proof appears more than once." in r.text
    assert flow.resume(done).status_code == 200, "a malformed request doesn't spend the sign-in"


def test_continue_before_the_handoff_is_out_of_order(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    r = flow.browser.get(f"/authorize/continue?request={handle}&proof=x")
    assert r.status_code == 400 and "This sign-in step is out of order." in r.text


# --- what changes between the steps ------------------------------------------------------------


NO_LONGER = "This app is no longer registered to sign in here."


def refused_on_a_page(flow: Flow, r, reason: str) -> None:
    """The sign-in ended on a page on the issuer: no code, and nothing sent to
    a redirect URI that's no longer known good, not even an error (RFC 6749
    §4.1.2.1; SECURITY.md). The audit line says why."""
    assert r.status_code == 400, r.text
    assert "location" not in r.headers
    assert NO_LONGER in html.unescape(r.text)
    assert flow.h.events("code_issued") == []
    assert flow.h.events("authorize_refused")[-1]["reason"] == reason


def drop_partner_cb(raw) -> None:
    raw["clients"]["partner"]["redirect_uris"] = ["https://partner.example.com/new"]


def test_a_client_removed_during_the_sign_in_gets_a_page_not_a_redirect(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    done = flow.complete(handle)
    flow.h.edit_config(lambda raw: raw["clients"].pop("partner"))
    refused_on_a_page(flow, flow.resume(done), "access_denied: unknown client")
    assert flow.h.events("authorize_refused")[-1]["sub"] == "alice"
    assert flow.resume(done).status_code == 400, "the request is spent"


def test_a_redirect_uri_dropped_during_the_sign_in_gets_a_page_not_a_redirect(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(challenge=challenge))
    done = flow.complete(handle)
    flow.h.edit_config(drop_partner_cb)
    refused_on_a_page(flow, flow.resume(done), "access_denied: redirect_uri not registered")


def test_a_metadata_client_turned_off_during_the_sign_in_gets_a_page_not_a_redirect(flow):
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize(CIMD_URL, CIMD_CB, challenge=challenge))
    done = flow.complete(handle)
    flow.h.edit_config(lambda raw: raw.__setitem__("client_metadata", {}))
    refused_on_a_page(flow, flow.resume(done),
                      "access_denied: metadata document: this issuer doesn't accept clients with metadata documents")


def test_consent_to_a_redirect_uri_dropped_meanwhile_issues_no_code(flow):
    handle = at_consent(flow)
    flow.h.edit_config(drop_partner_cb)
    refused_on_a_page(flow, flow.consent(handle), "access_denied: redirect_uri not registered")
    assert flow.h.events("consent_granted") == []
    assert flow.consent(handle).status_code == 400, "the request is spent"


@pytest.mark.parametrize("decision", ["allow", "deny"])
def test_consent_for_a_client_removed_meanwhile_sends_nothing_to_it(flow, decision):
    handle = at_consent(flow)
    flow.h.edit_config(lambda raw: raw["clients"].pop("partner"))
    refused_on_a_page(flow, flow.consent(handle, decision), "access_denied: unknown client")
    assert flow.h.events("consent_granted") == [] and flow.h.events("consent_denied") == []


def test_a_code_for_a_redirect_uri_dropped_before_redemption_is_refused(flow):
    page, verifier = flow.sign_in()
    code = flow.returned(page)["code"]
    flow.h.edit_config(drop_partner_cb)
    r = flow.redeem(code, verifier)
    assert r.status_code == 400, r.text
    assert r.json() == {"error": "invalid_grant", "error_description": "redirect_uri is no longer registered for this client"}
    assert flow.h.events("token_issued") == []


def test_a_member_removed_before_consent_gets_no_code(flow):
    handle = at_consent(flow)
    flow.h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    back = flow.returned(flow.consent(handle))
    assert back["_to"] == PARTNER_CB and back["error"] == "access_denied"
    assert back["error_description"] == "this user isn't a member" and back["state"] == "st-123"
    assert back["iss"] == ISSUER and "code" not in back
    assert flow.h.events("code_issued") == [] and flow.h.events("consent_granted") == []


def test_a_sign_in_that_runs_out_of_time_in_the_hooks_gets_no_code(tmp_path):
    clock = Clock()

    def slow(claims, member, stage):
        clock.now += 601  # a hook that takes longer than the request lives
        return Admit()

    f = Flow(Harness(tmp_path, overrides=authorize_overrides(), hooks=[slow], clock=clock))
    _, challenge = pkce()
    handle = f.handle_from_handoff(f.authorize("spa", SPA_CB, None, challenge=challenge, resource=API))
    r = f.resume(f.complete(handle))
    assert r.status_code == 400 and EXPIRED in text(r) and "location" not in r.headers
    assert f.h.events("code_issued") == []
