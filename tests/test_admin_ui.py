"""Step C of phase 3: the admin UI (decisions B41 to B43, B48, B49)."""

from __future__ import annotations

import re
import time
import urllib.parse

import pytest

from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.admin.ui import ACCESS, REFRESH, TRANSACTION
from gatehouse_issuer.server.membership import Member

from .authorize_support import Flow, authorize_overrides
from .server_support import AGENT_AUD, API, ISSUER, MCP, Harness, base_config
from .test_admin import ADMIN, SEED
from .test_admin import overrides as admin_overrides

SAME = {"Sec-Fetch-Site": "same-origin"}


def ui_overrides(*, store=False, **extra):
    raw = admin_overrides(store=store)
    login = authorize_overrides()
    raw["upstream"] = login["upstream"]
    raw["admin_ui"] = True
    raw["members"] = raw["members"] if not store else []
    if raw["members"]:
        raw["members"][0]["metadata"] = {"note": "<script>alert(1)</script>"}
    raw["permission_sets"]["org-admin"] = ["member.org.*", "session.org.*", "consent.org.*", "member.own.read"]
    raw.update(extra)
    return raw


class Console:
    """A browser signed in to the admin UI."""

    def __init__(self, h: Harness, sub: str = "fb-root"):
        self.h = h
        self.flow = Flow(h)
        self.browser = self.flow.new_browser()
        self.flow.browser = self.browser
        self.sign_in(sub)

    def sign_in(self, sub: str):
        start = self.browser.get("/admin/ui/sign-in")
        assert start.status_code == 303, start.text
        assert TRANSACTION in start.headers["set-cookie"] and "samesite=lax" in start.headers["set-cookie"].lower()
        location = start.headers["location"]
        assert location.startswith("/authorize?")
        handle = self.flow.handle_from_handoff(self.browser.get(location))
        back = self.flow.resume(self.flow.complete(handle, sub))
        assert back.status_code == 303, back.text
        callback = back.headers["location"]
        assert callback.startswith(ISSUER + "/admin/ui/callback?")
        self.callback = callback[len(ISSUER):]
        done = self.browser.get(self.callback)
        assert done.status_code == 200, done.text
        self.signed_in_page = done
        return done

    def get(self, path: str):
        return self.browser.get("/admin/ui" + path)

    def post(self, path: str, form: dict | list | None = None, headers: dict | None = None):
        body = urllib.parse.urlencode(form or {}, doseq=True)
        return self.browser.post("/admin/ui" + path, content=body, headers={
            "Content-Type": "application/x-www-form-urlencoded", **(SAME if headers is None else headers)})


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path, overrides=ui_overrides())


@pytest.fixture
def hs(tmp_path):
    h = Harness(tmp_path, overrides=ui_overrides(store=True))
    for m in SEED:
        h.issuer.members.put_member(m, now=int(time.time()))
    return h


# --- configuration -------------------------------------------------------------------------------


def test_off_by_default(tmp_path):
    h = Harness(tmp_path, overrides=admin_overrides())
    assert h.http.get("/admin/ui/").status_code == 404
    assert h.http.get("/admin/members").status_code == 401, "the admin API is still there"


@pytest.mark.parametrize("change,message", [
    (lambda raw: raw.__setitem__("audiences", [AGENT_AUD, MCP, API]), "add .*/admin to audiences"),
    (lambda raw: raw["upstream"].pop("login"), "set upstream.login"),
    (lambda raw: raw.__setitem__("admin_ui", "yes"), "true or false"),
])
def test_what_it_needs(tmp_path, change, message):
    from gatehouse_issuer.keys import generate_es256

    raw = {**base_config(generate_es256(), generate_es256()), **ui_overrides()}
    raw["clients"]["web"]["audiences"] = [AGENT_AUD, API]
    change(raw)
    with pytest.raises(ConfigError, match=message):
        parse_config(raw, base_dir=tmp_path)


def test_the_ui_needs_https(tmp_path):
    from gatehouse_issuer.keys import generate_es256

    raw = {**base_config(generate_es256(), generate_es256()), **ui_overrides(), "issuer": "http://auth.example.com"}
    raw["audiences"] = [a.replace(ISSUER, "http://auth.example.com") for a in raw["audiences"]]
    with pytest.raises(ConfigError):
        parse_config(raw, base_dir=tmp_path)


def test_the_ui_client_id_is_reserved(tmp_path):
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["clients"]["gatehouse-issuer-admin"] = {"type": "public", "audiences": [API]}
    with pytest.raises(ConfigError, match="reserved"):
        parse_config(raw, base_dir=tmp_path)


def test_the_ui_client_signs_in_only_at_authorize(h):
    """An upstream ID token can't be swapped for an admin token as the UI's
    client: its tokens come only from /authorize with PKCE (B42)."""
    r = h.sign_in("fb-root", resource=ADMIN, client_id="gatehouse-issuer-admin")
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"


@pytest.mark.parametrize("where", ["agents", "cookies"])
def test_the_ui_client_id_is_reserved_everywhere(tmp_path, where):
    from gatehouse_issuer.keys import generate_es256

    from .server_support import jwk_for

    raw = base_config(generate_es256(), generate_es256())
    if where == "agents":
        raw["agents"]["gatehouse-issuer-admin"] = {**raw["agents"]["support-bot"], "jwk": jwk_for(generate_es256())}
    else:
        raw = {**raw, **ui_overrides(), "cookies": {"clients": ["gatehouse-issuer-admin"]}}
    with pytest.raises(ConfigError, match="reserved|admin UI"):
        parse_config(raw, base_dir=tmp_path)


def test_the_ui_client_is_first_party_with_short_sessions(h):
    client = h.issuer.directory.client("gatehouse-issuer-admin")
    assert client.first_party and client.audiences == {ADMIN}
    assert client.redirect_uris == (ISSUER + "/admin/ui/callback",)
    assert h.issuer.lifetimes(client) == (1800, 43200)


# --- signing in ---------------------------------------------------------------------------------


def test_sign_in_sets_strict_cookies_scoped_to_the_ui(h):
    console = Console(h)
    cookies = console.signed_in_page.headers.get_list("set-cookie")
    for name in (ACCESS, REFRESH):
        line = next(c for c in cookies if c.startswith(name + "="))
        low = line.lower()
        assert "httponly" in low and "secure" in low and "samesite=strict" in low and "path=/admin/ui" in low
    refresh = next(c for c in cookies if c.startswith(REFRESH + "="))
    assert "max-age=1800" in refresh.lower(), "30 minutes idle (B49)"
    assert "http-equiv=refresh" in console.signed_in_page.text
    home = console.get("/")
    assert home.status_code == 200 and "Signed in as <code>root</code>" in home.text


def test_not_signed_in_is_the_sign_in_page(h):
    browser = Flow(h).new_browser()
    r = browser.get("/admin/ui/members")
    assert r.status_code == 401 and "/admin/ui/sign-in" in r.text


def test_a_callback_needs_the_browser_that_started(h):
    console = Console(h)
    stranger = Flow(h).new_browser()
    r = stranger.get(console.callback)
    assert r.status_code == 400 and "another browser" in r.text


def test_a_callback_checks_state_and_iss(h):
    flow = Flow(h)
    browser = flow.new_browser()
    flow.browser = browser
    start = browser.get("/admin/ui/sign-in")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.headers["location"]).query))
    r = browser.get("/admin/ui/callback?" + urllib.parse.urlencode({"code": "x", "state": "wrong", "iss": ISSUER}))
    assert r.status_code == 400 and "match the one this browser started" in r.text
    browser.get("/admin/ui/sign-in")
    start = browser.get("/admin/ui/sign-in")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.headers["location"]).query))
    r = browser.get("/admin/ui/callback?" + urllib.parse.urlencode(
        {"code": "x", "state": query["state"], "iss": "https://evil.example.com"}))
    assert r.status_code == 400 and "RFC 9207" in r.text


def test_a_bad_code_is_refused(h):
    flow = Flow(h)
    browser = flow.new_browser()
    start = browser.get("/admin/ui/sign-in")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.headers["location"]).query))
    r = browser.get("/admin/ui/callback?" + urllib.parse.urlencode({"code": "x", "state": query["state"], "iss": ISSUER}))
    assert r.status_code == 400 and "be completed" in r.text


def test_an_expired_token_is_refreshed_on_the_next_page(tmp_path):
    clock = type("C", (), {"now": time.time(), "__call__": lambda self: self.now})()
    h = Harness(tmp_path, overrides=ui_overrides(), clock=clock)
    console = Console(h)
    clock.now += 400  # the access token (300 s) has expired; the refresh token (1800 s idle) hasn't
    r = console.get("/members")
    assert r.status_code == 200, r.text
    assert any(c.startswith(ACCESS + "=") for c in r.headers.get_list("set-cookie")), "a fresh token, set"
    clock.now += 1801
    r = console.get("/members")
    assert r.status_code == 401, "idle past 30 minutes: sign in again"


def test_sign_out_ends_the_session(h):
    console = Console(h)
    r = console.post("/sign-out")
    assert r.status_code == 200 and "Signed out" in r.text
    assert any(e["event"] == "session_revoked" for e in h.audit)
    again = Flow(h).new_browser()
    for name, value in console.browser.cookies.items():
        again.cookies.set(name, value)
    assert again.get("/admin/ui/").status_code == 401


# --- what an admin may see and do -----------------------------------------------------------------


def test_pages_are_locked_down(h):
    r = Console(h).get("/members")
    csp = r.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "form-action 'self'" in csp
    assert "script" not in csp
    assert r.headers["cache-control"] == "no-store" and r.headers["x-frame-options"] == "DENY"
    assert "<script" not in r.text.lower()


def test_values_are_escaped(h):
    r = Console(h).get("/members/alice")
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_root_sees_everyone_and_an_org_admin_their_org(h):
    root = Console(h).get("/members").text
    assert all(f"<code>{m}</code>" in root for m in ("alice", "dana", "olga", "evan", "root"))
    olga = Console(h, "fb-olga").get("/members").text
    assert "<code>alice</code>" in olga and "<code>evan</code>" not in olga
    assert Console(h, "fb-olga").get("/members/evan").status_code == 403


def test_search(h):
    r = Console(h).get("/members?q=ev")
    assert "<code>evan</code>" in r.text and "<code>alice</code>" not in r.text


def test_the_member_page_shows_sessions_consents_and_their_token(h):
    h.sign_in("fb-alice", resource=API)
    r = Console(h).get("/members/alice")
    assert r.status_code == 200
    assert "Their token" in r.text and "<code>order.own.read</code>" in r.text
    assert "Bytes inline" in r.text and "fits" in r.text
    assert "Sessions" in r.text and "Revoke every session" in r.text
    assert "Consents" in r.text


def test_revoking_a_session_from_the_ui(h):
    body = h.sign_in("fb-alice", resource=API).json()
    console = Console(h)
    page = console.get("/members/alice").text
    sid = re.search(r"/admin/ui/sessions/([^/]+)/revoke", page).group(1)
    r = console.post(f"/sessions/{sid}/revoke", {"member": "alice"})
    assert r.status_code == 303 and r.headers["location"].endswith("/members/alice?done=revoked")
    assert "Revoked." in console.get("/members/alice?done=revoked").text
    assert h.refresh(body["refresh_token"]).status_code == 400
    assert any(e.get("by") == "admin:root" for e in h.events("session_revoked"))


def test_revoke_every_session_and_consents(h):
    h.sign_in("fb-alice", resource=API)
    console = Console(h)
    assert console.post("/members/alice/revoke-sessions").status_code == 303
    assert console.post("/members/alice/consents/revoke", {"client_id": "partner"}).status_code == 303
    assert h.events("consent_revoked")


def test_a_form_post_must_come_from_the_ui(h):
    console = Console(h)
    for headers in ({}, {"Sec-Fetch-Site": "cross-site"}, {"Origin": "https://evil.example.com"}):
        r = console.post("/members/alice/revoke-sessions", headers=headers)
        assert r.status_code == 403, headers
    r = console.post("/members/alice/revoke-sessions", headers={"Origin": "http://localhost:9100"})
    assert r.status_code == 303, "the issuer's own origin"


def test_an_org_admin_cant_revoke_outside_their_org(h):
    h.sign_in("fb-evan", resource=API)
    r = Console(h, "fb-olga").post("/members/evan/revoke-sessions")
    assert r.status_code == 403 and "needs session.any.revoke" in r.text


def test_the_policy_view_needs_policy_any_read(h):
    r = Console(h).get("/policy")
    assert r.status_code == 200
    for text in ("buyer-basic", "org-admin", "gatehouse-issuer-admin", ADMIN, "Sets by reference"):
        assert text in r.text
    r = Console(h, "fb-olga").get("/policy")
    assert r.status_code == 403 and "needs policy.any.read" in r.text


def test_the_keys_view_needs_key_any_read(h):
    r = Console(h).get("/keys")
    assert r.status_code == 200 and "signing" in r.text
    assert Console(h, "fb-olga").get("/keys").status_code == 403


def test_yaml_members_are_read_only(h):
    r = Console(h).get("/members/alice")
    assert "Edit" not in r.text
    assert Console(h).post("/members/alice/save", {"sub_from_upstream": "x"}).status_code == 409


# --- members in the store --------------------------------------------------------------------------


def test_adding_editing_and_deleting_a_member(hs):
    console = Console(hs)
    page = console.get("/members").text
    assert "Add a member" in page and "name=group value='buyers'" in page
    r = console.post("/members/new", [("id", "frank"), ("sub_from_upstream", "fb-frank"), ("org", "acme"),
                                      ("group", "buyers"), ("metadata", '{"tier": "silver"}')])
    assert r.status_code == 303 and r.headers["location"].endswith("/members/frank?done=saved")
    assert hs.issuer.directory.member("frank") == Member("frank", "fb-frank", ("buyers",), "acme",
                                                         hs.issuer.directory.member("frank").metadata)
    assert console.post("/members/new", [("id", "frank"), ("sub_from_upstream", "fb-x")]).status_code == 409
    r = console.post("/members/frank/save", [("sub_from_upstream", "fb-frank"), ("org", "acme"), ("metadata", "{}")])
    assert r.status_code == 303
    assert hs.issuer.directory.member("frank").groups == ()
    assert console.post("/members/frank/delete").status_code == 303
    assert hs.issuer.directory.member("frank") is None


def test_groups_only_the_yaml_manages_are_kept(hs):
    console = Console(hs)
    page = console.get("/members/olga").text
    assert "<code>org-admins</code> (set in the YAML)" in page
    r = console.post("/members/olga/save", [("sub_from_upstream", "fb-olga"), ("org", "acme"), ("group", "org-admins"),
                                            ("group", "buyers"), ("metadata", "{}")])
    assert r.status_code == 303, r.text
    assert set(hs.issuer.directory.member("olga").groups) == {"org-admins", "buyers"}


def test_an_org_admin_cant_add_a_member_to_another_org(hs):
    r = Console(hs, "fb-olga").post("/members/new", [("id", "zed"), ("sub_from_upstream", "fb-zed"), ("org", "beta")])
    assert r.status_code == 403 and "member.any.manage" in r.text


def test_bad_metadata_is_refused(hs):
    r = Console(hs).post("/members/new", [("id", "zed"), ("sub_from_upstream", "fb-zed"), ("metadata", "{nope")])
    assert r.status_code == 400 and "metadata" in r.text
