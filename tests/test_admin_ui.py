"""The admin UI (decisions B41 to B43, B48, B49)."""

from __future__ import annotations

import re
import time
import urllib.parse

import pytest

from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.admin.ui import ACCESS, REFRESH, TRANSACTION
from gatehouse_issuer.server.membership import Member

from .admin_support import ADMIN, admin_overrides, seeded
from .authorize_support import Flow, authorize_overrides
from .server_support import AGENT_AUD, API, ISSUER, MCP, Harness, base_config
from .support import Clock

SAME = {"Sec-Fetch-Site": "same-origin"}


def ui_overrides(*, store=False, **extra):
    raw = admin_overrides(store=store)
    login = authorize_overrides()
    raw["upstream"] = login["upstream"]
    raw["admin_ui"] = True
    if raw["members"]:
        raw["members"][0]["metadata"] = {"note": "<script>alert(1)</script>"}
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
    return seeded(Harness(tmp_path, overrides=ui_overrides(store=True)))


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
    clock = Clock()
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
    r = console.post("/members/frank/delete")
    assert r.status_code == 400 and "tick the box" in r.text, "a delete needs its confirmation"
    assert hs.issuer.directory.member("frank") is not None
    assert console.post("/members/frank/delete", {"confirm": "yes"}).status_code == 303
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


# --- signing in: the edges ------------------------------------------------------------------------


def started(h):
    """A browser that has begun signing in, and the state it was given."""
    browser = Flow(h).new_browser()
    start = browser.get("/admin/ui/sign-in")
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(start.headers["location"]).query))
    return browser, query


def test_sign_in_asks_authorize_for_an_admin_token_with_pkce(h):
    _, query = started(h)
    assert query["client_id"] == "gatehouse-issuer-admin" and query["resource"] == ADMIN
    assert query["code_challenge_method"] == "S256" and query["redirect_uri"] == ISSUER + "/admin/ui/callback"
    assert len(query["state"]) == 43 and len(query["code_challenge"]) == 43


@pytest.mark.parametrize("params,text", [
    ({"error": "access_denied"}, "Sign-in was refused."),
    ({"error": "server_error"}, "Sign-in failed."),
    ({}, "No authorization code came back."),
])
def test_a_callback_without_a_code_says_why(h, params, text):
    browser, query = started(h)
    r = browser.get("/admin/ui/callback?" + urllib.parse.urlencode({"state": query["state"], "iss": ISSUER, **params}))
    assert r.status_code == 400 and text in r.text
    assert not any(c.startswith((ACCESS + "=", REFRESH + "=")) for c in r.headers.get_list("set-cookie"))


def test_a_callback_ends_the_pending_sign_in(h):
    console = Console(h)
    gone = next(c for c in console.signed_in_page.headers.get_list("set-cookie") if c.startswith(TRANSACTION + "="))
    assert "max-age=0" in gone.lower() and "path=/admin/ui" in gone.lower()
    r = console.browser.get(console.callback)
    assert r.status_code == 400 and "expired" in r.text, "the same answer can't be used twice"


def _cookies(browser, **values):
    for name, value in values.items():
        browser.cookies.set(name, value)


def test_a_tampered_transaction_cookie_is_refused(h):
    browser, query = started(h)
    browser.cookies.clear()
    _cookies(browser, **{TRANSACTION: "not-a-transaction"})
    r = browser.get("/admin/ui/callback?" + urllib.parse.urlencode({"code": "x", "state": query["state"],
                                                                     "iss": ISSUER}))
    assert r.status_code == 400 and "expired" in r.text


def test_a_bad_access_cookie_is_cleared(h):
    browser = Flow(h).new_browser()
    _cookies(browser, **{ACCESS: "not-a-token"})
    r = browser.get("/admin/ui/members")
    assert r.status_code == 401 and "/admin/ui/sign-in" in r.text
    cleared = [c for c in r.headers.get_list("set-cookie") if c.startswith((ACCESS + "=", REFRESH + "="))]
    assert len(cleared) == 2 and all("max-age=0" in c.lower() for c in cleared)


def test_a_bad_refresh_cookie_is_cleared(h):
    browser = Flow(h).new_browser()
    _cookies(browser, **{ACCESS: "not-a-token", REFRESH: "gir_nope"})
    r = browser.get("/admin/ui/")
    assert r.status_code == 401
    assert any(c.startswith(REFRESH + "=") and "max-age=0" in c.lower() for c in r.headers.get_list("set-cookie"))


def test_a_refresh_token_of_another_client_doesnt_sign_in(h):
    web = h.sign_in("fb-root", resource=ADMIN).json()
    browser = Flow(h).new_browser()
    _cookies(browser, **{REFRESH: web["refresh_token"]})
    assert browser.get("/admin/ui/").status_code == 401


def test_an_admin_api_token_in_the_cookie_works(h):
    """The cookie holds an <issuer>/admin token; how it was got doesn't matter."""
    browser = Flow(h).new_browser()
    _cookies(browser, **{ACCESS: h.sign_in("fb-root", resource=ADMIN).json()["access_token"]})
    assert browser.get("/admin/ui/").status_code == 200


def test_an_agent_token_in_the_cookie_is_refused(h):
    h.edit_config(lambda raw: raw["agents"]["support-bot"].__setitem__("resources", [MCP, ADMIN]))
    user = h.sign_in("fb-root").json()["access_token"]
    agent = h.agent_exchange(user, resource=ADMIN).json()["access_token"]
    browser = Flow(h).new_browser()
    _cookies(browser, **{ACCESS: agent})
    r = browser.get("/admin/ui/members")
    assert r.status_code == 403 and "agent" in r.text and "Members" not in r.text


def test_an_ended_session_ends_the_ui_at_once(h):
    console = Console(h)
    h.issuer.sessions.revoke_member("root", "test", now=int(time.time()))
    assert console.get("/members").status_code == 401


def test_pages_and_sign_in_are_rate_limited(tmp_path):
    h = Harness(tmp_path, overrides=ui_overrides(rate_limits={"per_ip": {"per_minute": 1, "burst": 1}}))
    browser = Flow(h).new_browser()
    assert browser.get("/admin/ui/").status_code == 401
    for path in ("/admin/ui/", "/admin/ui/sign-in", "/admin/ui/callback?code=x"):
        r = browser.get(path)
        assert r.status_code == 429 and r.headers["retry-after"], path
    r = browser.post("/admin/ui/sign-out", content="", headers={**SAME,
                                                                 "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 429


# --- what a form must look like -----------------------------------------------------------------


@pytest.mark.parametrize("content,content_type,status,text", [
    ("a=1", "text/plain", 415, "send the form"),
    ("a=" + "x" * (32 * 1024), "application/x-www-form-urlencoded", 413, "too large"),
    (b"a=\xff", "application/x-www-form-urlencoded", 400, "doesn&#x27;t parse"),
    ("a=1&&b", "application/x-www-form-urlencoded", 400, "doesn&#x27;t parse"),
    ("&".join(f"f{i}=1" for i in range(201)), "application/x-www-form-urlencoded", 400, "doesn&#x27;t parse"),
])
def test_a_form_is_checked_before_anything_is_done(h, content, content_type, status, text):
    console = Console(h)
    h.sign_in("fb-alice", resource=API)
    r = console.browser.post("/admin/ui/members/alice/revoke-sessions", content=content,
                             headers={**SAME, "Content-Type": content_type})
    assert r.status_code == status and text in r.text, r.text
    assert not h.events("session_revoked")


def test_a_field_sent_twice_is_refused(h):
    console = Console(h)
    r = console.post("/members/alice/consents/revoke", [("client_id", "a"), ("client_id", "b")])
    assert r.status_code == 400 and "client_id appears more than once" in r.text
    assert not h.events("consent_revoked")


def test_an_empty_form_is_a_form(h):
    assert Console(h).post("/members/alice/revoke-sessions", {}).status_code == 303


def test_a_post_from_a_sibling_site_is_refused(h):
    r = Console(h).post("/members/alice/revoke-sessions", headers={"Sec-Fetch-Site": "same-site"})
    assert r.status_code == 403


def test_a_form_post_when_signed_out_is_the_sign_in_page(h):
    browser = Flow(h).new_browser()
    r = browser.post("/admin/ui/members/alice/revoke-sessions", content="",
                     headers={**SAME, "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 401 and "Sign in" in r.text


# --- the overview -------------------------------------------------------------------------------


def test_the_overview_suggests_a_catalog_only_when_there_is_none(tmp_path, h):
    assert "No resource catalog yet" in Console(h).get("/").text
    raw = ui_overrides(resources={"order": {"actions": ["read", "cancel", "note"], "fields": ["cost"]}})
    (tmp_path / "catalog").mkdir()
    with_catalog = Harness(tmp_path / "catalog", overrides=raw)
    home = Console(with_catalog).get("/").text
    assert "No resource catalog yet" not in home and "resources in the catalog" in home


def test_the_overview_for_an_admin_without_policy_read(h):
    home = Console(h, "fb-olga").get("/")
    assert home.status_code == 200 and "in org <code>acme</code>" in home.text
    assert "resources in the catalog" not in home.text and "Clients &amp; agents" not in home.text
    assert "3</div><div>members you may see" in home.text


# --- people pages: what an admin without every right sees -----------------------------------------


def readers_overrides(**extra):
    raw = ui_overrides(store=True, **extra)
    raw["groups"].update({"readers": ["reader"], "session-readers": ["session-reader"]})
    raw["permission_sets"].update({"reader": ["member.any.read"],
                                   "session-reader": ["member.any.read", "session.any.read"]})
    return raw


@pytest.fixture
def hr(tmp_path):
    h = seeded(Harness(tmp_path, overrides=readers_overrides()))
    for m in (Member("rita", "fb-rita", ("readers",), None), Member("sam", "fb-sam", ("session-readers",), None)):
        h.issuer.members.put_member(m, now=int(time.time()))
    return h


def test_an_admin_who_may_only_read_members_sees_no_forms(hr):
    hr.sign_in("fb-alice", resource=API)
    rita = Console(hr, "fb-rita")
    members = rita.get("/members").text
    assert "<code>evan</code>" in members and "Add a member" not in members
    page = rita.get("/members/alice").text
    assert "Their token" in page
    for absent in ("<h2>Sessions", "<h2>Consents", "<h2>Edit", "Delete this member", "Revoke"):
        assert absent not in page, absent
    assert rita.post("/members/alice/revoke-sessions").status_code == 403


def test_an_admin_who_may_read_sessions_but_not_revoke_them(hr):
    hr.sign_in("fb-alice", resource=API)
    page = Console(hr, "fb-sam").get("/members/alice").text
    assert "<h2>Sessions" in page and "<code>web</code>" in page
    assert "Revoke" not in page and "<h2>Consents" not in page
    sessions = Console(hr, "fb-sam").get("/sessions").text
    assert "<code>alice</code>" in sessions and "/revoke" not in sessions


def test_a_member_in_no_group_can_do_nothing(tmp_path):
    raw = ui_overrides()
    raw["members"].append({"id": "nobody", "sub_from_upstream": "fb-nobody", "groups": []})
    page = Console(Harness(tmp_path, overrides=raw)).get("/members/nobody").text
    assert page.count("Nothing: none of their groups grants anything.") == 2, "what they can do, and their token"


def test_saving_a_member_who_isnt_there(hs):
    r = Console(hs).post("/members/nobody/save", [("sub_from_upstream", "fb-nobody"), ("metadata", "{}")])
    assert r.status_code == 404 and hs.issuer.directory.member("nobody") is None


@pytest.mark.parametrize("member_id", ["bad id!", "", "x" * 129])
def test_adding_a_member_with_a_bad_id(hs, member_id):
    r = Console(hs).post("/members/new", [("id", member_id), ("sub_from_upstream", "fb-x"), ("metadata", "{}")])
    assert r.status_code == 400 and "member ID" in r.text


def test_a_member_form_trims_and_reads_an_empty_org_as_none(hs):
    console = Console(hs)
    r = console.post("/members/new", [("id", " frank "), ("sub_from_upstream", " fb-frank "), ("org", "  "),
                                      ("group", "buyers")])
    assert r.status_code == 303, r.text
    frank = hs.issuer.directory.member("frank")
    assert frank.upstream_subject == "fb-frank" and frank.org is None and dict(frank.metadata) == {}


def test_metadata_must_be_an_object(hs):
    r = Console(hs).post("/members/new", [("id", "zed"), ("sub_from_upstream", "fb-zed"), ("metadata", "[1]")])
    assert r.status_code == 400 and "metadata must be" in r.text


def test_the_token_preview_shows_the_size_by_reference(tmp_path):
    raw = ui_overrides(tokens={"max_bytes": 1024})
    raw["audiences"] = [AGENT_AUD, MCP, {"url": API, "perms_by_reference": True}, ADMIN]
    raw["permission_sets"]["buyer-basic"] = [f"order.own.read.field_{i:03}" for i in range(60)]
    page = Console(Harness(tmp_path, overrides=raw)).get("/members/alice").text
    row = re.search(r"<tr><td><code>https://api\.example\.com</code></td>(.*?)</tr>", page).group(1)
    inline, ref = (int(n) for n in re.findall(r"<td>(\d+)</td>", row))
    assert ref < 1024 < inline and "by reference" in row
    mcp = re.search(r"<tr><td><code>https://mcp\.example\.com</code></td>(.*?)</tr>", page).group(1)
    assert "too large" in mcp and "<td>—</td>" in mcp, "no by-reference size where validators can't take one"


def test_the_token_preview_works_without_a_signing_key(h, monkeypatch):
    from gatehouse_issuer.keys import NoSigningKey
    from gatehouse_issuer.server.admin.ui_people import token_preview

    with_key = token_preview(h.issuer, h.issuer.directory.member("alice"))

    def none(now):
        raise NoSigningKey("no key has activated yet")

    monkeypatch.setattr(h.issuer.keys, "signer", none)
    without = token_preview(h.issuer, h.issuer.directory.member("alice"))
    assert without == with_key, "a placeholder kid of the same length: the sizes are the same"


def test_the_sessions_page_filters_by_client(h):
    h.sign_in("fb-alice", resource=API)
    console = Console(h)
    page = console.get("/sessions?client=web").text
    assert "<code>alice</code>" in page and "<option value='web' selected>" in page
    assert "<code>alice</code>" not in console.get("/sessions?client=gatehouse-issuer-admin").text


def test_an_opaque_origin_is_refused(h):
    assert Console(h).post("/members/alice/revoke-sessions", headers={"Origin": "null"}).status_code == 403


def test_done_shows_only_its_own_fixed_text(h):
    console = Console(h)
    assert "Every session of this member was revoked." in console.get("/members/alice?done=sessions").text
    page = console.get("/members/alice?done=%3Cb%3Ehi%3C%2Fb%3E").text
    assert "<p class=note>" not in page and "&lt;b&gt;" not in page and "<b>hi" not in page
