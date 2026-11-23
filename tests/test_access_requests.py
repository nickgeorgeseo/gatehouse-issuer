"""Access requests (decisions B58 to B64): sign-ins refused under B3 are
kept for an admin to approve or dismiss, in the admin API and the portal."""

from __future__ import annotations

import json
import re
import time

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.store import ACCESS_REQUESTS_KEPT

from .admin_support import ADMIN, seeded
from .server_support import API, ISSUER, Harness, base_config
from .test_admin_ui import Console, ui_overrides

SAM = {"email": "sam@example.com", "email_verified": True, "name": "Sam Stranger"}


@pytest.fixture
def h(tmp_path):
    """Members in the store, the portal on, and access requests on."""
    return seeded(Harness(tmp_path, overrides=ui_overrides(store=True, access_requests=True)))


@pytest.fixture
def hy(tmp_path):
    """The same, with members in the YAML."""
    return Harness(tmp_path, overrides=ui_overrides(access_requests=True))


def refused(h, sub="fb-sam", claims=SAM, **extra):
    r = h.sign_in(sub, claims=claims, **extra)
    assert r.status_code == 400 and r.json() == {"error": "access_denied",
                                                "error_description": "this user isn't a member"}, r.text
    return r


def requests_of(h):
    return h.issuer.access_requests.access_requests(now=int(time.time()))


def call(h, method, path, who="fb-root", body=None):
    r = h.sign_in(who, resource=ADMIN)
    assert r.status_code == 200, r.text
    headers = {"Authorization": "Bearer " + r.json()["access_token"]}
    if body is not None:
        headers["Content-Type"] = "application/json"
        return h.http.request(method, path, content=json.dumps(body), headers=headers)
    return h.http.request(method, path, headers=headers)


# --- configuration (B64) -------------------------------------------------------------------------


def config(tmp_path, **extra):
    raw = {**base_config(generate_es256(), generate_es256()), **ui_overrides(store=True), **extra}
    return parse_config(raw, base_dir=tmp_path)


def test_off_by_default(tmp_path):
    assert config(tmp_path).access_requests is False
    h = seeded(Harness(tmp_path, overrides=ui_overrides(store=True)))
    refused(h)
    assert h.issuer.access_requests is None
    with h.issuer.sessions._read() as db:
        assert db.execute("SELECT COUNT(*) AS n FROM access_requests").fetchone()["n"] == 0, "nothing kept"
    assert call(h, "GET", "/admin/access-requests").status_code == 404


@pytest.mark.parametrize("extra,message", [
    ({"access_requests": "yes"}, "true or false"),
    ({"access_requests": True, "admin_ui": False}, "needs admin_ui"),
])
def test_what_it_needs(tmp_path, extra, message):
    with pytest.raises(ConfigError, match=message):
        config(tmp_path, **extra)


def test_a_store_that_cant_keep_them_is_refused(hy):
    from gatehouse_issuer.server.issuer import Issuer

    class Bare:
        """A session store with no access requests."""

    with pytest.raises(ValueError, match="AccessRequestStore"):
        Issuer(hy.config, keys=hy.issuer.keys, sessions=Bare(), upstream=hy.issuer.upstream, audit=hy.issuer.audit,
               login=None)


# --- recording at the B3 refusals (B58, B59, B62, B63) -------------------------------------------------


def test_a_refused_sign_in_at_token_is_kept(h):
    refused(h)
    (r,) = requests_of(h)
    assert (r.upstream_subject, r.email, r.email_verified, r.name, r.client_id, r.attempts) == \
        ("fb-sam", "sam@example.com", True, "Sam Stranger", "web", 1)
    assert r.upstream_issuer == h.config.upstream.issuer and r.id.startswith("gia_")
    (line,) = h.events("token_refused")
    assert line["reason"] == "access_denied: no membership", "B3's line is unchanged"
    assert not h.events("access_request_dropped")


def test_signing_in_again_updates_the_one_entry(h):
    refused(h)
    first = requests_of(h)[0]
    refused(h, claims={"email": "sam@work.example", "name": "Sam S."})
    (again,) = requests_of(h)
    assert again.id == first.id and again.attempts == 2 and again.first_seen == first.first_seen
    assert (again.email, again.email_verified, again.name) == ("sam@work.example", False, "Sam S."), "the latest"


@pytest.mark.parametrize("claims,expected", [
    ({}, (None, False, None)),
    ({"email": "x@example.com"}, ("x@example.com", False, None)),
    ({"email": "x@example.com", "email_verified": "true"}, ("x@example.com", True, None)),
    ({"email": "x@example.com", "email_verified": "yes"}, ("x@example.com", False, None)),
    ({"email_verified": True}, (None, False, None)),
    ({"name": "a\nb\x00c" + "n" * 300, "email": 7}, (None, False, "abc" + "n" * 197)),
])
def test_what_is_kept_of_the_token(h, claims, expected):
    refused(h, claims=claims)
    (r,) = requests_of(h)
    assert (r.email, r.email_verified, r.name) == expected


def test_only_what_b58_lists(h):
    refused(h, claims={**SAM, "agreement_version": 3, "phone_number": "+1 (555) 0100", "picture": "https://x/me"})
    with h.issuer.sessions._read() as db:
        (row,) = [dict(r) for r in db.execute("SELECT * FROM access_requests").fetchall()]
    assert set(row) == {"id", "upstream_issuer", "upstream_subject", "email", "email_verified", "name", "client_id",
                        "first_seen", "last_seen", "attempts"}
    # Values a timestamp or a random ID can't contain, so the check can't trip on them.
    assert "(555)" not in json.dumps(row) and "x/me" not in json.dumps(row)


def test_a_token_that_fails_its_checks_records_nothing(h):
    token = h.idp.id_token("fb-sam", **SAM)
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": token[:-4] + "AAAA",
            "subject_token_type": "urn:ietf:params:oauth:token-type:id_token", "client_id": "web",
            "resource": "https://agent.example.com"}
    assert h.post("/token", form).json()["error"] == "invalid_grant"
    assert requests_of(h) == []


@pytest.mark.parametrize("subject", ["x" * 256, "", "a\nb", None])
def test_a_subject_that_couldnt_be_a_member_isnt_kept(h, subject):
    """The OIDC upstream already refuses a sub over 255 characters; an
    upstream of your own might not."""
    import anyio

    from gatehouse_issuer.server.access_requests import note_refusal

    anyio.run(lambda: note_refusal(h.issuer, upstream_issuer="x", upstream_subject=subject, details=SAM,
                                   client_id="web"))
    assert requests_of(h) == []


def test_a_member_isnt_recorded(h):
    assert h.sign_in("fb-alice").status_code == 200
    assert requests_of(h) == []


def test_a_refused_sign_in_at_authorize_is_kept(h):
    """Someone signs in to the portal itself, through /authorize and the
    hand-off page, and isn't a member: refused as before, and kept."""
    from .authorize_support import Flow

    flow = Flow(h)
    start = flow.browser.get("/admin/ui/sign-in")
    handle = flow.handle_from_handoff(flow.browser.get(start.headers["location"]))
    back = flow.returned(flow.resume(flow.complete(handle, "fb-pat", email="pat@example.com", name="Pat")))
    assert back["error"] == "access_denied" and back["error_description"] == "this user isn't a member"
    (r,) = requests_of(h)
    assert (r.upstream_subject, r.email, r.email_verified, r.name, r.client_id) == \
        ("fb-pat", "pat@example.com", False, "Pat", "gatehouse-issuer-admin")
    (line,) = h.events("authorize_refused")
    assert line["reason"] == "access_denied: no membership", "the line a refusal writes without access requests"


def test_the_profile_stays_out_of_sessions(h):
    """The email and name an access request would keep ride on the pending
    sign-in, never into the session a member gets."""
    console = Console(h, "fb-root")
    sessions = h.issuer.sessions.sessions(member_id="root", now=int(time.time()))
    assert console and sessions and all("email" not in s.upstream_claims for s in sessions)


def test_a_refused_cookie_sign_in_is_kept(tmp_path):
    from starlette.testclient import TestClient

    from gatehouse_issuer.server import create_app

    h = seeded(Harness(tmp_path, overrides=ui_overrides(store=True, access_requests=True,
                                                         cookies={"clients": ["web"]})))
    browser = TestClient(create_app(h.issuer), base_url="https://testserver")
    form = {"client_id": "web", "subject_token": h.idp.id_token("fb-sam", **SAM), "resource": API}
    import urllib.parse

    r = browser.post("/cookie/sign-in", content=urllib.parse.urlencode(form),
                     headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": ISSUER})
    assert r.status_code == 400 and r.json()["error"] == "access_denied"
    assert [x.upstream_subject for x in requests_of(h)] == ["fb-sam"]


def test_the_cap_drops_the_least_recently_seen_and_audits_it(h):
    store = h.issuer.access_requests
    now = int(time.time())
    for i in range(ACCESS_REQUESTS_KEPT):
        store.record_access_request(upstream_issuer="x", upstream_subject=f"fb-{i}", email=None, email_verified=False,
                                    name=None, client_id="web", now=now - 1000 + i)
    refused(h)
    kept = {r.upstream_subject for r in requests_of(h)}
    assert len(kept) == ACCESS_REQUESTS_KEPT and "fb-sam" in kept and "fb-0" not in kept
    (line,) = h.events("access_request_dropped")
    assert line["count"] == 1 and line["outcome"] == "ok"


def test_the_trail_never_carries_who_they_are(h):
    refused(h)
    (r,) = requests_of(h)
    call(h, "POST", f"/admin/access-requests/{r.id}/approve", body={"id": "sam", "groups": ["buyers"]})
    refused(h, sub="fb-other", claims={"email": "other@example.com", "name": "Other Person"})
    (other,) = requests_of(h)
    call(h, "DELETE", f"/admin/access-requests/{other.id}")
    trail = json.dumps(h.audit)
    for secret in ("sam@example.com", "Sam Stranger", "fb-other", "other@example.com", "Other Person"):
        assert secret not in trail
    assert h.events("access_request_dismissed")


# --- the admin API (B61, B63, B64) ---------------------------------------------------------------------


def test_listing_needs_member_any_read(h):
    refused(h)
    r = call(h, "GET", "/admin/access-requests")
    assert r.status_code == 200
    (listed,) = r.json()["access_requests"]
    assert listed["sub_from_upstream"] == "fb-sam" and listed["email"] == "sam@example.com" and listed["attempts"] == 1
    r = call(h, "GET", "/admin/access-requests", "fb-olga")
    assert r.status_code == 403 and r.json()["error_description"] == "needs member.any.read"


def test_approving_creates_the_member_and_they_can_sign_in(h):
    refused(h)
    (req,) = requests_of(h)
    r = call(h, "POST", f"/admin/access-requests/{req.id}/approve",
             body={"id": "sam", "groups": ["buyers"], "org": "acme", "metadata": {"name": "Sam Stranger"}})
    assert r.status_code == 201, r.text
    assert r.json() == {"id": "sam", "sub_from_upstream": "fb-sam", "groups": ["buyers"], "org": "acme",
                        "metadata": {"name": "Sam Stranger"}}
    assert requests_of(h) == [], "the request goes with it"
    (saved,) = [x for x in h.events("member_saved") if x["sub"] == "sam"]
    assert saved["reason"] == "approved from an access request" and saved["by"] == "admin:root"
    assert h.sign_in("fb-sam").status_code == 200
    assert call(h, "POST", f"/admin/access-requests/{req.id}/approve", body={"id": "sam2"}).status_code == 404


def test_approving_is_checked_as_creating_a_member(h):
    refused(h)
    (req,) = requests_of(h)
    path = f"/admin/access-requests/{req.id}/approve"
    r = call(h, "POST", path, "fb-olga", body={"id": "sam", "org": "beta"})
    assert r.status_code == 403 and "member.any.manage" in r.json()["error_description"], "judged by the org chosen"
    r = call(h, "POST", path, "fb-olga", body={"id": "sam"})
    assert r.status_code == 403, "no org is any"
    r = call(h, "POST", path, body={"id": "sam", "groups": ["admins"]})
    assert r.status_code == 403 and "assignable" in r.json()["error_description"]
    assert requests_of(h) == [req], "a refusal keeps the request"
    r = call(h, "POST", path, "fb-olga", body={"id": "sam", "org": "acme", "groups": ["buyers"]})
    assert r.status_code == 201, "an org admin may approve into their own org"


@pytest.mark.parametrize("body,status,message", [
    ({"id": "alice"}, 409, "already exists"),
    ({"id": "bad id!"}, 400, "member ID"),
    ({}, 400, "id must be"),
    ({"id": "sam", "sub_from_upstream": "fb-root"}, 400, "comes from the access request"),
    ({"id": "sam", "colour": "red"}, 400, "unknown field"),
])
def test_approving_never_replaces_or_repoints_anyone(h, body, status, message):
    refused(h)
    (req,) = requests_of(h)
    r = call(h, "POST", f"/admin/access-requests/{req.id}/approve", body=body)
    assert r.status_code == status and message in r.json()["error_description"], r.text
    assert h.issuer.directory.member("alice").upstream_subject == "fb-alice"


def test_a_request_that_became_a_member_another_way_goes(h):
    refused(h)
    r = call(h, "PUT", "/admin/members/sam", body={"sub_from_upstream": "fb-sam", "groups": ["buyers"]})
    assert r.status_code == 201
    assert requests_of(h) == [] and call(h, "GET", "/admin/access-requests").json() == {"access_requests": []}


def test_dismissing_needs_member_any_manage(h):
    refused(h)
    (req,) = requests_of(h)
    assert call(h, "DELETE", f"/admin/access-requests/{req.id}", "fb-olga").status_code == 403
    assert call(h, "DELETE", f"/admin/access-requests/{req.id}").status_code == 204
    assert requests_of(h) == []
    (line,) = h.events("access_request_dismissed")
    assert line["by"] == "admin:root"
    assert call(h, "DELETE", f"/admin/access-requests/{req.id}").status_code == 404
    refused(h)
    assert len(requests_of(h)) == 1, "they come back if they try again"


def test_expired_requests_are_gone(h):
    store = h.issuer.access_requests
    now = int(time.time())
    store.record_access_request(upstream_issuer="x", upstream_subject="fb-old", email=None, email_verified=False,
                                name=None, client_id=None, now=now - 8 * 86400)
    (old,) = store.access_requests(now=now - 8 * 86400)
    assert call(h, "GET", "/admin/access-requests").json() == {"access_requests": []}
    assert call(h, "DELETE", f"/admin/access-requests/{old.id}").status_code == 404


def test_with_members_in_the_yaml_the_api_cant_approve(hy):
    refused(hy)
    (req,) = requests_of(hy)
    r = call(hy, "POST", f"/admin/access-requests/{req.id}/approve", body={"id": "sam"})
    assert r.status_code == 409 and "membership: store" in r.json()["error_description"]


# --- the portal (B61, B64) ----------------------------------------------------------------------------------


def test_the_portal_lists_them_for_admins_who_may(h):
    refused(h, claims={"email": "eve@example.com", "name": "<script>alert(1)</script>"})
    root = Console(h, "fb-root")
    home = root.get("/")
    assert "/admin/ui/access-requests" in home.text and "access requests" in home.text
    page = root.get("/access-requests")
    assert page.status_code == 200 and "fb-sam" in page.text
    assert "<script>alert" not in page.text and "&lt;script&gt;" in page.text
    assert "not verified" in page.text
    olga = Console(h, "fb-olga")
    assert "/admin/ui/access-requests" not in olga.get("/").text
    assert olga.get("/access-requests").status_code == 403


def test_the_portal_shows_nothing_when_off(tmp_path):
    h = seeded(Harness(tmp_path, overrides=ui_overrides(store=True)))
    root = Console(h, "fb-root")
    assert "access-requests" not in root.get("/").text
    assert root.get("/access-requests").status_code == 404


def review(console, h):
    (req,) = requests_of(h)
    page = console.get(f"/access-requests/{req.id}")
    assert page.status_code == 200, page.text
    return req, page


def test_approving_in_the_portal(h):
    refused(h)
    root = Console(h, "fb-root")
    req, page = review(root, h)
    assert re.search(r"name='id' value='sam'", page.text), "the ID starts as the email's local part"
    assert "Sam Stranger" in page.text and "verified" in page.text and "Approve and add as a member" in page.text
    form = {"id": "sam", "org": "acme", "group": "buyers", "metadata": '{"name": "Sam Stranger"}'}
    assert root.post(f"/access-requests/{req.id}/approve", form, headers={}).status_code == 403, "same-origin only"
    r = root.post(f"/access-requests/{req.id}/approve", form)
    assert r.status_code == 303 and r.headers["location"] == "/admin/ui/members/sam?done=approved"
    member = h.issuer.directory.member("sam")
    assert (member.upstream_subject, member.groups, member.org) == ("fb-sam", ("buyers",), "acme")
    assert "they are a member now" in root.get("/members/sam?done=approved").text
    assert requests_of(h) == []


def test_an_unverified_email_is_flagged(h):
    refused(h, claims={"email": "ceo@example.com", "name": "The CEO"})
    root = Console(h, "fb-root")
    _, page = review(root, h)
    assert "anyone could have typed it" in page.text


def test_dismissing_in_the_portal_needs_the_box(h):
    refused(h)
    root = Console(h, "fb-root")
    req, page = review(root, h)
    assert "Dismiss this request" in page.text
    assert root.post(f"/access-requests/{req.id}/dismiss", {}).status_code == 400
    r = root.post(f"/access-requests/{req.id}/dismiss", {"confirm": "yes"})
    assert r.status_code == 303 and r.headers["location"] == "/admin/ui/access-requests?done=dismissed"
    assert requests_of(h) == []


def test_with_members_in_the_yaml_the_portal_shows_the_entry(hy):
    import yaml

    refused(hy)
    root = Console(hy, "fb-root")
    req, page = review(root, hy)
    assert "Show the YAML entry" in page.text
    r = root.post(f"/access-requests/{req.id}/approve",
                  {"id": "sam", "group": "buyers", "org": "acme", "metadata": '{"email": "sam@example.com"}'})
    assert r.status_code == 200, r.text
    text = re.search(r"<pre>(.*?)</pre>", r.text, re.S).group(1).replace("&quot;", '"').replace("&#x27;", "'")
    assert yaml.safe_load(text) == {"members": [{"id": "sam", "sub_from_upstream": "fb-sam", "groups": ["buyers"],
                                                 "org": "acme", "metadata": {"email": "sam@example.com"}}]}
    assert hy.issuer.directory.member("sam") is None and len(requests_of(hy)) == 1, "nothing saved"
    hy.edit_config(lambda raw: raw["members"].append(yaml.safe_load(text)["members"][0]))
    assert hy.sign_in("fb-sam").status_code == 200
    assert root.get(f"/access-requests/{req.id}").status_code == 404, "gone once the file has them"
