"""Writable membership and the admin API (B19)."""

from __future__ import annotations

import json
import time

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config

from .admin_support import ADMIN, admin_overrides, seeded
from .server_support import API, ASSERTION, ISSUER, MCP, Harness, base_config


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path, overrides=admin_overrides())


@pytest.fixture
def hs(tmp_path):
    return seeded(Harness(tmp_path, overrides=admin_overrides(store=True)))


def token(h, sub="fb-root"):
    r = h.sign_in(sub, resource=ADMIN)
    assert r.status_code == 200, r.text
    return r.json()


def call(h, method, path, who="fb-root", body=None, bearer=None):
    headers = {"Authorization": f"Bearer {bearer or token(h, who)['access_token']}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
        return h.http.request(method, path, content=json.dumps(body), headers=headers)
    return h.http.request(method, path, headers=headers)


# --- who may call it ---------------------------------------------------------------------------


def test_off_unless_the_admin_audience_is_listed(tmp_path):
    assert Harness(tmp_path).http.get("/admin/members").status_code == 404


def test_it_needs_an_admin_token(h):
    r = h.http.get("/admin/members")
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer")
    other = h.sign_in("fb-root", resource=API).json()["access_token"]
    r = call(h, "GET", "/admin/members", bearer=other)
    assert r.status_code == 401 and "audience" in r.json()["error_description"]


def test_an_ended_session_ends_admin_access_at_once(h):
    admin = token(h)
    assert call(h, "GET", "/admin/members", bearer=admin["access_token"]).status_code == 200
    h.post("/revoke", {"token": admin["refresh_token"], "client_id": "web"})
    r = call(h, "GET", "/admin/members", bearer=admin["access_token"])
    assert r.status_code == 401 and "session" in r.json()["error_description"]


def test_automation_with_client_credentials(tmp_path):
    key = generate_es256()
    h = Harness(tmp_path, overrides=admin_overrides(ops_key=key))
    from gatehouse_issuer.client import make_client_assertion

    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": make_client_assertion(key, "ops", ISSUER + "/token"), "resource": ADMIN})
    assert r.status_code == 200, r.text
    assert len(call(h, "GET", "/admin/members", bearer=r.json()["access_token"]).json()["members"]) == 5


# --- reading ---------------------------------------------------------------------------------------


def test_an_org_admin_sees_their_org(h):
    ids = [m["id"] for m in call(h, "GET", "/admin/members", "fb-olga").json()["members"]]
    assert ids == ["alice", "dana", "olga"]
    assert len(call(h, "GET", "/admin/members").json()["members"]) == 5, "root sees everyone"
    assert call(h, "GET", "/admin/members", "fb-alice").json()["members"] == [], "a buyer sees nobody"


def test_reading_one_member(h):
    r = call(h, "GET", "/admin/members/alice", "fb-olga")
    assert r.status_code == 200 and r.json() == {"id": "alice", "sub_from_upstream": "fb-alice", "groups": ["buyers"],
                                                  "org": "acme", "metadata": {}}
    r = call(h, "GET", "/admin/members/evan", "fb-olga")
    assert r.status_code == 403 and r.json()["error_description"] == "needs member.any.read"
    assert call(h, "GET", "/admin/members/olga", "fb-olga").status_code == 200, "member.own.read"
    assert call(h, "GET", "/admin/members/nobody").status_code == 404


def test_with_members_in_the_yaml_writes_are_refused(h):
    r = call(h, "PUT", "/admin/members/frank", body={"sub_from_upstream": "fb-frank", "groups": ["buyers"]})
    assert r.status_code == 409 and "config as code" in r.json()["error_description"]


# --- writing (membership: store) ------------------------------------------------------------------


def test_an_org_admin_adds_a_member_who_can_then_sign_in(hs):
    r = call(hs, "PUT", "/admin/members/frank", "fb-olga",
             body={"sub_from_upstream": "fb-frank", "groups": ["buyers"], "org": "acme", "metadata": {"desk": 4}})
    assert r.status_code == 201, r.text
    saved = hs.events("member_saved")[-1]
    assert saved["by"] == "admin:olga" and saved["sub"] == "frank" and saved["reason"] == "created"
    signed_in = hs.sign_in("fb-frank", resource=API)
    assert signed_in.status_code == 200
    assert hs.validator(API).verify(signed_in.json()["access_token"]).perms.allows("order.own.read")
    again = call(hs, "PUT", "/admin/members/frank", "fb-olga", body={"sub_from_upstream": "fb-frank", "org": "acme"})
    assert again.status_code == 200 and hs.events("member_saved")[-1]["reason"] == "replaced"


@pytest.mark.parametrize("member_id,body,status,text", [
    ("frank", {"sub_from_upstream": "fb-frank", "groups": ["buyers"], "org": "beta"}, 403, "member.any.manage"),
    ("frank", {"sub_from_upstream": "fb-frank", "groups": ["buyers"]}, 403, "member.any.manage"),
    ("frank", {"sub_from_upstream": "fb-frank", "groups": ["admins"], "org": "acme"}, 403, "isn't assignable"),
    ("frank", {"sub_from_upstream": "fb-frank", "groups": ["org-admins"], "org": "acme"}, 403, "isn't assignable"),
    ("alice", {"sub_from_upstream": "fb-alice", "groups": ["buyers"], "org": "beta"}, 403, "member.any.manage"),
    ("evan", {"sub_from_upstream": "fb-evan", "groups": ["buyers"], "org": "acme"}, 403, "member.any.manage"),
    ("frank", {"sub_from_upstream": "fb-frank", "groups": ["nope"], "org": "acme"}, 400, "no group named"),
    ("frank", {"sub_from_upstream": "fb-frank", "role": "x", "org": "acme"}, 400, "unknown field"),
    ("frank", {"groups": ["buyers"], "org": "acme"}, 400, "sub_from_upstream"),
    ("frank", {"sub_from_upstream": "fb-alice", "org": "acme"}, 409, "another member"),
    ("bad id!", {"sub_from_upstream": "x", "org": "acme"}, 400, "member ID"),
])
def test_what_an_org_admin_may_not_do(hs, member_id, body, status, text):
    r = call(hs, "PUT", f"/admin/members/{member_id}", "fb-olga", body=body)
    assert r.status_code == status, r.text
    assert text in r.json()["error_description"]


def test_an_admin_cant_strip_a_group_only_the_yaml_manages(hs):
    r = call(hs, "PUT", "/admin/members/olga", "fb-olga", body={"sub_from_upstream": "fb-olga", "org": "acme"})
    assert r.status_code == 403 and "org-admins" in r.json()["error_description"]


def test_writes_need_json(hs):
    headers = {"Authorization": f"Bearer {token(hs)['access_token']}", "Content-Type": "text/plain"}
    assert hs.http.put("/admin/members/frank", content="x", headers=headers).status_code == 415


def test_deleting_a_member_ends_their_sessions(hs):
    alice = hs.sign_in("fb-alice", resource=API).json()
    r = call(hs, "DELETE", "/admin/members/alice", "fb-olga")
    assert r.status_code == 204
    assert hs.refresh(alice["refresh_token"]).status_code == 400
    assert hs.events("member_deleted")[-1]["count"] == 1
    assert hs.sign_in("fb-alice", resource=API).status_code == 400, "no longer a member"
    assert call(hs, "DELETE", "/admin/members/olga").status_code == 403, "olga's group is YAML-managed"


# --- sessions and consents -------------------------------------------------------------------------


def test_sessions_of_a_member_in_your_org(h):
    alice = h.sign_in("fb-alice", resource=API).json()
    listed = call(h, "GET", "/admin/sessions?member=alice", "fb-olga").json()["sessions"]
    assert len(listed) == 1 and listed[0]["client_id"] == "web" and listed[0]["origin"] == "id_token"
    sid = listed[0]["sid"]
    assert call(h, "DELETE", f"/admin/sessions/{sid}", "fb-olga").status_code == 204
    assert h.refresh(alice["refresh_token"]).status_code == 400
    assert h.events("session_revoked")[-1]["by"] == "admin:olga"
    assert call(h, "GET", "/admin/sessions?member=evan", "fb-olga").status_code == 403
    assert call(h, "DELETE", "/admin/sessions/s_unknown", "fb-olga").status_code == 403, "no probing for sessions"
    assert call(h, "DELETE", "/admin/sessions/s_unknown").status_code == 404


def test_revoking_every_session_of_a_member(h):
    for _ in range(2):
        h.sign_in("fb-dana", resource=API)
    r = call(h, "POST", "/admin/members/dana/revoke", "fb-olga")
    assert r.status_code == 200 and r.json() == {"revoked": 2}


def test_consents(h):
    now = int(time.time())
    h.issuer.authorizations.remember_consent(member_id="alice", client_id="https://c.example/c.json", resource=MCP,
                                             scope="orders:read", now=now, expires_at=now + 3600)
    listed = call(h, "GET", "/admin/consents?member=alice", "fb-olga").json()["consents"]
    assert listed[0]["client_id"] == "https://c.example/c.json"
    r = call(h, "DELETE", "/admin/consents/alice?client_id=https://c.example/c.json", "fb-olga")
    assert r.json() == {"revoked": 1}
    assert h.events("consent_revoked")[-1]["by"] == "admin:olga"
    assert call(h, "GET", "/admin/consents?member=evan", "fb-olga").status_code == 403


# --- config and the CLI -----------------------------------------------------------------------------


@pytest.mark.parametrize("change,match", [
    (lambda r: r.__setitem__("membership", "ldap"), "membership must be"),
    (lambda r: r.__setitem__("membership", "store"), "members: must be empty"),
    (lambda r: r["groups"].__setitem__("buyers", {"sets": ["buyer-basic"], "assignable": "yes"}), "true or false"),
    (lambda r: r["groups"].__setitem__("buyers", {"sets": ["buyer-basic"], "admin": True}), "unknown key"),
])
def test_bad_membership_config(tmp_path, change, match):
    raw = base_config(generate_es256(), generate_es256())
    change(raw)
    with pytest.raises(ConfigError, match=match):
        parse_config(raw, base_dir=tmp_path)


def test_the_long_group_form(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["groups"]["buyers"] = {"sets": ["buyer-basic"], "assignable": True}
    d = parse_config(raw, base_dir=tmp_path).directory
    assert d.groups["buyers"] == ("buyer-basic",) and d.assignable == {"buyers"}


def test_members_import_and_list(tmp_path, capsys):
    import yaml

    from gatehouse_issuer.server.cli import main

    h = Harness(tmp_path, overrides=admin_overrides(store=True))
    seed = tmp_path / "people.yaml"
    seed.write_text(yaml.safe_dump({"members": [
        {"id": "alice", "sub_from_upstream": "fb-alice", "groups": ["buyers"], "org": "acme"},
        {"id": "root", "sub_from_upstream": "fb-root", "groups": ["admins"]}]}))
    assert main(["members", "import", str(seed), "--config", str(h.config_path)]) == 0
    assert "2 new" in capsys.readouterr().out
    assert main(["members", "list", "--config", str(h.config_path)]) == 0
    out = capsys.readouterr().out
    assert "alice  upstream=fb-alice  groups=buyers  org=acme" in out
    assert h.sign_in("fb-root", resource=API).status_code == 200, "the running issuer sees them"
    seed.write_text(yaml.safe_dump({"members": [{"id": "x", "sub_from_upstream": "y", "groups": ["nope"]}]}))
    assert main(["members", "import", str(seed), "--config", str(h.config_path)]) == 1


# --- own scope doesn't let an admin change org --------------------------------------------------


def test_an_org_admin_cant_move_themselves_into_another_org(hs):
    r = call(hs, "PUT", "/admin/members/olga", "fb-olga", body={"sub_from_upstream": "fb-olga",
                                                                "groups": ["org-admins"], "org": "beta"})
    assert r.status_code == 403 and r.json()["error_description"] == "needs member.any.manage"
    assert hs.issuer.members.member("olga").org == "acme"


def test_an_org_admin_cant_move_a_member_out_of_the_org(hs):
    r = call(hs, "PUT", "/admin/members/alice", "fb-olga", body={"sub_from_upstream": "fb-alice",
                                                                 "groups": ["buyers"], "org": "beta"})
    assert r.status_code == 403


def test_an_admin_with_any_may_move_members(hs):
    r = call(hs, "PUT", "/admin/members/alice", body={"sub_from_upstream": "fb-alice", "groups": ["buyers"],
                                                      "org": "beta"})
    assert r.status_code == 200 and hs.issuer.members.member("alice").org == "beta"


def test_editing_your_own_record_in_place_is_own(hs):
    r = call(hs, "PUT", "/admin/members/olga", "fb-olga", body={"sub_from_upstream": "fb-olga",
                                                                "groups": ["org-admins"], "org": "acme",
                                                                "metadata": {"desk": 2}})
    assert r.status_code == 200


# --- who may call it: the edges -------------------------------------------------------------------


def test_an_agent_token_cant_use_the_admin_api(h):
    h.edit_config(lambda raw: raw["agents"]["support-bot"].__setitem__("resources", [MCP, ADMIN]))
    user = h.sign_in("fb-root").json()["access_token"]
    r = h.agent_exchange(user, resource=ADMIN)
    assert r.status_code == 200, r.text
    r = call(h, "GET", "/admin/members", bearer=r.json()["access_token"])
    assert r.status_code == 403 and "agent" in r.json()["error_description"]


def test_a_removed_service_client_loses_admin_access_at_once(tmp_path):
    key = generate_es256()
    h = Harness(tmp_path, overrides=admin_overrides(ops_key=key))
    from gatehouse_issuer.client import make_client_assertion

    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": make_client_assertion(key, "ops", ISSUER + "/token"), "resource": ADMIN})
    bearer = r.json()["access_token"]
    assert call(h, "GET", "/admin/members", bearer=bearer).status_code == 200
    h.edit_config(lambda raw: raw["clients"].pop("ops"))
    r = call(h, "GET", "/admin/members", bearer=bearer)
    assert r.status_code == 401 and r.headers["www-authenticate"] == 'Bearer error="invalid_token"'


def test_a_bearer_header_is_needed(h):
    r = h.http.get("/admin/members", headers={"Authorization": "Basic eDp5"})
    assert r.status_code == 401 and "Bearer header" in r.json()["error_description"]
    assert r.headers["cache-control"] == "no-store"


# --- what a write must look like --------------------------------------------------------------------


@pytest.mark.parametrize("body,text", [
    ({"sub_from_upstream": "fb-frank", "groups": "buyers"}, "groups must be a list"),
    ({"sub_from_upstream": "fb-frank", "groups": ["buyers", "buyers"]}, "each once"),
    ({"sub_from_upstream": "fb-frank", "groups": [1]}, "groups must be a list"),
    ({"sub_from_upstream": "fb-frank", "org": ""}, "org must be"),
    ({"sub_from_upstream": "fb-frank", "org": 7}, "org must be"),
    ({"sub_from_upstream": "fb-frank", "org": "x" * 129}, "org must be"),
    ({"sub_from_upstream": "fb-frank", "metadata": ["x"]}, "metadata must be"),
    ({"sub_from_upstream": "fb-frank", "metadata": {"bio": "x" * 4096}}, "at most 4 KB"),
    ({"sub_from_upstream": "x" * 256}, "sub_from_upstream"),
    ({"sub_from_upstream": 5}, "sub_from_upstream"),
])
def test_a_member_record_is_checked(hs, body, text):
    r = call(hs, "PUT", "/admin/members/frank", body=body)
    assert r.status_code == 400 and text in r.json()["error_description"], r.text
    assert hs.issuer.directory.member("frank") is None


def _raw_put(h, content: bytes, content_type="application/json"):
    headers = {"Authorization": f"Bearer {token(h)['access_token']}", "Content-Type": content_type}
    return h.http.put("/admin/members/frank", content=content, headers=headers)


@pytest.mark.parametrize("content,status,text", [
    (b"{not json", 400, "isn't JSON"),
    (b'["a list"]', 400, "must be a JSON object"),
    (b'{"sub_from_upstream": "' + b"x" * (32 * 1024) + b'"}', 413, "too large"),
])
def test_a_write_body_is_checked(hs, content, status, text):
    r = _raw_put(hs, content)
    assert r.status_code == status and text in r.json()["error_description"]


def test_a_json_content_type_with_parameters_is_json(hs):
    r = _raw_put(hs, json.dumps({"sub_from_upstream": "fb-frank", "groups": ["buyers"]}).encode(),
                 "Application/JSON; charset=utf-8")
    assert r.status_code == 201, r.text


def test_a_whole_policy_may_be_larger_than_a_member(tmp_path):
    """PUT /admin/policy reads up to 1 MB; past that it's refused unread."""
    from .test_admin_policy import POLICY, store_overrides, with_policy

    h = with_policy(Harness(tmp_path, overrides=store_overrides()))
    document = {**POLICY, "revision": 1}
    document["resources"] = {**POLICY["resources"], **{f"r{i}": {"description": "x" * 150, "actions": ["read"]}
                                                       for i in range(300)}}
    assert 32 * 1024 < len(json.dumps(document)) < 1024 * 1024
    r = call(h, "PUT", "/admin/policy", body=document)
    assert r.status_code == 200, r.text
    headers = {"Authorization": f"Bearer {token(h)['access_token']}", "Content-Type": "application/json"}
    r = h.http.put("/admin/policy", content=b'{"x": "' + b"y" * (1024 * 1024) + b'"}', headers=headers)
    assert r.status_code == 413


@pytest.mark.parametrize("path", ["/admin/sessions", "/admin/consents", "/admin/sessions?member="])
def test_listing_sessions_or_consents_names_the_member(h, path):
    r = call(h, "GET", path)
    assert r.status_code == 400 and "?member=ID" in r.json()["error_description"]


def test_deleting_a_member_who_isnt_there(hs):
    assert call(hs, "DELETE", "/admin/members/nobody").status_code == 404
    assert call(hs, "DELETE", "/admin/members/nobody", "fb-olga").status_code == 403, "no probing outside your org"


def test_deleting_with_members_in_the_yaml_is_refused(h):
    r = call(h, "DELETE", "/admin/members/alice")
    assert r.status_code == 409 and "config as code" in r.json()["error_description"]
    assert h.issuer.directory.member("alice") is not None


def test_an_admin_can_move_a_member_between_assignable_groups(tmp_path):
    raw = admin_overrides(store=True)
    raw["groups"]["sellers"] = {"sets": ["buyer-basic"], "assignable": True}
    h = seeded(Harness(tmp_path, overrides=raw))
    r = call(h, "PUT", "/admin/members/alice", "fb-olga",
             body={"sub_from_upstream": "fb-alice", "groups": ["sellers"], "org": "acme"})
    assert r.status_code == 200 and r.json()["groups"] == ["sellers"]


def test_with_policy_in_the_store_a_refusal_says_where_to_mark_a_group_assignable(tmp_path):
    from .test_admin_policy import store_overrides, with_policy

    h = with_policy(Harness(tmp_path, overrides=store_overrides()))
    r = call(h, "PUT", "/admin/members/frank", body={"sub_from_upstream": "fb-frank", "groups": ["admins"]})
    assert r.status_code == 403 and "a policy admin can mark it assignable" in r.json()["error_description"]


def test_reading_policy_revisions_with_the_policy_in_the_yaml(h):
    r = call(h, "GET", "/admin/policy/revisions")
    assert r.status_code == 409 and "policy: store" in r.json()["error_description"]
