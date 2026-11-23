"""Users who join at their first sign-in: new_members (B69 to B72)."""

from __future__ import annotations

import copy
import re
import time

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.admission import Admit, Reject
from gatehouse_issuer.server.membership import ADMIN_UI_CLIENT
from gatehouse_issuer.server.policy import parse_policy

from .admin_support import admin_overrides, seeded
from .authorize_support import SPA_CB, Flow, authorize_overrides, pkce
from .server_support import API, MCP, Harness, base_config
from .test_policy import SEEDED, store_overrides

NEW_ID = re.compile(r"m-[a-z2-7]{12}")
ZOE = {"email": "zoe@example.com", "email_verified": True}


def joining(**new_members) -> dict:
    raw = admin_overrides(store=True)
    raw["new_members"] = {"groups": ["buyers"], **new_members}
    return raw


@pytest.fixture
def hj(tmp_path):
    return seeded(Harness(tmp_path, overrides=joining(org_from_claim="org_id")))


def refused(r, h, reason):
    assert r.status_code == 400 and r.json() == {"error": "access_denied",
                                                 "error_description": "this user isn't a member"}
    assert h.events("token_refused")[-1]["reason"] == "access_denied: " + reason


def stored(h, upstream):
    return h.issuer.members.member_by_upstream(upstream)


# --- joining ---------------------------------------------------------------------------------------


def test_a_stranger_joins_at_their_first_sign_in(hj):
    r = hj.sign_in("fb-zoe", resource=API, claims={**ZOE, "org_id": "acme"})
    assert r.status_code == 200, r.text
    token = hj.validator(API).verify(r.json()["access_token"])
    assert NEW_ID.fullmatch(token.subject), "a random ID, so a new identity provider keeps it (B70)"
    assert token.perms.allows("order.own.read") and token.claims["org"] == "acme"
    zoe = stored(hj, "fb-zoe")
    assert zoe.id == token.subject and zoe.groups == ("buyers",) and zoe.org == "acme"
    assert dict(zoe.metadata) == {"email": "zoe@example.com"}, "the portal shows who the ID belongs to"
    (joined,) = hj.events("member_joined")
    assert joined["sub"] == zoe.id and joined["client_id"] == "web" and joined["grant"] == "id_token"
    assert hj.events("token_issued")[-1]["sub"] == zoe.id

    again = hj.sign_in("fb-zoe", resource=API, claims={**ZOE, "org_id": "beta"})
    assert hj.validator(API).verify(again.json()["access_token"]).subject == zoe.id
    assert len(hj.events("member_joined")) == 1 and stored(hj, "fb-zoe").org == "acme", "joined once, as it was"


def test_an_existing_member_signs_in_as_before(hj):
    assert hj.sign_in("fb-alice", resource=API).status_code == 200
    assert hj.events("member_joined") == []


def test_without_new_members_a_stranger_is_still_refused(tmp_path):
    h = seeded(Harness(tmp_path, overrides=admin_overrides(store=True)))
    refused(h.sign_in("fb-zoe", resource=API, claims=ZOE), h, "no membership")
    assert stored(h, "fb-zoe") is None


def test_no_email_and_no_org_claim_still_joins(hj):
    r = hj.sign_in("fb-zoe", resource=API)
    assert r.status_code == 200
    zoe = stored(hj, "fb-zoe")
    assert zoe.org is None and dict(zoe.metadata) == {}
    assert "org" not in hj.validator(API).verify(r.json()["access_token"]).claims


def test_an_unverified_email_isnt_copied(hj):
    assert hj.sign_in("fb-zoe", resource=API, claims={"email": "ceo@example.com"}).status_code == 200
    assert dict(stored(hj, "fb-zoe").metadata) == {}


@pytest.mark.parametrize("value", [["acme"], "", 7, "x" * 129])
def test_an_org_claim_that_isnt_an_org_id_refuses_the_join(hj, value):
    refused(hj.sign_in("fb-zoe", resource=API, claims={"org_id": value}), hj,
            "no membership, and can't join: new_members.org_from_claim: the org_id claim isn't an org ID")
    assert stored(hj, "fb-zoe") is None


# --- email domains ---------------------------------------------------------------------------------


@pytest.mark.parametrize("claims,why", [
    ({}, "the upstream gave no verified email"),
    ({"email": "zoe@example.com"}, "the upstream gave no verified email"),
    ({"email": "zoe@example.com", "email_verified": "true"}, "the upstream gave no verified email"),
    ({"email": "zoe@elsewhere.com", "email_verified": True}, "the email's domain isn't listed"),
    ({"email": "zoe@mail.example.com", "email_verified": True}, "the email's domain isn't listed"),
    ({"email": "zoe@example.com@elsewhere.com", "email_verified": True}, "the email's domain isn't listed"),
])
def test_email_domains_take_only_verified_emails_there(tmp_path, claims, why):
    h = seeded(Harness(tmp_path, overrides=joining(email_domains=["example.com"])))
    refused(h.sign_in("fb-zoe", resource=API, claims=claims), h,
            f"no membership, and can't join: new_members.email_domains: {why}")
    assert stored(h, "fb-zoe") is None


def test_an_email_in_a_listed_domain_joins(tmp_path):
    h = seeded(Harness(tmp_path, overrides=joining(email_domains=["example.com"])))
    r = h.sign_in("fb-zoe", resource=API, claims={"email": "Zoe@EXAMPLE.com", "email_verified": True})
    assert r.status_code == 200, r.text
    assert dict(stored(h, "fb-zoe").metadata) == {"email": "Zoe@EXAMPLE.com"}


# --- hooks -----------------------------------------------------------------------------------------


def test_the_hooks_see_the_member_about_to_be_made_and_a_rejection_stores_nothing(tmp_path):
    seen = []

    def agreement_v3(claims, member, stage):
        seen.append((member, stage))
        return Admit() if claims.get("agreement_version", 0) >= 3 else Reject("buyer agreement v3 not signed")

    h = seeded(Harness(tmp_path, overrides=joining(), hooks=[agreement_v3]))
    r = h.sign_in("fb-zoe", resource=API)
    assert r.status_code == 400 and r.json()["error_description"] == "buyer agreement v3 not signed"
    assert stored(h, "fb-zoe") is None and h.events("member_joined") == []
    (rejected,) = h.events("admission_rejected")
    assert "sub" not in rejected, "that ID never existed"
    assert h.events("token_refused") == [], "the hook's line is the one line"
    (member, stage), = seen
    assert NEW_ID.fullmatch(member.id) and member.groups == ("buyers",) and stage == "login"

    assert h.sign_in("fb-zoe", resource=API, claims={"agreement_version": 3}).status_code == 200
    assert stored(h, "fb-zoe").id == seen[-1][0].id, "the member the hooks admitted is the one stored"


# --- groups ----------------------------------------------------------------------------------------


def test_a_group_that_stops_being_assignable_closes_joining(tmp_path):
    """policy: store (B71): checked at every join, fail closed, flagged in the portal."""
    raw = {**store_overrides(), "new_members": {"groups": ["buyers"]}}
    h = seeded(Harness(tmp_path, overrides=raw))
    store = h.issuer.policy.store
    store.save_policy(parse_policy(SEEDED).to_document(), expected=0, now=int(time.time()), by="test", summary="seed")
    h.issuer.policy.current(fresh=True)
    assert h.sign_in("fb-zoe", resource=API).status_code == 200

    locked = copy.deepcopy(SEEDED)
    locked["groups"]["buyers"]["assignable"] = False
    store.save_policy(parse_policy(locked).to_document(), expected=1, now=int(time.time()), by="test", summary="lock")
    h.issuer.policy.current(fresh=True)
    refused(h.sign_in("fb-yan", resource=API), h,
            "no membership, and can't join: new_members.groups: 'buyers' isn't assignable")
    assert h.sign_in("fb-zoe", resource=API).status_code == 200, "members who joined keep signing in"
    warnings = h.issuer.directory.new_member_problems()
    assert warnings == ["new_members.groups: 'buyers' isn't assignable"]
    from gatehouse_issuer.server.admin.policy_admin import PolicyAdmin

    assert any("nobody can join" in w for w in PolicyAdmin(h.issuer).snapshot().warnings)


# --- every sign-in path ----------------------------------------------------------------------------


def authorize_joining() -> dict:
    raw = authorize_overrides(membership="store", members=[], new_members={"groups": ["buyers"]})
    raw["groups"] = {"buyers": {"sets": ["buyer-basic"], "assignable": True}, "admins": ["everything"],
                     "billing": ["invoice-reader"]}
    return raw


def test_a_stranger_joins_at_authorize_too(tmp_path):
    h = Harness(tmp_path, overrides=authorize_joining())
    flow = Flow(h)
    verifier, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize("spa", SPA_CB, challenge=challenge, resource=API))
    back = flow.returned(flow.resume(flow.complete(handle, "fb-zoe", **ZOE)))
    r = flow.redeem(back["code"], verifier, "spa", SPA_CB, API)
    assert r.status_code == 200, r.text
    zoe = stored(h, "fb-zoe")
    assert h.validator(API).verify(r.json()["access_token"]).subject == zoe.id
    assert dict(zoe.metadata) == {"email": "zoe@example.com"}, "the claims a join reads outlive the hand-off"
    assert h.events("member_joined")[0]["grant"] == "authorization_code"


def test_the_admin_ui_never_makes_members(tmp_path):
    import anyio

    from gatehouse_issuer.server.errors import OAuthError
    from gatehouse_issuer.server.joining import sign_in_member

    h = Harness(tmp_path, overrides=authorize_joining())

    async def admin_sign_in():
        await sign_in_member(h.issuer, "fb-zoe", claims=ZOE, hook_claims={"sub": "fb-zoe"},
                             grant="authorization_code", client_id=ADMIN_UI_CLIENT)

    with pytest.raises(OAuthError, match="isn't a member") as exc:
        anyio.run(admin_sign_in)
    assert exc.value.audit_reason == "no membership" and stored(h, "fb-zoe") is None


def test_a_refused_join_at_authorize_says_why_in_the_audit_line(tmp_path):
    raw = authorize_joining()
    raw["new_members"]["email_domains"] = ["example.com"]
    h = Harness(tmp_path, overrides=raw)
    flow = Flow(h)
    _, challenge = pkce()
    handle = flow.handle_from_handoff(flow.authorize("spa", SPA_CB, challenge=challenge, resource=API))
    back = flow.returned(flow.resume(flow.complete(handle, "fb-zoe", email="zoe@elsewhere.com",
                                                   email_verified=True)))
    assert back["error"] == "access_denied" and back["error_description"] == "this user isn't a member"
    assert h.events("authorize_refused")[-1]["reason"] == (
        "access_denied: no membership, and can't join: new_members.email_domains: the email's domain isn't listed")


# --- config ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("change,match", [
    (lambda r: r.update(membership="yaml", members=[]), "new_members needs membership: store"),
    (lambda r: r["new_members"].pop("groups"), "new_members.groups is required"),
    (lambda r: r["new_members"].update(groups=["nope"]), "no group named 'nope'"),
    (lambda r: r["new_members"].update(groups=["admins"]), "'admins' isn't assignable"),
    (lambda r: r["new_members"].update(groups=["buyers", "buyers"]), "listed twice"),
    (lambda r: r["new_members"].update(role="admin"), "unknown key 'role'"),
    (lambda r: r["new_members"].update(email_domains=["*.example.com"]), "must be a lower-case domain"),
    (lambda r: r["new_members"].update(email_domains=["Example.com"]), "must be a lower-case domain"),
    (lambda r: r["new_members"].update(org_from_claim=""), "org_from_claim must be"),
    (lambda r: r["new_members"].update(org_from_claim=["org"]), "org_from_claim must be"),
])
def test_bad_new_members_config(tmp_path, change, match):
    raw = {**base_config(generate_es256(), generate_es256()), **joining()}
    change(raw)
    with pytest.raises(ConfigError, match=re.escape(match)):
        parse_config(raw, base_dir=tmp_path)


def test_new_members_may_give_no_groups(tmp_path):
    raw = {**base_config(generate_es256(), generate_es256()), **joining()}
    raw["new_members"]["groups"] = []
    assert parse_config(raw, base_dir=tmp_path).directory.new_members.groups == ()


def test_the_portal_shows_the_setting(tmp_path):
    from .test_admin_ui import Console, ui_overrides

    raw = ui_overrides(store=True, new_members={"groups": ["buyers"], "email_domains": ["example.com"]})
    page = Console(seeded(Harness(tmp_path, overrides=raw))).get("/policy")
    assert page.status_code == 200
    assert "New members at sign-in" in page.text and "example.com" in page.text


def test_mcp_is_not_a_join_audience(hj):
    """Joining doesn't widen what a client may ask for: the audience rules still apply."""
    r = hj.sign_in("fb-zoe", resource=MCP)
    assert r.status_code == 400 and r.json()["error"] == "invalid_target"
    assert stored(hj, "fb-zoe") is None


# --- with access requests on: joining comes first ----------------------------------------------------


def both_on(tmp_path, **kw):
    from .test_admin_ui import ui_overrides

    raw = ui_overrides(store=True, access_requests=True,
                       new_members={"groups": ["buyers"], "email_domains": ["example.com"]})
    return seeded(Harness(tmp_path, overrides=raw, **kw))


def kept(h):
    return [r.upstream_subject for r in h.issuer.access_requests.access_requests(now=int(time.time()))]


def test_someone_who_joins_leaves_no_access_request(tmp_path):
    h = both_on(tmp_path)
    assert h.sign_in("fb-zoe", resource=API, claims=ZOE).status_code == 200
    assert stored(h, "fb-zoe") is not None and kept(h) == []


def test_someone_who_cant_join_is_kept_as_a_request(tmp_path):
    """Neither a member nor able to join: B3's refusal, which B58 keeps."""
    h = both_on(tmp_path)
    refused(h.sign_in("fb-zoe", resource=API, claims={"email": "zoe@elsewhere.com", "email_verified": True}), h,
            "no membership, and can't join: new_members.email_domains: the email's domain isn't listed")
    assert kept(h) == ["fb-zoe"] and stored(h, "fb-zoe") is None


def test_someone_a_hook_rejects_isnt_kept(tmp_path):
    """So an admin can't approve someone past a hook."""
    h = both_on(tmp_path, hooks=[lambda claims, member, stage: Reject("buyer agreement v3 not signed")])
    r = h.sign_in("fb-zoe", resource=API, claims=ZOE)
    assert r.status_code == 400 and r.json()["error_description"] == "buyer agreement v3 not signed"
    assert kept(h) == [] and stored(h, "fb-zoe") is None


def test_joining_later_clears_the_request(tmp_path):
    h = both_on(tmp_path)
    assert h.sign_in("fb-zoe", resource=API, claims={"email": "zoe@example.com"}).status_code == 400, "unverified"
    assert kept(h) == ["fb-zoe"]
    assert h.sign_in("fb-zoe", resource=API, claims=ZOE).status_code == 200
    assert kept(h) == [], "as saving a member through the API clears it"


# --- a join that collides ----------------------------------------------------------------------------


def test_a_member_id_thats_taken_is_drawn_again(hj, monkeypatch):
    from gatehouse_issuer.server import joining as joining_module

    ids = iter(["alice", "m-aaaaaaaaaaaa"])
    monkeypatch.setattr(joining_module, "new_member_id", lambda: next(ids))
    r = hj.sign_in("fb-zoe", resource=API, claims=ZOE)
    assert r.status_code == 200, r.text
    assert hj.validator(API).verify(r.json()["access_token"]).subject == "m-aaaaaaaaaaaa"
    zoe = stored(hj, "fb-zoe")
    assert zoe.id == "m-aaaaaaaaaaaa" and dict(zoe.metadata) == {"email": "zoe@example.com"}
    assert stored(hj, "fb-alice").id == "alice", "the member who had the ID keeps it"
    assert hj.events("member_joined")[0]["sub"] == "m-aaaaaaaaaaaa"


def test_an_id_taken_three_times_running_is_a_server_error(hj, monkeypatch):
    from gatehouse_issuer.server import joining as joining_module

    monkeypatch.setattr(joining_module, "new_member_id", lambda: "alice")
    r = hj.sign_in("fb-zoe", resource=API)
    assert r.status_code == 500
    assert r.json() == {"error": "server_error", "error_description": "couldn't make a member ID"}
    assert stored(hj, "fb-zoe") is None and hj.events("member_joined") == []


def test_two_first_sign_ins_at_once_make_one_member(tmp_path):
    """The other sign-in joins while this one's hooks run: this one gets
    that member, and only that sign-in writes member_joined (B69)."""
    from gatehouse_issuer.server.membership import Member

    joined_meanwhile = []

    def other_sign_in_joins_first(claims, member, stage):
        if not joined_meanwhile:
            other = Member("m-bbbbbbbbbbbb", "fb-zoe", ("buyers",), None)
            joined_meanwhile.append(h.issuer.members.join_member(other, now=int(time.time())))
        return Admit()

    h = seeded(Harness(tmp_path, overrides=joining(), hooks=[other_sign_in_joins_first]))
    r = h.sign_in("fb-zoe", resource=API, claims=ZOE)
    assert r.status_code == 200, r.text
    assert h.validator(API).verify(r.json()["access_token"]).subject == "m-bbbbbbbbbbbb"
    assert stored(h, "fb-zoe").id == "m-bbbbbbbbbbbb"
    assert h.events("member_joined") == [], "the sign-in that made the member writes the line"
    assert h.events("token_issued")[-1]["sub"] == "m-bbbbbbbbbbbb"
