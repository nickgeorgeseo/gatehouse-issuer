"""Editing policy in the admin API and the admin portal (decisions B54 to B57)."""

from __future__ import annotations

import html
import re
import sqlite3
import time

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server.membership import Member
from gatehouse_issuer.server.policy import PolicySource, parse_policy
from gatehouse_issuer.server.store import PolicyConflict

from .admin_support import ADMIN, seeded
from .server_support import API, Harness, jwk_for
from .test_admin import call
from .test_admin_ui import Console, ui_overrides

POLICY = {
    "resources": {
        "order": {"owner_field": "owner_id", "org_field": "org_id", "actions": ["read", "cancel"],
                  "fields": ["id", "owner_id", "org_id", "status", "cost"]},
    },
    "permission_sets": {
        "buyer-basic": ["order.own.read", "-order.own.read.cost"],
        "org-admin": ["member.org.*", "session.org.*", "consent.org.*", "member.own.read", "policy.any.read"],
        "everything": ["*"],
    },
    "groups": {"buyers": {"sets": ["buyer-basic"], "assignable": True}, "org-admins": ["org-admin"],
               "admins": ["everything"]},
}


def store_overrides(**extra) -> dict:
    raw = {**ui_overrides(store=True), "policy": "store", "groups": {}, "permission_sets": {}}
    raw.update(extra)
    return raw


def with_policy(h: Harness, policy: dict = POLICY) -> Harness:
    h.issuer.policy.store.save_policy(parse_policy(policy).to_document(), expected=0, now=int(time.time()), by="test",
                                      summary="seed")
    return seeded(h)


@pytest.fixture
def hp(tmp_path):
    return with_policy(Harness(tmp_path, overrides=store_overrides()))


@pytest.fixture
def hy(tmp_path):
    """The policy in the YAML, read-only here."""
    raw = ui_overrides()
    raw["permission_sets"]["org-admin"].append("policy.any.read")
    (tmp_path / "yaml").mkdir()
    return Harness(tmp_path / "yaml", overrides=raw)


def current(h) -> dict:
    return dict(h.issuer.policy.current(fresh=True)[1].to_document())


def rev(h) -> str:
    """The revision a whole-object form carries: the one in force when it was opened."""
    return str(h.issuer.policy.current(fresh=True)[0])


# --- the JSON API --------------------------------------------------------------------------------


def test_reading_the_policy(hp, hy):
    r = call(hp, "GET", "/admin/policy")
    body = r.json()
    assert r.status_code == 200 and body["source"] == "store" and body["revision"] == 1
    assert body["permission_sets"]["buyer-basic"] == ["-order.own.read.cost", "order.own.read"]
    assert body["resources"]["order"]["owner_field"] == "owner_id"
    body = call(hy, "GET", "/admin/policy").json()
    assert body["source"] == "yaml" and body["revision"] == 0 and "buyers" in body["groups"]


def test_reading_needs_policy_any_read(hp):
    r = call(hp, "GET", "/admin/policy", who="fb-alice")
    assert r.status_code == 403 and r.json()["error_description"] == "needs policy.any.read"


def test_replacing_the_policy(hp):
    document = current(hp)
    document["permission_sets"]["buyer-basic"].append("order.own.cancel")
    r = call(hp, "PUT", "/admin/policy", body={**document, "revision": 1})
    assert r.status_code == 200, r.text
    assert r.json()["revision"] == 2 and "order.own.cancel" in r.json()["permission_sets"]["buyer-basic"]
    event = hp.events("policy_saved")[-1]
    assert event["by"] == "admin:root" and event["revision"] == 2 and "order.own.cancel" in event["reason"]
    revisions = call(hp, "GET", "/admin/policy/revisions").json()["revisions"]
    assert [r["revision"] for r in revisions] == [2, 1] and revisions[0]["saved_by"] == "admin:root"


def test_a_stale_revision_is_refused(hp):
    document = current(hp)
    assert call(hp, "PUT", "/admin/policy", body={**document, "revision": 1}).status_code == 200, "no change is fine"
    hp.issuer.policy.store.save_policy(document, expected=1, now=int(time.time()), by="other", summary="x")
    r = call(hp, "PUT", "/admin/policy", body={**document, "revision": 1})
    assert r.status_code == 409 and "revision 2" in r.json()["error_description"]
    r = call(hp, "PUT", "/admin/policy", body=document)
    assert r.status_code == 400 and "name the revision" in r.json()["error_description"]


@pytest.mark.parametrize("change,status,message", [
    (lambda d: d["permission_sets"]["buyer-basic"].append("ordr.own.read"), 400, "no resource 'ordr'"),
    (lambda d: d["permission_sets"]["everything"].remove("*.*.*"), 409, "take policy.any.manage from you"),
    (lambda d: d["groups"].pop("buyers"), 409, "members are still in buyers: alice, dana, evan"),
    (lambda d: d.__setitem__("colour", "red"), 400, "unknown field 'colour'"),
])
def test_a_bad_policy_is_refused(hp, change, status, message):
    document = current(hp)
    change(document)
    r = call(hp, "PUT", "/admin/policy", body={**document, "revision": 1})
    assert r.status_code == status and message in r.json()["error_description"], r.text
    assert hp.issuer.policy.current(fresh=True)[0] == 1


def test_writes_need_policy_any_manage(hp):
    r = call(hp, "PUT", "/admin/policy", who="fb-olga", body={**current(hp), "revision": 1})
    assert r.status_code == 403 and "needs policy.any.manage" in r.json()["error_description"]


def test_yaml_policy_is_read_only_here(hy):
    r = call(hy, "PUT", "/admin/policy", body={"revision": 0})
    assert r.status_code == 409 and "policy: store" in r.json()["error_description"]


def test_a_yaml_ceiling_keeps_what_it_names(tmp_path):
    raw = store_overrides()
    raw["agents"] = {"helper": {"audience": API, "resources": [API], "ceiling": ["order.own.read.status"],
                                "jwk": jwk_for(generate_es256())}}
    h = with_policy(Harness(tmp_path, overrides=raw))
    document = current(h)
    document["resources"]["order"]["fields"].remove("status")
    r = call(h, "PUT", "/admin/policy", body={**document, "revision": 1})
    assert r.status_code == 409 and "agents.helper.ceiling" in r.json()["error_description"]


def test_a_group_a_service_client_names_cant_go(tmp_path):
    raw = store_overrides()
    raw["clients"]["ops"] = {"type": "service", "audiences": [API], "groups": ["machines"],
                             "jwk": jwk_for(generate_es256())}
    h = with_policy(Harness(tmp_path, overrides=raw), {**POLICY, "groups": {**POLICY["groups"], "machines": []}})
    assert h.issuer.directory.missing_groups() == []
    document = current(h)
    document["groups"].pop("machines")
    r = call(h, "PUT", "/admin/policy", body={**document, "revision": 1})
    assert r.status_code == 409 and "service client ops names machines" in r.json()["error_description"]


# --- the portal ----------------------------------------------------------------------------------


def test_the_portal_shows_the_policy_pages(hp):
    console = Console(hp)
    for path, text in (("/resources", "Add a resource"), ("/permission-sets", "Add a permission set"),
                       ("/groups", "Add a group"), ("/history", "#1"), ("/resources/order", "permits(&#x27;order&#x27;"),
                       ("/permission-sets/buyer-basic", "Denies read of the cost field on their own order"),
                       ("/groups/buyers", "What it allows"), ("/sessions", "live session")):
        r = console.get(path)
        assert r.status_code == 200 and text in r.text, (path, r.text[:300])
    home = console.get("/").text
    assert "resources in the catalog" in home and "Recent policy changes" in home


def test_policy_pages_need_policy_any_read(hp):
    console = Console(hp, "fb-alice")
    assert console.get("/permission-sets").status_code == 403
    assert "Permission sets" not in console.get("/").text, "and the navigation leaves them out"


def test_an_admin_without_manage_sees_no_editors(hp):
    page = Console(hp, "fb-olga").get("/permission-sets/buyer-basic")
    assert page.status_code == 200 and "Add a pattern" not in page.text and "Remove" not in page.text


def test_yaml_policy_pages_are_read_only(hy):
    page = Console(hy).get("/permission-sets")
    assert "Read-only" in page.text and "Add a permission set" not in page.text
    assert Console(hy).post("/permission-sets/new", {"name": "x"}).status_code == 409
    assert "History" not in Console(hy).get("/").text


def test_building_a_permission_set(hp):
    console = Console(hp)
    r = console.post("/permission-sets/new", {"name": "support", "patterns": "member.org.read\nsession.org.read"})
    assert r.status_code == 303 and r.headers["location"].endswith("/permission-sets/support?done=saved")
    page = console.get("/permission-sets/support?resource=order").text
    assert "name=resource value='order'" in page and "<option value='cancel'" in page
    assert "<option value='own' selected>" in page, "the narrowest scope by default"
    r = console.post("/permission-sets/support/add", {"effect": "grant", "resource": "order", "scope": "org",
                                                       "action": "read", "field": "*"})
    assert r.status_code == 303 and "resource=order" in r.headers["location"]
    console.post("/permission-sets/support/add", {"effect": "deny", "resource": "order", "scope": "org",
                                                  "action": "read", "field": "cost"})
    console.post("/permission-sets/support/add", {"pattern": "order.own.read"})
    sets = current(hp)["permission_sets"]
    assert sets["support"] == ["-order.org.read.cost", "member.org.read", "order.org.read", "order.own.read",
                               "session.org.read"]
    page = console.get("/permission-sets/support").text
    assert "Redundant: <code>order.org.read</code> already covers it." in page
    r = console.post("/permission-sets/support/add", {"pattern": "order.own.refund"})
    assert r.status_code == 400 and "no action &#x27;refund&#x27;" in r.text
    assert console.post("/permission-sets/support/remove", {"pattern": "order.own.read"}).status_code == 303
    assert console.post("/permission-sets/support/save", {"patterns": "member.org.read"}).status_code == 400, \
        "a whole set needs the revision it was made from"
    assert console.post("/permission-sets/support/save", {"patterns": "member.org.read", "revision": rev(hp)}) \
        .status_code == 303
    assert current(hp)["permission_sets"]["support"] == ["member.org.read"]
    assert console.post("/permission-sets/support/delete", {"confirm": "yes"}).status_code == 303
    assert "support" not in current(hp)["permission_sets"]
    by = {e["revision"]: e["by"] for e in hp.events("policy_saved")}
    assert set(by.values()) == {"admin:root"} and len(by) == 7


def test_a_set_a_group_holds_cant_go(hp):
    r = Console(hp).post("/permission-sets/buyer-basic/delete", {"confirm": "yes"})
    assert r.status_code == 409 and "groups still use buyer-basic: buyers" in r.text


def test_the_catalog(hp):
    console = Console(hp)
    r = console.post("/resources/new", [("name", "invoice"), ("description", "Bills"), ("scope", "org"),
                                        ("scope", "any"), ("actions", "read, pay"), ("fields", "id total\nnotes")])
    assert r.status_code == 303, r.text
    invoice = current(hp)["resources"]["invoice"]
    assert invoice == {"description": "Bills", "scopes": ["org", "any"], "actions": ["read", "pay"],
                       "fields": ["id", "total", "notes"]}
    assert console.post("/resources/new", [("name", "invoice"), ("scope", "any")]).status_code == 409
    console.post("/permission-sets/buyer-basic/add", {"pattern": "invoice.org.read.total"})
    r = console.post("/resources/invoice/save", [("revision", rev(hp)), ("scope", "org"), ("scope", "any"), ("actions", "read"),
                                                 ("fields", "id notes"), ("org_field", "")])
    assert r.status_code == 409 and "still uses the field" in r.text and "buyer-basic" in r.text
    r = console.post("/resources/invoice/save", [("revision", rev(hp)), ("scope", "any"), ("actions", "read pay"),
                                                 ("fields", "id total")])
    assert r.status_code == 409 and "still uses the scope" in r.text
    r = console.post("/resources/invoice/delete", {"confirm": "yes"})
    assert r.status_code == 409 and "permission sets still use invoice: buyer-basic" in r.text
    console.post("/permission-sets/buyer-basic/remove", {"pattern": "invoice.org.read.total"})
    assert console.post("/resources/invoice/delete", {"confirm": "yes"}).status_code == 303
    assert console.get("/resources/member").status_code == 200, "a built-in resource is shown"
    assert console.post("/resources/member/save", [("revision", rev(hp)), ("scope", "any")]).status_code == 400


def test_groups(hp):
    console = Console(hp)
    r = console.post("/groups/new", [("name", "support"), ("set", "org-admin"), ("assignable", "yes")])
    assert r.status_code == 303
    assert current(hp)["groups"]["support"] == {"sets": ["org-admin"], "assignable": True}
    assert "Nobody you may see is in it." in console.get("/groups/support").text
    console.post("/groups/support/save", [("set", "buyer-basic"), ("revision", rev(hp))])
    assert current(hp)["groups"]["support"] == {"sets": ["buyer-basic"], "assignable": False}
    r = console.post("/groups/buyers/delete", {"confirm": "yes"})
    assert r.status_code == 409 and "members are still in buyers" in r.text
    assert console.post("/groups/support/delete").status_code == 400, "needs its confirmation"
    assert console.post("/groups/support/delete", {"confirm": "yes"}).status_code == 303
    r = console.post("/groups/new", [("name", "bad name!")])
    assert r.status_code == 400


def test_no_lock_out_from_the_portal(hp):
    r = Console(hp).post("/permission-sets/everything/save", {"patterns": "member.any.*", "revision": rev(hp)})
    assert r.status_code == 409 and "take policy.any.manage from you" in r.text
    assert current(hp)["permission_sets"]["everything"] == ["*.*.*"]


def test_turning_the_catalog_on_explains_itself(tmp_path):
    h = with_policy(Harness(tmp_path, overrides=store_overrides()), {**POLICY, "resources": {}})
    r = Console(h).post("/resources/new", [("name", "invoice"), ("scope", "any"), ("actions", "read")])
    assert r.status_code == 400 and "turns on its checks, B57" in r.text and "no resource" in r.text


def test_history_and_restore(hp):
    console = Console(hp)
    console.post("/permission-sets/buyer-basic/add", {"pattern": "order.own.cancel"})
    assert "order.own.cancel" in current(hp)["permission_sets"]["buyer-basic"]
    page = console.get("/history/2").text
    assert "buyer-basic: added order.own.cancel" in page and "Restore this revision" not in page, "it's current"
    page = console.get("/history/1").text
    assert "Restore this revision" in page and "added permission set buyer-basic" in page
    assert console.post("/history/1/restore").status_code == 400
    r = console.post("/history/1/restore", {"confirm": "yes"})
    assert r.status_code == 303 and r.headers["location"].endswith("/history?done=restored")
    assert "order.own.cancel" not in current(hp)["permission_sets"]["buyer-basic"]
    assert hp.issuer.policy.store.policy(3).summary == "restored revision 1"
    assert console.get("/history/99").status_code == 404
    assert console.get("/history/x").status_code == 404


def test_a_save_another_replica_made_first_is_kept(hp):
    """A one-change form applies again to the newer revision."""
    store = hp.issuer.policy.store
    document = current(hp)
    document["permission_sets"]["org-admin"].append("key.any.read")
    real = store.save_policy
    calls = []

    def racing(body, *, expected, **kw):
        if not calls:
            calls.append(1)
            real(parse_policy(document).to_document(), expected=expected, now=int(time.time()), by="other",
                 summary="elsewhere")
        return real(body, expected=expected, **kw)

    store.save_policy = racing
    try:
        r = Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "order.own.cancel"})
    finally:
        store.save_policy = real
    assert r.status_code == 303
    sets = current(hp)["permission_sets"]
    assert "key.any.read" in sets["org-admin"] and "order.own.cancel" in sets["buyer-basic"]
    assert hp.issuer.policy.current()[0] == 3
    with pytest.raises(PolicyConflict):
        real({}, expected=1, now=0, by="x", summary="stale")


# --- importing from a database ----------------------------------------------------------------------


@pytest.fixture
def shop(tmp_path):
    path = tmp_path / "shop.db"
    db = sqlite3.connect(path)
    db.executescript("CREATE TABLE orders (id INTEGER, owner_id TEXT, org_id TEXT, total NUMERIC, cost NUMERIC);"
                     "CREATE TABLE products (id INTEGER, name TEXT, price NUMERIC);")
    db.close()
    return path


def test_import_from_a_database(tmp_path, shop):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})),
                    {**POLICY, "resources": {}})
    console = Console(h)
    assert "Read its schema" in console.get("/import").text
    page = console.get("/import?source=shop").text
    assert "name='name.0' value='order'" in page and "name='name.1' value='product'" in page
    assert "Also keeps cancel, note" in page and "<option value='owner_id' selected>" in page
    form = [("source", "shop"), ("t", "0"), ("table.0", "orders"), ("name.0", "order"), ("actions.0", "read"),
            ("owner.0", "owner_id"), ("org.0", "org_id"), ("t", "1"), ("table.1", "products"), ("name.1", "item"),
            ("actions.1", "read"), ("actions.1", "update"), ("owner.1", ""), ("org.1", "")]
    r = console.post("/import", form)
    assert r.status_code == 303 and r.headers["location"].endswith("/resources?done=imported"), r.text
    resources = current(h)["resources"]
    assert resources["order"]["actions"] == ["read", "cancel", "note"], "the YAML's agent ceiling names them"
    assert resources["order"]["owner_field"] == "owner_id"
    assert "cost" in resources["order"]["fields"] and resources["item"] == {
        "description": "From the products table", "scopes": ["any"], "actions": ["read", "update"],
        "fields": ["id", "name", "price"]}
    assert h.issuer.policy.store.policy(2).summary == "imported 2 resource(s) from shop"


def test_an_import_keeps_what_sets_already_use(tmp_path, shop):
    policy = {**POLICY, "resources": {}, "permission_sets": {**POLICY["permission_sets"],
                                                             "buyer-basic": ["order.own.cancel", "-order.own.read.legacy"]}}
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})), policy)
    console = Console(h)
    assert "Also keeps cancel, legacy, note" in console.get("/import?source=shop").text
    r = console.post("/import", [("source", "shop"), ("t", "0"), ("table.0", "orders"), ("name.0", "order"),
                                 ("actions.0", "read")])
    assert r.status_code == 303, r.text
    order = current(h)["resources"]["order"]
    assert order["actions"] == ["read", "cancel", "note"] and order["fields"][-1] == "legacy", \
        "cancel from a set; note from the YAML's agent ceiling"


@pytest.mark.parametrize("form,message", [
    ([("t", "0"), ("table.0", "orders"), ("name.0", "Order")], "lower-case"),
    ([("t", "0"), ("table.0", "gone"), ("name.0", "x")], "isn&#x27;t in the schema any more"),
    ([("t", "0"), ("table.0", "orders"), ("name.0", "member")], "issuer&#x27;s own"),
    ([("t", "0"), ("table.0", "orders"), ("name.0", "x"), ("t", "1"), ("table.1", "products"), ("name.1", "x")],
     "both be the resource"),
    ([("t", "0"), ("table.0", "orders"), ("name.0", "x"), ("owner.0", "nope")], "isn&#x27;t one of its columns"),
    ([], "tick at least one"),
])
def test_a_bad_import_is_refused(tmp_path, shop, form, message):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})))
    r = Console(h).post("/import", [("source", "shop"), *form])
    assert r.status_code in (400, 409) and message in r.text, r.text


def test_import_with_yaml_policy_prints_yaml(tmp_path, shop):
    raw = ui_overrides(schema_sources={"shop": {"sqlite": str(shop)}})
    h = Harness(tmp_path, overrides=raw)
    console = Console(h)
    r = console.post("/import", [("source", "shop"), ("t", "0"), ("table.0", "orders"), ("name.0", "order"),
                                 ("actions.0", "read"), ("owner.0", "owner_id")])
    assert r.status_code == 200 and "resources:" in r.text and "owner_field: owner_id" in r.text


def test_no_sources_explains_how_to_add_one(hp):
    page = Console(hp).get("/import").text
    assert "schema_sources:" in page and "PGPASSWORD" in page


def test_an_unreadable_source_is_a_clear_error(tmp_path):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"x": {"sqlite": "missing.db"}})))
    r = Console(h).get("/import?source=x")
    assert r.status_code == 502 and "no SQLite file" in r.text


# --- people ------------------------------------------------------------------------------------------


def test_the_sessions_page_and_revoking_from_it(hp):
    body = hp.sign_in("fb-alice", resource=API).json()
    hp.sign_in("fb-evan", resource=API)
    console = Console(hp)
    page = console.get("/sessions").text
    assert "<code>alice</code>" in page and "<code>evan</code>" in page and "Any client" in page
    assert "<code>evan</code>" not in console.get("/sessions?member=ali").text
    sid = re.search(r"/admin/ui/sessions/([^/]+)/revoke'><input type=hidden name='member' value='alice'", page).group(1)
    r = console.post(f"/sessions/{sid}/revoke", {"member": "alice", "return_to": "sessions"})
    assert r.status_code == 303 and r.headers["location"].endswith("/sessions?done=revoked")
    assert hp.refresh(body["refresh_token"]).status_code == 400
    r = console.post(f"/sessions/{sid}/revoke", {"member": "alice", "return_to": "https://evil.example.com"})
    assert r.status_code == 404
    olga = Console(hp, "fb-olga").get("/sessions").text
    assert "<code>evan</code>" not in olga, "an org admin sees only their org's sessions"


def test_the_member_page_shows_what_they_can_do(hp):
    page = Console(hp).get("/members/alice").text
    assert "What they can do" in page and "cost" in page and "Fields hidden" in page


def test_members_find_by_name_and_email(hp):
    hp.issuer.members.put_member(Member("zoe", "fb-zoe", ("buyers",), "acme",
                                        {"name": "Zoë Park", "email": "zoe@acme.test"}), now=0)
    console = Console(hp)
    page = console.get("/members?q=acme.test").text
    assert "<code>zoe</code>" in page and "Zoë Park" in page and "<code>alice</code>" not in page


# --- the command line --------------------------------------------------------------------------------


def cli(capsys, *argv):
    from gatehouse_issuer.server.cli import main

    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_policy_import_export_and_history(tmp_path, capsys):
    import yaml

    h = Harness(tmp_path, overrides=store_overrides(audit={"jsonl": "audit.jsonl"}))
    path = str(h.config_path)
    seed = tmp_path / "policy.yaml"
    seed.write_text(yaml.safe_dump(POLICY))
    code, out, _ = cli(capsys, "policy", "import", str(seed), "--config", path)
    assert code == 0 and out.startswith("saved revision 1:") and "added group admins" in out
    assert "policy_saved" in (tmp_path / "audit.jsonl").read_text()
    code, out, _ = cli(capsys, "policy", "import", str(seed), "--config", path)
    assert code == 0 and "nothing to change" in out
    seed.write_text(yaml.safe_dump({"permission_sets": {"extra": ["order.own.read"]}}))
    code, out, _ = cli(capsys, "policy", "import", str(seed), "--config", path)
    assert code == 0 and "added permission set extra" in out
    assert set(h.issuer.policy.current(fresh=True)[1].permission_sets) == {"buyer-basic", "org-admin", "everything",
                                                                           "extra"}, "merged, not replaced"
    code, out, _ = cli(capsys, "policy", "export", "--config", path)
    exported = yaml.safe_load(out)
    assert code == 0 and out.startswith("# policy revision 2") and exported["groups"]["admins"]["sets"] == ["everything"]
    seed.write_text(yaml.safe_dump({"permission_sets": {"everything": ["*"]}, "groups": {"admins": ["everything"]}}))
    code, out, _ = cli(capsys, "policy", "replace", str(seed), "--config", path)
    assert code == 0 and "removed resource order" in out
    code, out, _ = cli(capsys, "policy", "history", "--config", path)
    assert code == 0 and out.splitlines()[0].startswith("#3") and "cli" in out
    seed.write_text(yaml.safe_dump({"permission_sets": {"bad": ["ord*"]}}))
    code, _, err = cli(capsys, "policy", "import", str(seed), "--config", path)
    assert code == 1 and "permission_sets.bad" in err


def test_policy_commands_with_the_policy_in_the_yaml(tmp_path, capsys, shop):
    raw = ui_overrides(schema_sources={"shop": {"sqlite": str(shop)}})
    h = Harness(tmp_path, overrides=raw)
    path = str(h.config_path)
    code, out, _ = cli(capsys, "policy", "export", "--config", path)
    assert code == 0 and "buyer-basic" in out
    code, _, err = cli(capsys, "policy", "history", "--config", path)
    assert code == 2 and "policy: store" in err
    code, out, _ = cli(capsys, "policy", "schema", "shop", "--config", path)
    import yaml

    resources = yaml.safe_load(out)["resources"]
    assert code == 0 and resources["order"]["owner_field"] == "owner_id" and "product" in resources
    code, _, err = cli(capsys, "policy", "schema", "nope", "--config", path)
    assert code == 2 and "shop" in err
    code, out, _ = cli(capsys, "check", "--config", path)
    assert "schema sources: shop" in out


def test_members_import_checks_groups_against_the_stored_policy(tmp_path, capsys):
    import yaml

    h = with_policy(Harness(tmp_path, overrides=store_overrides()))
    seed = tmp_path / "people.yaml"
    seed.write_text(yaml.safe_dump({"members": [{"id": "frank", "sub_from_upstream": "fb-frank", "groups": ["buyers"]}]}))
    code, out, _ = cli(capsys, "members", "import", str(seed), "--config", str(h.config_path))
    assert code == 0 and "1 new" in out
    seed.write_text(yaml.safe_dump({"members": [{"id": "x", "sub_from_upstream": "y", "groups": ["nope"]}]}))
    code, _, err = cli(capsys, "members", "import", str(seed), "--config", str(h.config_path))
    assert code == 1 and "no group named 'nope'" in err
    code, out, _ = cli(capsys, "check", "--config", str(h.config_path))
    assert "in the store: members and policy" in out


# --- what the independent review found ----------------------------------------------------------------


def test_a_whole_set_saved_from_a_stale_page_is_refused(hp):
    """Admin A opens a set's text box; admin B adds a denial; A's save mustn't drop it."""
    opened = rev(hp)
    assert f"name=revision value='{opened}'" in Console(hp).get("/permission-sets/buyer-basic").text
    Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "-order.own.read.status"})
    r = Console(hp).post("/permission-sets/buyer-basic/save",
                         {"patterns": "order.own.read\n-order.own.read.cost\norder.own.cancel", "revision": opened})
    assert r.status_code == 409 and "reload it" in r.text
    assert "-order.own.read.status" in current(hp)["permission_sets"]["buyer-basic"]


def test_a_group_saved_from_a_stale_page_is_refused(hp):
    opened = rev(hp)
    console = Console(hp)
    console.post("/groups/org-admins/save", [("set", "org-admin"), ("set", "buyer-basic"), ("revision", opened)])
    r = console.post("/groups/org-admins/save", [("set", "org-admin"), ("assignable", "yes"), ("revision", opened)])
    assert r.status_code == 409
    assert current(hp)["groups"]["org-admins"] == {"sets": ["org-admin", "buyer-basic"], "assignable": False}


def test_a_demoted_admin_loses_admin_rights_at_once(hp):
    """Their token still says *, but their groups no longer do."""
    hp.issuer.members.put_member(Member("root2", "fb-root2", ("admins",), None), now=0)
    old = hp.sign_in("fb-root2", resource=ADMIN).json()["access_token"]
    assert call(hp, "GET", "/admin/policy", bearer=old).status_code == 200
    hp.issuer.members.put_member(Member("root2", "fb-root2", ("buyers",), None), now=0)
    document = current(hp)
    document["permission_sets"]["buyer-basic"].append("policy.any.manage")
    r = call(hp, "PUT", "/admin/policy", bearer=old, body={**document, "revision": int(rev(hp))})
    assert r.status_code == 403 and r.json()["error_description"] == "needs policy.any.manage"
    assert call(hp, "GET", "/admin/members", bearer=old).json()["members"] == [], "no one, not even themselves"
    assert "policy.any.manage" not in current(hp)["permission_sets"]["buyer-basic"]


def broken(h) -> None:
    """A newest revision this version can't parse (a newer version wrote it, say)."""
    store = h.issuer.policy.store
    store.save_policy({"permission_sets": {"x": ["order.own.read"]}, "colour": "red"},
                      expected=store.policy_revision(), now=int(time.time()), by="newer", summary="from the future")


def test_a_revision_that_wont_load_is_superseded_by_the_next_save(hp):
    broken(hp)
    restarted = PolicySource(hp.issuer.policy.store)
    assert restarted.current()[0] == 1 and restarted.head == 2, "a restarted replica agrees on revision 1"
    assert hp.issuer.policy.current(fresh=True)[0] == 1
    assert any("revision 2 doesn't load" in e.get("reason", "") for e in hp.events("policy_load_failed"))
    r = Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "order.own.cancel"})
    assert r.status_code == 303, r.text
    assert hp.issuer.policy.current(fresh=True)[0] == 3 and "order.own.cancel" in \
        current(hp)["permission_sets"]["buyer-basic"]
    body = call(hp, "GET", "/admin/policy").json()
    assert call(hp, "PUT", "/admin/policy", body={**{k: body[k] for k in ("resources", "permission_sets", "groups")},
                                                  "revision": body["revision"]}).status_code == 200


def test_the_cli_recovers_from_a_revision_that_wont_load(hp, capsys):
    import yaml

    broken(hp)
    path = str(hp.config_path)
    code, out, _ = cli(capsys, "policy", "export", "--config", path)
    assert code == 0 and "# policy revision 1" in out and "the newest, 2, doesn't load" in out
    tmp = hp.tmp / "policy.yaml"
    tmp.write_text("\n".join(line for line in out.splitlines() if not line.startswith("#")))
    code, out, err = cli(capsys, "policy", "replace", str(tmp), "--config", path)
    assert code == 0 and "saving over it" in err and "saved revision 3: saved revision 1 again" in out
    assert hp.issuer.policy.current(fresh=True)[0] == 3
    tmp.write_text(yaml.safe_dump({"permission_sets": {"extra": ["order.own.read"]}}))
    broken(hp)
    code, out, _ = cli(capsys, "policy", "import", str(tmp), "--config", path)
    assert code == 0 and "added permission set extra" in out and hp.issuer.policy.current(fresh=True)[0] == 5


def test_group_pages_show_only_members_the_admin_may_see(hp):
    olga = Console(hp, "fb-olga")
    page = olga.get("/groups/buyers").text
    assert "<code>alice</code>" in page and "<code>evan</code>" not in page and "Members you may see (2)" in page
    assert "<code>evan</code>" in Console(hp).get("/groups/buyers").text


def test_switching_where_policy_lives_needs_a_restart(hp):
    def to_yaml(raw):
        raw["policy"] = "yaml"
        raw["permission_sets"] = {"everything": ["*"]}
        raw["groups"] = {"admins": ["everything"]}

    hp.edit_config(to_yaml)
    directory = hp.issuer.directory
    assert directory.policy_in_store and "buyers" in directory.groups, "the store's policy stays in force"
    failed = hp.events("config_reload_failed")
    assert failed and "policy: changed; restart the issuer" in failed[-1]["reason"]


# --- the editor's refusals ------------------------------------------------------------------------------


@pytest.mark.parametrize("path,form,status,text", [
    ("/resources/nope/save", [("scope", "any"), ("actions", "read")], 404, "no such resource"),
    ("/resources/nope/delete", [("confirm", "yes")], 404, "no such resource"),
    ("/permission-sets/new", [("name", "buyer-basic")], 409, "already a permission set named"),
    ("/permission-sets/nope/save", [("patterns", "order.own.read")], 404, "no such permission set"),
    ("/permission-sets/nope/add", [("pattern", "order.own.read")], 404, "no such permission set"),
    ("/permission-sets/nope/remove", [("pattern", "order.own.read")], 404, "no such permission set"),
    ("/permission-sets/buyer-basic/remove", [("pattern", "order.own.cancel")], 404, "doesn&#x27;t have"),
    ("/permission-sets/nope/delete", [("confirm", "yes")], 404, "no such permission set"),
    ("/permission-sets/buyer-basic/add", [("pattern", "order.own")], 400, "order.own"),
    ("/permission-sets/new", [("name", "x"), ("patterns", "order.own.read\nord*")], 400, "ord*"),
    ("/groups/new", [("name", "buyers")], 409, "already a group named"),
    ("/groups/nope/save", [("set", "buyer-basic")], 404, "no such group"),
    ("/groups/nope/delete", [("confirm", "yes")], 404, "no such group"),
    ("/groups/new", [("name", "g"), ("set", "nope")], 400, "no permission set named"),
    ("/history/x/restore", [("confirm", "yes")], 404, "no such revision"),
    ("/history/99/restore", [("confirm", "yes")], 404, "no such revision"),
    ("/groups/org-admins/save", [("set", "org-admin"), ("revision", "1x")], 400, "which revision"),
])
def test_what_the_editor_refuses(hp, path, form, status, text):
    if path.endswith("/save") and not any(k == "revision" for k, _ in form):
        form = [*form, ("revision", rev(hp))]
    r = Console(hp).post(path, form)
    assert r.status_code == status and text in r.text, r.text[-600:]
    assert hp.issuer.policy.current(fresh=True)[0] == 1, "nothing saved"


@pytest.mark.parametrize("path", ["/resources/nope", "/permission-sets/nope", "/groups/nope"])
def test_a_page_for_something_that_isnt_there(hp, path):
    assert Console(hp).get(path).status_code == 404


def test_adding_a_pattern_the_set_has_saves_nothing(hp):
    r = Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "order.own.read"})
    assert r.status_code == 303 and hp.issuer.policy.current(fresh=True)[0] == 1
    assert not hp.events("policy_saved")


def test_a_typed_pattern_is_saved_in_its_canonical_form(hp):
    Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "  order.own.cancel  "})
    assert "order.own.cancel" in current(hp)["permission_sets"]["buyer-basic"]


def test_a_resource_with_the_fields_that_decide_own_and_org(hp):
    console = Console(hp)
    r = console.post("/resources/new", [("name", "ticket"), ("scope", "own"), ("scope", "org"), ("scope", "any"),
                                        ("actions", "read close"), ("fields", "id owner org"),
                                        ("owner_field", "owner"), ("org_field", "org")])
    assert r.status_code == 303 and r.headers["location"].endswith("/resources/ticket?done=saved")
    assert current(hp)["resources"]["ticket"]["owner_field"] == "owner"
    page = console.get("/resources/ticket").text
    assert "permits(&#x27;ticket&#x27;, &#x27;close&#x27;, owner=lambda r: r.owner, org=lambda r: r.org)" in page
    assert "<option value='owner' selected>" in page and "Saved." in console.get("/resources/ticket?done=saved").text
    r = console.post("/resources/ticket/save", [("revision", rev(hp)), ("scope", "any"), ("actions", "read close"),
                                                ("fields", "id owner org"), ("owner_field", ""), ("org_field", "")])
    assert r.status_code == 303 and r.headers["location"].endswith("/resources/ticket?done=saved")
    assert "owner_field" not in current(hp)["resources"]["ticket"]
    assert "resource ticket: owner field now none" in hp.issuer.policy.store.policy(3).summary


def test_a_resource_with_no_actions_has_no_permits_snippet(hp):
    console = Console(hp)
    assert console.post("/resources/new", [("name", "note"), ("scope", "any")]).status_code == 303
    page = console.get("/resources/note").text
    assert "Use it in code" not in page and "No permission set names it yet." in page


def test_removing_an_action_a_set_uses_is_refused_but_others_can_change(hp):
    console = Console(hp)
    r = console.post("/resources/order/save", [("revision", rev(hp)), ("scope", "own"), ("scope", "org"),
                                               ("scope", "any"), ("actions", "cancel"),
                                               ("fields", "id owner_id org_id status cost")])
    assert r.status_code == 409 and "buyer-basic still uses the action &#x27;read&#x27;" in r.text
    r = console.post("/resources/order/save", [("revision", rev(hp)), ("scope", "own"), ("scope", "org"),
                                               ("scope", "any"), ("actions", "read cancel"),
                                               ("fields", "id owner_id org_id cost"), ("owner_field", "owner_id")])
    assert r.status_code == 303, r.text
    assert current(hp)["resources"]["order"]["fields"] == ["id", "owner_id", "org_id", "cost"]


def test_an_admin_who_may_only_read_policy_sees_no_editors(hp):
    olga = Console(hp, "fb-olga")
    assert "Add a resource" not in olga.get("/resources").text
    assert "Add a group" not in olga.get("/groups").text and "<h2>Edit" not in olga.get("/groups/buyers").text
    page = olga.get("/resources/order").text
    assert "<h2>Edit" not in page and "Remove this resource" not in page
    assert "Restore this revision" not in olga.get("/history/1").text
    r = olga.post("/groups/new", [("name", "x")])
    assert r.status_code == 403 and "needs policy.any.manage" in r.text


def test_the_pattern_builder(hp):
    console = Console(hp)
    page = console.get("/permission-sets/buyer-basic?resource=*").text
    assert "name=resource value='*'" in page and "<option value='cancel'" in page and "<option value='cost'" in page
    page = console.get("/permission-sets/buyer-basic?resource=member").text
    assert "<option value='manage'" in page, "the issuer's own resources too"
    page = console.get("/permission-sets/buyer-basic?resource=nope").text
    assert "2. Grant or deny" not in page and "1. Resource" in page
    r = console.post("/permission-sets/buyer-basic/add", {"effect": "grant", "resource": "*", "scope": "own",
                                                           "action": "read", "field": "*"})
    assert r.status_code == 303 and "*.own.read" in current(hp)["permission_sets"]["buyer-basic"]


def test_without_a_catalog_a_pattern_is_typed(tmp_path):
    h = with_policy(Harness(tmp_path, overrides=store_overrides()), {**POLICY, "resources": {}})
    console = Console(h)
    page = console.get("/permission-sets/buyer-basic").text
    assert "name='pattern'" in page and "1. Resource" not in page
    assert console.post("/permission-sets/buyer-basic/add", {"pattern": "invoice.org.read"}).status_code == 303
    assert "invoice.org.read" in current(h)["permission_sets"]["buyer-basic"], "any pattern that parses"


def test_a_whole_object_form_racing_another_save_is_refused(hp):
    """Another replica saves between this form's read and its write."""
    store = hp.issuer.policy.store
    real = store.save_policy
    calls = []

    def racing(body, *, expected, **kw):
        if not calls:
            calls.append(1)
            real(current(hp), expected=expected, now=int(time.time()), by="other", summary="elsewhere")
        return real(body, expected=expected, **kw)

    store.save_policy = racing
    try:
        r = Console(hp).post("/groups/org-admins/save", [("set", "org-admin"), ("assignable", "yes"),
                                                         ("revision", rev(hp))])
    finally:
        store.save_policy = real
    assert r.status_code == 409 and "another change was saved first (revision 2)" in r.text
    assert current(hp)["groups"]["org-admins"]["assignable"] is False


def test_a_one_change_form_gives_up_if_the_policy_keeps_changing(hp):
    store = hp.issuer.policy.store
    real = store.save_policy

    def always_racing(body, *, expected, **kw):
        real(current(hp), expected=expected, now=int(time.time()), by="other", summary="elsewhere")
        return real(body, expected=expected, **kw)

    store.save_policy = always_racing
    try:
        r = Console(hp).post("/permission-sets/buyer-basic/add", {"pattern": "order.own.cancel"})
    finally:
        store.save_policy = real
    assert r.status_code == 409 and "kept changing" in r.text
    assert "order.own.cancel" not in current(hp)["permission_sets"]["buyer-basic"]


def test_the_revision_before_the_oldest_kept_one_is_said_to_be_gone(hp):
    store = hp.issuer.policy.store
    document = current(hp)
    for i in range(200):
        document["permission_sets"]["buyer-basic"] = ["order.own.read", "-order.own.read.cost"] + \
            (["order.own.cancel"] if i % 2 == 0 else [])
        store.save_policy(document, expected=store.policy_revision(), now=int(time.time()), by="loop", summary=f"{i}")
    assert store.policy(1) is None and store.policy(2) is not None
    page = Console(hp).get("/history/2").text
    assert "(the revision before it is no longer kept)" in page
    assert Console(hp).get("/history/1").status_code == 404


@pytest.mark.parametrize("revision", [-1, True, "1", None])
def test_a_put_names_a_whole_revision_number(hp, revision):
    body = {**current(hp)}
    if revision is not None:
        body["revision"] = revision
    r = call(hp, "PUT", "/admin/policy", body=body)
    assert r.status_code == 400 and "name the revision" in r.json()["error_description"]


def test_revisions_need_policy_any_read(hp):
    assert call(hp, "GET", "/admin/policy/revisions", who="fb-olga").status_code == 200
    r = call(hp, "GET", "/admin/policy/revisions", who="fb-alice")
    assert r.status_code == 403 and r.json()["error_description"] == "needs policy.any.read"


def test_a_service_client_may_edit_policy_but_not_lock_itself_out(tmp_path):
    from gatehouse_issuer.client import make_client_assertion

    from .server_support import ASSERTION, ISSUER

    key = generate_es256()
    raw = store_overrides()
    raw["clients"]["ops"] = {"type": "service", "audiences": [ADMIN], "groups": ["admins"], "jwk": jwk_for(key)}
    h = with_policy(Harness(tmp_path, overrides=raw))
    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": make_client_assertion(key, "ops", ISSUER + "/token"), "resource": ADMIN})
    bearer = r.json()["access_token"]
    document = current(h)
    document["permission_sets"]["everything"] = ["member.any.*"]
    r = call(h, "PUT", "/admin/policy", bearer=bearer, body={**document, "revision": 1})
    assert r.status_code == 409 and "take policy.any.manage from you" in r.json()["error_description"]
    document = current(h)
    document["permission_sets"]["buyer-basic"].append("order.own.cancel")
    r = call(h, "PUT", "/admin/policy", bearer=bearer, body={**document, "revision": 1})
    assert r.status_code == 200 and h.events("policy_saved")[-1]["by"] == "admin:ops"


def test_the_portal_shows_what_the_policy_doesnt_back(tmp_path):
    raw = store_overrides()
    raw["clients"]["ops"] = {"type": "service", "audiences": [API], "groups": ["machines"],
                             "jwk": jwk_for(generate_es256())}
    raw["agents"] = {"helper": {"audience": API, "resources": [API], "ceiling": ["order.own.refund"],
                                "jwk": jwk_for(generate_es256())}}
    h = with_policy(Harness(tmp_path, overrides=raw))
    warnings = call(h, "GET", "/admin/policy").json()["warnings"]
    assert any("service client ops names group 'machines'" in w for w in warnings)
    assert any("agents.helper.ceiling" in w and "refund" in w for w in warnings)
    console = Console(h)
    for path in ("/", "/policy"):
        page = console.get(path).text
        assert "service client ops names group &#x27;machines&#x27;" in page and "agents.helper.ceiling" in page, path


# --- importing: the rest -----------------------------------------------------------------------------


def test_an_import_lists_the_tables_it_leaves_out(tmp_path):
    path = tmp_path / "odd.db"
    db = sqlite3.connect(path)
    db.executescript('CREATE TABLE "注文" (id INTEGER); CREATE TABLE orders (id INTEGER);')
    db.close()
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"odd": {"sqlite": str(path)}})))
    page = html.unescape(Console(h).get("/import?source=odd").text)
    assert "Tables left out" in page and "<code>注文</code>" in page
    assert "no a-z or 0-9 in its name to make a resource name from" in page
    assert "name='name.0' value='order'" in page, "the rest import as before"


def test_an_import_of_only_tables_it_cant_name(tmp_path):
    path = tmp_path / "odd.db"
    db = sqlite3.connect(path)
    db.executescript('CREATE TABLE "注文" (id INTEGER);')
    db.close()
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"odd": {"sqlite": str(path)}})))
    page = html.unescape(Console(h).get("/import?source=odd").text)
    assert "Tables left out" in page and "No tables or views this role can see." not in page
    assert "Add to the catalog" not in page


def test_an_import_from_an_empty_database(tmp_path):
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"e": {"sqlite": str(empty)}})))
    page = Console(h).get("/import?source=e").text
    assert "No tables or views this role can see." in page and "Add to the catalog" not in page


def test_an_import_shows_what_it_would_add_to_existing_resources(tmp_path):
    path = tmp_path / "shop.db"
    db = sqlite3.connect(path)
    db.executescript('CREATE TABLE orders (id INTEGER, owner_id TEXT, org_id TEXT, status TEXT, cost NUMERIC,'
                     ' "Weird Col" TEXT, "é" TEXT); CREATE TABLE notes (id INTEGER);')
    db.close()
    policy = {**POLICY, "resources": {**POLICY["resources"],
                                      "note": {"scopes": ["any"], "actions": ["read", "create", "update", "delete"],
                                               "fields": ["id"]}}}
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(path)}})), policy)
    page = Console(h).get("/import?source=shop").text
    assert "adds 1 field(s)" in page and "up to date" in page
    assert "Skipped (not a usable name): é" in page
    assert re.search(r"name=t value='1' checked", page) and not re.search(r"name=t value='0' checked", page), \
        "what's already up to date starts unticked"


def test_reading_a_schema_needs_only_policy_read_but_saving_needs_manage(tmp_path, shop):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})))
    olga = Console(h, "fb-olga")
    page = olga.get("/import?source=shop").text
    assert "Adding them needs policy.any.manage." in page and "Add to the catalog" not in page
    r = olga.post("/import", [("source", "shop"), ("t", "0"), ("table.0", "orders"), ("name.0", "order")])
    assert r.status_code == 403 and current(h)["resources"] == POLICY["resources"]
    assert Console(h, "fb-alice").get("/import?source=shop").status_code == 403


def test_an_import_names_a_source_the_yaml_has(tmp_path, shop):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})))
    console = Console(h)
    r = console.post("/import", [("source", "../etc"), ("t", "0"), ("table.0", "orders"), ("name.0", "order")])
    assert r.status_code == 400 and "no such schema source" in r.text
    page = console.get("/import?source=nope").text
    assert "Choose a database" in page and "Read its schema" in page


def test_an_import_from_a_source_that_has_gone(tmp_path, shop):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})))
    console = Console(h)
    shop.unlink()
    r = console.post("/import", [("source", "shop"), ("t", "0"), ("table.0", "orders"), ("name.0", "order")])
    assert r.status_code == 502 and "no SQLite file" in r.text


def test_an_import_with_unticked_actions_keeps_only_valid_ones(tmp_path, shop):
    h = with_policy(Harness(tmp_path, overrides=store_overrides(schema_sources={"shop": {"sqlite": str(shop)}})))
    r = Console(h).post("/import", [("source", "shop"), ("t", "1"), ("table.1", "products"), ("name.1", "product"),
                                    ("actions.1", "read"), ("actions.1", "Bad Action")])
    assert r.status_code == 303, r.text
    assert current(h)["resources"]["product"]["actions"] == ["read"]


def test_deleting_the_group_new_members_join_is_allowed_and_flagged(tmp_path):
    """B71: a group new_members names that's gone refuses every join until it's fixed."""
    policy = {**POLICY, "groups": {**POLICY["groups"], "newcomers": {"sets": ["buyer-basic"], "assignable": True}}}
    h = with_policy(Harness(tmp_path, overrides=store_overrides(new_members={"groups": ["newcomers"]})), policy)
    before = call(h, "GET", "/admin/policy").json()["warnings"]
    assert not any("new_members" in w for w in before)
    assert Console(h).post("/groups/newcomers/delete", {"confirm": "yes"}).status_code == 303
    warnings = call(h, "GET", "/admin/policy").json()["warnings"]
    assert [w for w in warnings if w not in before] == [
        "new_members.groups: no group named 'newcomers': nobody can join at sign-in until it's fixed"]
    assert h.sign_in("fb-stranger", resource=API).status_code == 400
    assert "no group named 'newcomers'" in h.events("token_refused")[-1]["reason"]
