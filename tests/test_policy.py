"""The resource catalog, and policy kept in the store (decisions B54 to B57)."""

from __future__ import annotations

import time

import pytest

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.permissions import Pattern
from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.policy import (BUILTIN_RESOURCES, EMPTY_POLICY, PolicySource, describe_changes,
                                            parse_policy, shown, summarise)
from gatehouse_issuer.server.store import SqliteStore

from .admin_support import ADMIN, admin_overrides, seeded
from .server_support import API, Harness, base_config

ORDER = {"scopes": ["own", "org", "any"], "owner_field": "owner_id", "org_field": "org_id",
         "actions": ["read", "cancel", "note"], "fields": ["id", "owner_id", "org_id", "status", "cost"]}
INVOICE = {"actions": ["read"], "fields": ["id", "total"]}
CATALOG = {"order": ORDER, "invoice": INVOICE}


def config(tmp_path, **changes):
    raw = base_config(generate_es256(), generate_es256())
    raw.update(changes)
    return parse_config(raw, base_dir=tmp_path)


# --- the catalog (B55, B57) -----------------------------------------------------------------------


def test_no_catalog_accepts_any_pattern_that_parses(tmp_path):
    d = config(tmp_path).directory
    assert not d.catalog.enabled and "member" in d.catalog.every


def test_a_catalog_in_the_yaml_parses(tmp_path):
    d = config(tmp_path, resources=CATALOG).directory
    order = d.catalog.resources["order"]
    assert order.scopes == ("own", "org", "any") and order.actions == ("read", "cancel", "note")
    assert order.owner_field == "owner_id" and order.permits_call("cancel") == \
        "permits('order', 'cancel', owner=lambda r: r.owner_id, org=lambda r: r.org_id)"
    assert d.catalog.resources["invoice"].scopes == ("own", "org", "any"), "all three by default"


@pytest.mark.parametrize("where,value,message", [
    ("permission_sets", {"buyer-basic": ["ordr.own.read"]}, "no resource 'ordr'"),
    ("permission_sets", {"buyer-basic": ["-order.own.read.costt"]}, "no field 'costt'"),
    ("permission_sets", {"buyer-basic": ["order.own.refund"]}, "no action 'refund'"),
    ("permission_sets", {"buyer-basic": ["*.own.refund"]}, "any resource has no action 'refund'"),
    ("permission_sets", {"buyer-basic": ["*.own.read.nope"]}, "any resource has no field 'nope'"),
])
def test_a_pattern_naming_something_the_catalog_lacks_is_refused(tmp_path, where, value, message):
    raw = base_config(generate_es256(), generate_es256())
    raw["resources"] = CATALOG
    raw[where] = {**raw[where], **value}
    with pytest.raises(ConfigError, match=message):
        parse_config(raw, base_dir=tmp_path)


def test_a_scope_the_resource_lacks_is_refused(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["resources"] = {**CATALOG, "invoice": {**INVOICE, "scopes": ["org", "any"]}}
    with pytest.raises(ConfigError, match="'invoice' has no 'own' scope"):
        parse_config(raw, base_dir=tmp_path)
    raw["permission_sets"]["buyer-basic"][-1] = "invoice.org.read"
    assert parse_config(raw, base_dir=tmp_path).directory.catalog.enabled


@pytest.mark.parametrize("ceiling", [
    lambda raw: raw["agents"]["support-bot"].__setitem__("ceiling", ["order.own.reed"]),
    lambda raw: raw["agents"]["support-bot"].__setitem__("needs_user_pin", ["order.*.cancle"]),
    lambda raw: raw.__setitem__("scopes", {"orders:read": ["ordr.own.read"]}),
])
def test_ceilings_in_the_yaml_are_checked_too(tmp_path, ceiling):
    raw = base_config(generate_es256(), generate_es256())
    raw["resources"] = CATALOG
    ceiling(raw)
    with pytest.raises(ConfigError, match="catalog"):
        parse_config(raw, base_dir=tmp_path)


def test_wildcards_and_the_issuers_own_resources_always_pass(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["resources"] = CATALOG
    raw["permission_sets"]["everything"] = ["*", "order.*", "*.*.read", "member.org.manage", "policy.any.read",
                                            "-session.own.revoke", "key.*"]
    assert parse_config(raw, base_dir=tmp_path).directory.catalog.enabled


@pytest.mark.parametrize("resource,message", [
    ({"member": {"actions": ["read"]}}, "issuer's own resources"),
    ({"Order": {"actions": ["read"]}}, "lower-case"),
    ({"order": {"actions": ["read", "read"]}}, "listed twice"),
    ({"order": {"scopes": ["mine"]}}, "isn't a scope"),
    ({"order": {"scopes": []}}, "at least one"),
    ({"order": {"actions": ["read"], "fields": ["a"], "owner_field": "b"}}, "isn't one of its fields"),
    ({"order": {"scopes": ["any"], "fields": ["owner"], "owner_field": "owner"}}, "isn't one of its scopes"),
    ({"order": {"actions": ["read"], "colour": "red"}}, "unknown key 'colour'"),
    ({"order": {"description": "x" * 201}}, "at most 200"),
])
def test_a_resource_is_checked(resource, message):
    with pytest.raises(ConfigError, match=message):
        parse_policy({"resources": resource})


def test_builtin_resources():
    assert set(BUILTIN_RESOURCES) == {"member", "session", "consent", "policy", "key"}
    assert BUILTIN_RESOURCES["policy"].scopes == ("any",) and BUILTIN_RESOURCES["policy"].actions == ("read", "manage")


def test_a_policy_document_round_trips():
    policy = parse_policy({"resources": CATALOG, "permission_sets": {"b": ["order.own.read", "-order.own.read.cost"]},
                           "groups": {"g": ["b"], "h": {"sets": ["b"], "assignable": True}}})
    document = policy.to_document()
    assert document["groups"] == {"g": {"sets": ["b"], "assignable": False}, "h": {"sets": ["b"], "assignable": True}}
    assert parse_policy(document) == policy


def test_named_is_what_sets_use():
    policy = parse_policy({"permission_sets": {"b": ["order.own.read", "-order.own.read.cost", "order.org.cancel",
                                                    "*.own.read", "invoice.*"]}})
    named = policy.named()
    assert named["order"].actions == {"read", "cancel"} and named["order"].fields == {"cost"}
    assert named["order"].scopes == {"own", "org"} and named["invoice"].actions == set() and "*" not in named


def test_shown_folds_trailing_wildcards():
    assert [shown(p) for p in ("*.*.*", "-*.*.*", "order.*.*", "order.own.*", "order.own.read", "*.own.read")] == \
        ["*", "-*", "order.*", "order.own.*", "order.own.read", "*.own.read"]
    for text in ("*.*.*", "order.*.*", "-order.*.*"):
        assert Pattern.parse(shown(text)) == Pattern.parse(text)


def test_describe_changes():
    old = {"resources": {"order": {"actions": ["read"], "fields": ["id"]}}, "permission_sets": {"a": ["order.own.read"]},
           "groups": {"g": {"sets": ["a"], "assignable": False}}}
    new = {"resources": {"order": {"actions": ["read", "cancel"], "fields": [], "scopes": ["own", "any"]},
                         "invoice": {"actions": ["read"], "fields": []}},
           "permission_sets": {"a": ["order.own.cancel"], "b": ["*.*.*"]},
           "groups": {"g": {"sets": ["a", "b"], "assignable": True}}}
    lines = describe_changes(old, new)
    assert lines == [
        "added resource invoice", "resource order: added actions cancel", "resource order: removed fields id",
        "resource order: scopes now own, any", "added permission set b: *", "a: added order.own.cancel",
        "a: removed order.own.read", "group g: sets now a, b", "group g: now assignable",
    ]
    assert summarise(lines).endswith("; and 6 more") and summarise([]) == "no change"
    assert len(summarise(["x" * 300])) == 200


# --- policy: store (B54) --------------------------------------------------------------------------


def test_policy_store_needs_members_in_the_store(tmp_path):
    with pytest.raises(ConfigError, match="needs membership: store"):
        config(tmp_path, policy="store", groups={}, permission_sets={})
    with pytest.raises(ConfigError, match="policy must be yaml"):
        config(tmp_path, policy="db")


@pytest.mark.parametrize("key", ["groups", "permission_sets", "resources"])
def test_policy_store_keeps_policy_out_of_the_yaml(tmp_path, key):
    raw = {**admin_overrides(store=True), "policy": "store", "groups": {}, "permission_sets": {}}
    raw[key] = {"x": ["order.own.read"]} if key != "resources" else {"x": {"actions": ["read"]}}
    with pytest.raises(ConfigError, match=f"keeps {key} in the store"):
        config(tmp_path, **raw)


def test_a_service_clients_groups_are_looked_up_in_the_store(tmp_path):
    from .server_support import jwk_for

    raw = {**admin_overrides(store=True), "policy": "store", "groups": {}, "permission_sets": {}}
    raw["clients"]["billing"] = {"type": "service", "audiences": [API], "groups": ["billing"],
                                 "jwk": jwk_for(generate_es256())}
    d = config(tmp_path, **raw)
    assert d.directory.policy_in_store and d.directory.clients["billing"].groups == ("billing",)
    assert d.directory.missing_groups() == [("billing", "billing")]


def store_overrides() -> dict:
    return {**admin_overrides(store=True), "policy": "store", "groups": {}, "permission_sets": {}}


SEEDED = {
    "resources": {"order": ORDER},
    "permission_sets": {"buyer-basic": ["order.own.read", "-order.own.read.cost"], "everything": ["*"],
                        "invoice-reader": []},
    "groups": {"buyers": {"sets": ["buyer-basic"], "assignable": True}, "admins": ["everything"],
               "org-admins": [], "billing": ["invoice-reader"]},
}


def seeded_policy(h: Harness) -> Harness:
    h.issuer.policy.store.save_policy(parse_policy(SEEDED).to_document(), expected=0, now=int(time.time()), by="test",
                                      summary="seed")
    return seeded(h)


def test_an_empty_policy_store_allows_nothing(tmp_path):
    h = seeded(Harness(tmp_path, overrides=store_overrides()))
    r = h.sign_in("fb-alice", resource=API)
    assert r.status_code == 200
    claims = h.validator(API).verify(r.json()["access_token"]).claims
    assert list(claims["perms"]) == [], "fail closed: no revision, no permissions"


def test_tokens_carry_the_stores_policy(tmp_path):
    h = seeded_policy(Harness(tmp_path, overrides=store_overrides()))
    claims = h.validator(API).verify(h.sign_in("fb-alice", resource=API).json()["access_token"]).claims
    assert list(claims["perms"]) == ["-order.own.read.cost", "order.own.read"]
    version = h.issuer.directory.permission_set_document[0]
    store = h.issuer.policy.store
    document = parse_policy(SEEDED).to_document()
    document["permission_sets"]["buyer-basic"].append("order.own.cancel")
    document["resources"]["order"] = {**document["resources"]["order"]}
    store.save_policy(document, expected=1, now=int(time.time()), by="test", summary="cancel")
    h.issuer.policy.check_interval = 0
    claims = h.validator(API).verify(h.sign_in("fb-alice", resource=API).json()["access_token"]).claims
    assert "order.own.cancel" in claims["perms"], "another replica's save is picked up"
    assert h.issuer.directory.permission_set_document[0] != version, "a new permission-set version (B37)"


def test_a_revision_that_wont_load_keeps_the_last_good_one(tmp_path):
    store = SqliteStore(tmp_path / "s.db")
    errors = []
    source = PolicySource(store, check_interval=0, on_error=errors.append)
    assert source.current() == (0, EMPTY_POLICY)
    store.save_policy(parse_policy(SEEDED).to_document(), expected=0, now=1, by="t", summary="good")
    good = source.current()
    assert good[0] == 1 and "buyer-basic" in good[1].permission_sets
    store.save_policy({"permission_sets": {"bad": ["ord*"]}}, expected=1, now=2, by="t", summary="bad")
    assert source.current() == good and len(errors) == 1 and "revision 2 doesn't load" in errors[0]
    assert source.current() == good and len(errors) == 1, "said once"
    store.save_policy(parse_policy(SEEDED).to_document(), expected=2, now=3, by="t", summary="fixed")
    assert source.current()[0] == 3


def test_the_check_interval(tmp_path):
    store = SqliteStore(tmp_path / "s.db")
    source = PolicySource(store, check_interval=3600)
    assert source.current()[0] == 0
    store.save_policy({}, expected=0, now=1, by="t", summary="s")
    assert source.current()[0] == 0, "not checked again yet"
    assert source.current(fresh=True)[0] == 1
    source.saved(5, EMPTY_POLICY)
    assert source.current()[0] == 5, "a save this process made is in force at once"


def test_the_composed_directory_is_reused_until_something_changes(tmp_path):
    h = seeded_policy(Harness(tmp_path, overrides=store_overrides()))
    first = h.issuer.policy.compose(h.issuer.base_directory)
    assert h.issuer.policy.compose(h.issuer.base_directory) is first
    assert first.groups["buyers"] == ("buyer-basic",) and "buyers" in first.assignable
    assert first.catalog.resources["order"].owner_field == "owner_id"


def test_the_admin_audience_still_works_with_policy_in_the_store(tmp_path):
    h = seeded_policy(Harness(tmp_path, overrides=store_overrides()))
    r = h.sign_in("fb-root", resource=ADMIN)
    assert r.status_code == 200
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert h.http.get("/admin/members", headers=headers).status_code == 200


# --- the limits on one policy ----------------------------------------------------------------------


@pytest.mark.parametrize("raw,message", [
    ({"resources": {"order": {"actions": ["Read"]}}}, "must be lower-case letters"),
    ({"resources": {"order": {"fields": ["Cost"]}}}, "must be lower-case letters"),
    ({"resources": {"order": {"actions": [f"a{i}" for i in range(101)]}}}, "at most 100"),
    ({"resources": {"order": {"fields": [f"f{i}" for i in range(501)]}}}, "at most 500"),
    ({"resources": {"order": {"scopes": ["own", "own"]}}}, "listed twice"),
    ({"resources": {"order": {"description": "two\nlines"}}}, "printable text"),
    ({"resources": {f"r{i}": {} for i in range(501)}}, "resources: at most 500"),
    ({"permission_sets": {f"s{i}": [] for i in range(1001)}}, "permission_sets: at most 1000"),
    ({"permission_sets": {"s": [f"order.own.read.f{i}" for i in range(1001)]}}, "at most 1000 patterns"),
    ({"permission_sets": {"s": []}, "groups": {f"g{i}": [] for i in range(1001)}}, "groups: at most 1000"),
    ({"permission_sets": {"s": []}, "groups": {"g": ["s", "s"]}}, "a permission set is listed twice"),
    ({"permission_sets": {"s": []}, "groups": {"g": {"sets": ["s"], "colour": "red"}}}, "unknown key 'colour'"),
    ({"permission_sets": {"s": []}, "groups": {"g": {"sets": ["s"], "assignable": "yes"}}}, "true or false"),
    ({"permission_sets": {"s": ["ord*"]}}, "permission_sets.s"),
])
def test_a_policy_is_checked(raw, message):
    with pytest.raises(ConfigError, match=message):
        parse_policy(raw)


def test_the_limits_themselves_are_allowed():
    policy = parse_policy({"resources": {"order": {"actions": [f"a{i}" for i in range(100)]}},
                           "permission_sets": {"s": [f"order.own.a{i}" for i in range(100)]}})
    assert len(policy.catalog.resources["order"].actions) == 100


def test_describe_changes_names_a_new_description_and_owner():
    old = {"resources": {"order": {"description": "Orders", "owner_field": "owner_id", "actions": [],
                                   "fields": ["owner_id"]}}}
    new = {"resources": {"order": {"description": "Customer orders", "org_field": "owner_id", "actions": [],
                                   "fields": ["owner_id"]}}}
    assert describe_changes(old, new) == ["resource order: owner field now none",
                                          "resource order: org field now owner_id",
                                          "resource order: description now Customer orders"]
    assert describe_changes(new, {}) == ["removed resource order"]


# --- revisions that won't load ---------------------------------------------------------------------


def test_older_revisions_that_wont_load_are_passed_over_too(tmp_path):
    from gatehouse_issuer.server.policy import newest_loadable

    store = SqliteStore(tmp_path / "s.db")
    store.save_policy(parse_policy(SEEDED).to_document(), expected=0, now=1, by="t", summary="good")
    for i in (1, 2):
        store.save_policy({"permission_sets": {"bad": ["ord*"]}}, expected=i, now=2, by="t", summary="bad")
    loaded = newest_loadable(store)
    assert (loaded.head, loaded.revision) == (3, 1) and "revision 3 doesn't load" in loaded.problem


def test_with_no_revision_that_loads_the_policy_is_empty(tmp_path):
    from gatehouse_issuer.server.policy import newest_loadable

    store = SqliteStore(tmp_path / "s.db")
    store.save_policy({"groups": {"g": ["nope"]}}, expected=0, now=1, by="t", summary="bad")
    store.save_policy({"permission_sets": {}, "colour": "red"}, expected=1, now=2, by="t", summary="newer")
    loaded = newest_loadable(store)
    assert (loaded.head, loaded.revision, loaded.policy) == (2, 0, EMPTY_POLICY), "fail closed"
    assert "unknown key 'colour'" in loaded.problem
    source = PolicySource(store, check_interval=0)
    assert source.current() == (0, EMPTY_POLICY) and source.head == 2


def test_a_problem_in_a_revision_isnt_shown_as_control_characters(tmp_path):
    from gatehouse_issuer.server.policy import newest_loadable

    store = SqliteStore(tmp_path / "s.db")
    store.save_policy({"permission_sets": {"bad\x1b[31m": ["ord*"]}}, expected=0, now=1, by="t", summary="bad")
    assert "\x1b" not in newest_loadable(store).problem


def test_an_older_save_this_process_hears_of_is_ignored(tmp_path):
    store = SqliteStore(tmp_path / "s.db")
    source = PolicySource(store, check_interval=3600)
    newer = parse_policy(SEEDED)
    source.saved(3, newer)
    source.saved(2, EMPTY_POLICY)
    assert source.current() == (3, newer) and source.head == 3


def test_replicas_check_the_store_every_2_seconds_by_default(tmp_path):
    assert PolicySource(SqliteStore(tmp_path / "s.db")).check_interval == 2.0
