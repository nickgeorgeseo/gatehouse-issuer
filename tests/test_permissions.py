"""The matcher beyond the vectors: canonical forms, set algebra the issuer
relies on (merge, simplify, intersect), and the helpers the adapter uses."""

import itertools
import random

import pytest

from gatehouse_issuer.permissions import (
    MalformedPermission,
    MalformedRequest,
    Pattern,
    PermissionSet,
)

# A small universe of patterns and of every request over a slightly larger
# vocabulary, so wildcards meet names no pattern spells.
_RES = ["order", "invoice", "*"]
_SCOPE = ["own", "org", "any", "*"]
_ACT = ["read", "cancel", "*"]
_FIELD = ["status", "cost", "*"]
UNIVERSE = [
    Pattern(deny, r, s, a, f)
    for deny in (False, True)
    for r, s, a, f in itertools.product(_RES, _SCOPE, _ACT, _FIELD)
]
REQUESTS = [
    ".".join(parts)
    for resource in ("order", "invoice", "ticket")
    for scope in ("own", "org", "any")
    for action in ("read", "cancel", "update")
    for parts in [(resource, scope, action)]
    + [(resource, scope, action, f) for f in ("status", "cost", "notes")]
]


def random_set(rng: random.Random) -> PermissionSet:
    return PermissionSet(rng.sample(UNIVERSE, rng.randint(0, 6)))


def decisions(perms: PermissionSet) -> list[bool]:
    return [perms.allows(r) for r in REQUESTS]


@pytest.mark.parametrize(
    "written,canonical",
    [
        ("order.own.read.status", "order.own.read.status"),
        ("order.own.read", "order.own.read"),
        ("order.own.read.*", "order.own.read"),
        ("order.*", "order.*.*"),
        ("*", "*.*.*"),
        ("-order.own.read.cost", "-order.own.read.cost"),
        ("order.*.read", "order.*.read"),
    ],
)
def test_canonical_spelling(written, canonical):
    pattern = Pattern.parse(written)
    assert str(pattern) == canonical
    assert Pattern.parse(str(pattern)) == pattern


def test_normal_form_is_four_segments():
    assert Pattern.parse("order.*") == Pattern(False, "order", "*", "*", "*")
    assert Pattern.parse("-order.own.read") == Pattern(True, "order", "own", "read", "*")


def test_error_messages_quote_and_cut_hostile_values():
    with pytest.raises(MalformedPermission) as info:
        Pattern.parse("order.own.read\nINJECTED " + "x" * 500)
    message = str(info.value)
    assert "\n" not in message
    assert len(message) < 300


def test_request_errors_are_not_denials():
    perms = PermissionSet.from_claim(["*"])
    with pytest.raises(MalformedRequest):
        perms.allows_action("Order", "own", "read")
    with pytest.raises(MalformedRequest):
        perms.allows_action("order", "mine", "read")
    with pytest.raises(MalformedRequest):
        perms.fields_allowed("order", "own", "read", ["createdAt"])


@pytest.mark.parametrize("request_", [None, 7, ["order.own.read"]])
def test_a_request_that_isnt_a_string_is_malformed_not_a_denial(request_):
    with pytest.raises(MalformedRequest, match="must be a string"):
        PermissionSet.from_claim(["*"]).allows(request_)


def test_sets_compare_by_their_patterns_and_hash_alike():
    a = PermissionSet.from_claim(["order.own.read", "-order.own.read.cost"])
    b = PermissionSet.from_claim(["-order.own.read.cost", "order.own.read.*"])
    assert a == b and hash(a) == hash(b) and len({a, b}) == 1
    assert a != PermissionSet.from_claim(["order.own.read"])
    assert a != ["order.own.read", "-order.own.read.cost"], "a set is never equal to a list"
    assert repr(a) == "PermissionSet(['-order.own.read.cost', 'order.own.read'])"


def test_constructor_refuses_strings():
    with pytest.raises(TypeError):
        PermissionSet(["order.own.read"])  # type: ignore[list-item]


def test_scopes_for_and_fields_allowed():
    perms = PermissionSet.from_claim(["order.any.read", "-order.own.read.cost", "-order.org.cancel", "order.any.cancel"])
    assert perms.scopes_for("order", "read") == ("own", "org", "any")
    assert perms.scopes_for("order", "cancel") == ("any",)
    assert perms.fields_allowed("order", "own", "read", ["id", "cost", "status"]) == ["id", "status"]
    assert perms.fields_allowed("order", "org", "read", ["id", "cost"]) == ["id", "cost"]


def test_decision_names_the_patterns():
    perms = PermissionSet.from_claim(["order.any.cancel", "-order.own.cancel"])
    decision = perms.decide_action("order", "own", "cancel")
    assert not decision.allowed
    assert str(decision.grant) == "order.any.cancel"
    assert str(decision.denial) == "-order.own.cancel"


def test_to_claim_is_sorted_and_unique():
    perms = PermissionSet.from_claim(["order.own.read.*", "order.own.read", "-x.*", "a.any.b"])
    assert perms.to_claim() == ["-x.*.*", "a.any.b", "order.own.read"]


def test_simplified_drops_covered_patterns():
    perms = PermissionSet.from_claim([
        "order.own.read", "order.any.read", "order.any.read.status", "invoice.own.read",
        "-invoice.*", "-invoice.own.read.cost",
    ])
    assert perms.simplified().to_claim() == ["order.any.read"]


def test_simplified_keeps_denials_that_overlap_a_grant():
    perms = PermissionSet.from_claim(["order.own.read", "-order.own.read.cost", "-invoice.*"])
    assert perms.simplified().to_claim() == ["-order.own.read.cost", "order.own.read"]


def test_simplified_keeps_one_of_two_equivalent_patterns():
    assert len(PermissionSet.from_claim(["order.*.read", "order.any.read"]).simplified()) == 1


def test_simplify_merge_and_intersect_keep_their_meaning():
    """Exhaustive over every request in the universe, for many random sets."""
    rng = random.Random(1609)
    for _ in range(400):
        a, b = random_set(rng), random_set(rng)
        assert decisions(a.simplified()) == decisions(a)
        union = PermissionSet(list(a) + list(b))
        assert decisions(PermissionSet.merge([a, b])) == decisions(union)
        both = [x and y for x, y in zip(decisions(a), decisions(b), strict=True)]
        assert decisions(a.intersect(b)) == both


def test_intersection_with_a_ceiling():
    user = PermissionSet.from_claim(["order.any.*", "-order.any.read.cost", "invoice.own.read"])
    ceiling = PermissionSet.from_claim(["order.own.read.*", "order.own.cancel"])
    agent = user.intersect(ceiling)
    assert agent.to_claim() == ["-order.any.read.cost", "order.own.cancel", "order.own.read"]
    assert agent.allows("order.own.cancel")
    assert not agent.allows("order.org.cancel")
    assert not agent.allows("order.own.read.cost")
    assert not agent.allows("invoice.own.read")


def test_meet_of_disjoint_patterns_is_empty():
    assert Pattern.parse("order.own.read").meet(Pattern.parse("invoice.own.read")) is None
    assert Pattern.parse("order.own.read.status").meet(Pattern.parse("order.own.read.cost")) is None
    assert str(Pattern.parse("order.*.read").meet(Pattern.parse("*.org.*.cost"))) == "order.org.read.cost"
