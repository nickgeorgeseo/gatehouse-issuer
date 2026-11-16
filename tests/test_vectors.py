"""Every case in spec/vectors.json, against the reference matcher."""

import json
from pathlib import Path

import pytest

from gatehouse_issuer.permissions import MalformedPermission, MalformedRequest, evaluate

VECTORS = json.loads((Path(__file__).parent.parent / "spec" / "vectors.json").read_text(encoding="utf-8"))
CASES = VECTORS["cases"]


def test_the_file_is_well_formed():
    assert VECTORS["version"] == 1
    ids = [case["id"] for case in CASES]
    assert len(ids) == len(set(ids)), "case ids are unique"
    assert len(CASES) >= 60
    for case in CASES:
        assert set(case) == {"id", "perms", "request", "expect", "note"}
        assert case["expect"] in {"allow", "deny", "error"}


def test_the_nesting_matrix_is_complete():
    """A denial at each scope against a grant at the same and every wider
    scope, at every request scope, so 'denial always wins' is pinned down."""
    ids = {case["id"] for case in CASES}
    order = ["own", "org", "any"]
    for d in order:
        for g in order[order.index(d):]:
            for r in order:
                assert f"nest-action-deny-{d}-grant-{g}-at-{r}" in ids


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_vector(case):
    try:
        got = evaluate(case["perms"], case["request"])
    except (MalformedPermission, MalformedRequest):
        got = "error"
    assert got == case["expect"], case["note"]


def test_wherever_a_denial_and_a_grant_both_match_the_answer_is_deny():
    """Read straight off the vectors: no case with a matching denial allows."""
    from gatehouse_issuer.permissions import PermissionSet

    for case in CASES:
        if case["expect"] == "error":
            continue
        perms = PermissionSet.from_claim(case["perms"])
        segments = case["request"].split(".")
        resource, scope, action = segments[:3]
        decision = (
            perms.decide_field(resource, scope, action, segments[3])
            if len(segments) == 4
            else perms.decide_action(resource, scope, action)
        )
        if decision.denial is not None:
            assert case["expect"] == "deny", case["id"]
