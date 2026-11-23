"""Every case in spec/token-vectors.json, against TokenValidator (decision B30).

The JavaScript port runs the same file (js/test/token-vectors.test.ts), so a
case that passes here and there means the two make the same checks, with
the same reasons.
"""

import json
import re
from pathlib import Path

import pytest

from gatehouse_issuer import InvalidToken, TokenValidator
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.permsets import StaticPermissionSets
from gatehouse_issuer.revocations import RevocationList

SPEC = Path(__file__).parent.parent / "spec"
VECTORS = json.loads((SPEC / "token-vectors.json").read_text(encoding="utf-8"))
CASES = VECTORS["cases"]


def _spec_reasons():
    """Every reason in the table of spec/tokens.md section 4.2 (its last
    column), with <name> standing for a claim name."""
    text = (SPEC / "tokens.md").read_text(encoding="utf-8")
    table = text[text.index("### 4.2"):text.index("### 4.3")]
    reasons = set()
    for line in table.splitlines():
        if re.match(r"\| \d+ \|", line):
            last = line.rstrip(" |").rsplit("|", 1)[1]
            reasons.update(r.replace("<name>", "{name}") for r in re.findall(r"`([^`]+)`", last))
    return reasons


# Every reason spec/tokens.md section 4.2 names.
REASONS = _spec_reasons()


class _Broken(Exception):
    """An error none of this package's own: what a source of the deployer's own might raise."""


class _Failing:
    """A key or permission-set source that fails with a :class:`_Broken` (``source_error``)."""

    def get(self, _):
        raise _Broken("the source fell over")

    async def aget(self, _):
        raise _Broken("the source fell over")


def _revocations(settings):
    if "revocation_list" not in settings:
        return None
    text = settings["revocation_list"]
    broken = settings.get("source_error")

    def fetch(url, timeout, max_bytes):
        if broken == "revocation_fetch":
            raise _Broken("the fetcher fell over")
        if text is None:
            raise OSError("the issuer couldn't be reached")
        return text.encode("utf-8")

    keys = _Failing() if broken == "revocation_keys" else StaticKeys(VECTORS["jwks"])
    return RevocationList(settings["issuer"], keys=keys, fetch=fetch,
                          clock=lambda: settings["now"], max_stale=settings.get("revocation_max_stale", 30))


def _validator(case):
    settings = {**VECTORS["validator"], **case.get("validator", {})}
    broken = settings.get("source_error")
    assert broken in {None, "keys", "permission_sets", "revocation_fetch", "revocation_keys"}
    return TokenValidator(
        settings["issuer"],
        settings["audience"],
        keys=_Failing() if broken == "keys" else StaticKeys(VECTORS["jwks"]),
        leeway=settings["leeway"],
        dev=settings["dev"],
        max_token_bytes=settings["max_token_bytes"],
        clock=lambda: settings["now"],
        permission_sets=_Failing() if broken == "permission_sets" else StaticPermissionSets(VECTORS["permission_sets"]),
        revocations=_revocations(settings),
    )


def _fields(verified):
    return {
        "issuer": verified.issuer,
        "subject": verified.subject,
        "client_id": verified.client_id,
        "audience": verified.audience,
        "session_id": verified.session_id,
        "token_id": verified.token_id,
        "expires_at": verified.expires_at,
        "scopes": list(verified.scopes),
        "org": verified.org,
        "act": None if verified.act is None else dict(verified.act),
        "agent": verified.agent,
        "authorization_details": None if verified.authorization_details is None
        else [d.to_claim() for d in verified.authorization_details],
        "perms": list(verified.claims["perms"]),
        "dev": verified.dev,
    }


def test_the_file_is_well_formed():
    assert VECTORS["version"] == 1
    ids = [case["id"] for case in CASES]
    assert len(ids) == len(set(ids)), "case ids are unique"
    for case in CASES:
        assert set(case) <= {"id", "token", "validator", "expect", "reason", "verified", "note"}
        assert case["expect"] in {"accept", "refuse"}
        assert ("reason" in case) == (case["expect"] == "refuse")
        assert ("verified" in case) == (case["expect"] == "accept")


def test_every_reason_is_one_the_spec_names():
    assert len(REASONS) > 20, "the reasons table in spec/tokens.md was found"
    patterns = [re.compile(re.escape(r).replace(re.escape("{name}"), r"[a-z_]+") + r"\Z") for r in REASONS]
    for case in CASES:
        if case["expect"] == "refuse":
            assert any(p.match(case["reason"]) for p in patterns), (case["id"], case["reason"])


def test_every_check_is_covered():
    """Each reason in the spec has at least one case (keys unavailable can't
    be shown with a static key set, so it's tested in test_validator.py)."""
    seen = {case["reason"] for case in CASES if case["expect"] == "refuse"}
    for reason in REASONS - {"issuer keys unavailable"}:
        pattern = re.compile(re.escape(reason).replace(re.escape("{name}"), r"[a-z_]+") + r"\Z")
        assert any(pattern.match(r) for r in seen), reason


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_vector(case):
    validator = _validator(case)
    if case["expect"] == "refuse":
        with pytest.raises(InvalidToken) as info:
            validator.verify(case["token"])
        assert info.value.reason == case["reason"], case["note"]
        assert case["token"] == "" or case["token"] not in info.value.reason
        if "source_error" in case.get("validator", {}):
            # Refused, and chained to what the source raised, so it can be debugged.
            assert isinstance(info.value.__cause__, _Broken) or isinstance(info.value.__cause__.__cause__, _Broken)
    else:
        verified = validator.verify(case["token"])
        fields = _fields(verified)
        for name, expected in case["verified"].items():
            if name == "requests":
                for request, outcome in expected.items():
                    assert ("allow" if verified.perms.allows(request) else "deny") == outcome, (request, case["note"])
            else:
                assert fields[name] == expected, (name, case["note"])
