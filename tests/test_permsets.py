"""Permission sets by reference (decisions B36 to B40)."""

from __future__ import annotations

import base64
import hashlib
import json
import time

import anyio
import pytest
from starlette.testclient import TestClient

from gatehouse_issuer import InvalidToken, TokenValidator
from gatehouse_issuer.gatehouse import IssuerTokenVerifier
from gatehouse_issuer.permissions import PermissionSet
from gatehouse_issuer.permsets import (
    PermissionSetCache,
    SetsUnavailable,
    StaticPermissionSets,
    document_version,
    encode_document,
    parse_document,
    parse_perms_ref,
)
from gatehouse_issuer.server import create_app

from .server_support import AGENT_AUD, API, ISSUER, MCP, Harness
from .support import AUD, ISS, Clock, claims_of

INLINE = "https://inline.example.com"
HUGE = [f"r{i:03d}.own.read.f{i:03d}" for i in range(450)]


def doc(sets: dict[str, list[str]]) -> tuple[str, bytes]:
    body = encode_document({name: PermissionSet.from_claim(p) for name, p in sets.items()})
    return document_version(body), body


# --- the claim and the document ---------------------------------------------------------------


def test_a_version_is_the_documents_hash():
    version, body = doc({"a": ["order.own.read"]})
    assert version == base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=").decode()
    assert json.loads(body) == {"perms_v": 1, "permission_sets": {"a": ["order.own.read"]}}
    assert parse_document(body, version)["a"].allows("order.own.read")


@pytest.mark.parametrize("body", [
    b'{"perms_v":1,"permission_sets":{"a":["order.own.read"]},"x":1}',
    b'{"perms_v":2,"permission_sets":{}}',
    b'{"perms_v":true,"permission_sets":{}}',
    b'{"perms_v":1,"permission_sets":[]}',
    b'{"perms_v":1,"permission_sets":{"a":["order.own"]}}',
    b'{"perms_v":1,"permission_sets":{"a":[],"a":["*"]}}',
    b"not json",
])
def test_a_document_that_doesnt_check_out_is_unavailable(body):
    with pytest.raises(SetsUnavailable):
        parse_document(body, document_version(body))


def test_a_document_that_doesnt_match_its_version_is_unavailable():
    version, _ = doc({"a": ["order.own.read"]})
    _, other = doc({"a": ["*"]})
    with pytest.raises(SetsUnavailable):
        parse_document(other, version)


def test_perms_ref_shape():
    version, _ = doc({"a": ["*"]})
    assert parse_perms_ref({"sets": ["a", "b"], "v": version}).sets == ("a", "b")
    for bad in (
        None, [], {"sets": ["a"]}, {"v": version}, {"sets": [], "v": version}, {"sets": ["a", "a"], "v": version},
        {"sets": [""], "v": version}, {"sets": [1], "v": version}, {"sets": "a", "v": version},
        {"sets": ["a"], "v": version[:-1]}, {"sets": ["a"], "v": version + "A"}, {"sets": ["a"], "v": "+" + version[1:]},
        {"sets": ["a"], "v": version[:-1] + "B" if version[-1] == "A" else version[:-1] + "B"},
        {"sets": ["a"], "v": version, "x": 1},
    ):
        if bad is not None and isinstance(bad, dict) and bad.get("v") == version[:-1] + "B":
            # A different hash is still a well-formed version.
            continue
        with pytest.raises(ValueError):
            parse_perms_ref(bad)


def test_a_non_canonical_version_is_malformed():
    version, _ = doc({"a": ["*"]})
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(version[-1])
    odd = version[:-1] + alphabet[last | 0b11]  # 43 characters leave two unused bits
    if odd != version:
        with pytest.raises(ValueError):
            parse_perms_ref({"sets": ["a"], "v": odd})


# --- the validator's cache --------------------------------------------------------------------


def test_the_cache_fetches_a_version_once_and_keeps_it():
    version, body = doc({"a": ["order.own.read"]})
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        return body

    cache = PermissionSetCache("https://auth.example.com", fetch=fetch)
    assert cache.get(version)["a"].allows("order.own.read")
    assert cache.get(version) is cache.get(version)
    assert calls == ["https://auth.example.com/permission-sets/" + version]


def test_a_document_that_doesnt_hash_to_its_version_is_refused_and_retried_later():
    version, _ = doc({"a": ["order.own.read"]})
    _, wrong = doc({"a": ["*"]})
    clock = Clock(1000.0)
    served = [wrong]
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        return served[0]

    cache = PermissionSetCache("https://auth.example.com", fetch=fetch, clock=clock, retry_seconds=5)
    with pytest.raises(SetsUnavailable):
        cache.get(version)
    with pytest.raises(SetsUnavailable):
        cache.get(version)
    assert len(calls) == 1, "not refetched inside retry_seconds"
    clock.now += 6
    served[0] = doc({"a": ["order.own.read"]})[1]
    assert cache.get(version)["a"].allows("order.own.read")
    assert len(calls) == 2


def test_a_fetch_that_fails_is_unavailable():
    def down(url, timeout, max_bytes):
        raise OSError("down")

    with pytest.raises(SetsUnavailable):
        PermissionSetCache("https://auth.example.com", fetch=down).get(doc({"a": ["*"]})[0])


class _Broken(Exception):
    """An error of a source's own: none of the ones this package defines."""


def test_a_fetcher_failing_with_an_error_of_its_own_is_unavailable_and_retried_later():
    """As in JavaScript (B75): any failure is recorded, and chained."""
    calls = []

    def broken(url, timeout, max_bytes):
        calls.append(url)
        raise _Broken("fell over")

    cache = PermissionSetCache("https://auth.example.com", fetch=broken)
    for _ in range(2):
        with pytest.raises(SetsUnavailable):
            cache.get(doc({"a": ["*"]})[0])
    assert len(calls) == 1, "not refetched inside retry_seconds"
    with pytest.raises(SetsUnavailable) as info:
        PermissionSetCache("https://auth.example.com", fetch=broken).get(doc({"a": ["*"]})[0])
    assert isinstance(info.value.__cause__, _Broken)


def test_an_empty_base_url_is_refused_not_taken_for_the_default():
    with pytest.raises(ValueError, match="^base_url is empty$"):
        PermissionSetCache("https://auth.example.com", base_url="")
    assert PermissionSetCache("https://auth.example.com", base_url=None).base_url == \
        "https://auth.example.com/permission-sets/"


def test_the_cache_keeps_only_so_many_versions():
    bodies = {}
    for i in range(5):
        v, b = doc({"a": [f"r{i}.own.read"]})
        bodies[v] = b
    cache = PermissionSetCache("https://auth.example.com", fetch=lambda url, t, m: bodies[url.rsplit("/", 1)[1]],
                               max_entries=3)
    for v in bodies:
        cache.get(v)
    assert len(cache._sets) == 3


def test_the_retry_wait_starts_when_a_fetch_fails():
    version, _ = doc({"a": ["*"]})
    clock = Clock(1000.0)
    calls = []

    def hangs(url, timeout, max_bytes):
        calls.append(url)
        clock.now += 5  # its whole timeout
        raise OSError("timed out")

    cache = PermissionSetCache("https://auth.example.com", fetch=hangs, clock=clock, retry_seconds=5)
    for _ in range(2):
        with pytest.raises(SetsUnavailable):
            cache.get(version)
    assert len(calls) == 1


@pytest.mark.parametrize("kwargs", [{"timeout": float("nan")}, {"max_bytes": 0}, {"retry_seconds": float("inf")}])
def test_settings_that_would_switch_a_check_off_are_refused(kwargs):
    with pytest.raises(ValueError):
        PermissionSetCache("https://auth.example.com", **kwargs)


def test_the_cache_fetches_over_https_only():
    with pytest.raises(ValueError):
        PermissionSetCache("http://auth.example.com")
    PermissionSetCache("http://localhost:8000")


def test_a_base_url_without_a_trailing_slash_gets_one():
    version, body = doc({"a": ["*"]})
    calls = []

    def fetch(url, timeout, max_bytes):
        calls.append(url)
        return body

    PermissionSetCache("https://auth.example.com", base_url="https://cdn.example.com/sets", fetch=fetch).get(version)
    assert calls == ["https://cdn.example.com/sets/" + version]


@pytest.mark.parametrize("version", ["", "short", "A" * 42 + "=", "../../etc/passwd" + "A" * 27])
def test_what_isnt_a_version_is_never_fetched(version):
    calls = []
    cache = PermissionSetCache("https://auth.example.com", fetch=lambda url, t, m: calls.append(url) or b"")
    with pytest.raises(SetsUnavailable, match="not a version"):
        cache.get(version)
    assert calls == []


def test_the_cache_remembers_only_so_many_failures():
    """Failures are bounded like documents: the oldest is forgotten, and
    its version may be fetched again at once."""
    versions = [doc({"a": [f"r{i}.own.read"]})[0] for i in range(3)]
    calls = []

    def down(url, timeout, max_bytes):
        calls.append(url.rsplit("/", 1)[1])
        raise OSError("down")

    cache = PermissionSetCache("https://auth.example.com", fetch=down, clock=Clock(1000.0), max_entries=2)
    for v in versions:
        with pytest.raises(SetsUnavailable):
            cache.get(v)
    assert len(cache._failed) == 2
    for v in (versions[2], versions[0]):
        with pytest.raises(SetsUnavailable):
            cache.get(v)
    assert calls == versions + versions[:1], "a remembered failure waits; the forgotten one is retried"


def test_the_cache_fetches_off_the_event_loop():
    version, body = doc({"a": ["order.own.read"]})
    cache = PermissionSetCache("https://auth.example.com", fetch=lambda url, t, m: body)
    assert anyio.run(cache.aget, version)["a"].allows("order.own.read")


# --- the validator ------------------------------------------------------------------------------


def ref_token(minter, sets_doc, *, sets=("buyer",), perms=("*",), **claims):
    version, body = doc(sets_doc)
    token = minter.token(perms=list(perms), perms_ref={"sets": list(sets), "v": version}, **claims)
    return token, StaticPermissionSets([body])


def test_a_token_by_reference_allows_the_named_sets_within_its_ceiling(minter):
    token, sets = ref_token(minter, {"buyer": ["order.*", "-order.own.read.cost"], "other": ["*"]},
                            perms=["order.own.read", "order.own.cancel"])
    verified = minter.validator(permission_sets=sets).verify(token)
    assert verified.perms_ref.sets == ("buyer",)
    assert verified.perms.allows("order.own.read")
    assert verified.perms.allows("order.own.cancel")
    assert not verified.perms.allows("order.own.note"), "outside the inline ceiling"
    assert not verified.perms.allows("order.own.read.cost"), "the set's denial holds"
    assert not verified.perms.allows("invoice.own.read"), "the unnamed set doesn't count"


def test_async_resolution(minter):
    token, sets = ref_token(minter, {"buyer": ["order.own.read"]})
    v = minter.validator(permission_sets=sets)
    assert anyio.run(v.averify, token).perms.allows("order.own.read")


def test_a_set_the_document_doesnt_have_refuses_the_token(minter):
    token, sets = ref_token(minter, {"buyer": ["*"]}, sets=("buyer", "ghost"))
    with pytest.raises(InvalidToken) as info:
        minter.validator(permission_sets=sets).verify(token)
    assert info.value.reason == "unknown permission set"


class _BrokenSets:
    def get(self, version):
        raise _Broken("fell over")

    async def aget(self, version):
        raise _Broken("fell over")


def test_a_permission_set_source_failing_with_an_error_of_its_own_refuses_the_token_chained(minter):
    token, _ = ref_token(minter, {"buyer": ["*"]})
    v = minter.validator(permission_sets=_BrokenSets())
    for verify in (v.verify, lambda t: anyio.run(v.averify, t)):
        with pytest.raises(InvalidToken) as info:
            verify(token)
        assert info.value.reason == "permission sets unavailable"
        assert isinstance(info.value.__cause__, _Broken)


def test_a_version_nobody_serves_refuses_the_token(minter):
    token, _ = ref_token(minter, {"buyer": ["*"]})
    with pytest.raises(InvalidToken) as info:
        minter.validator(permission_sets=StaticPermissionSets()).verify(token)
    assert info.value.reason == "permission sets unavailable"


@pytest.mark.parametrize("ref", [{"sets": ["a"]}, {"sets": [], "v": "x" * 43}, "a", {"sets": ["a"], "v": "short"}])
def test_a_malformed_perms_ref_refuses_the_token(minter, ref):
    with pytest.raises(InvalidToken) as info:
        minter.validator(permission_sets=StaticPermissionSets()).verify(minter.token(perms=["*"], perms_ref=ref))
    assert info.value.reason == "malformed perms_ref"


def test_a_dev_validator_with_an_http_issuer_still_starts(minter):
    """The default cache needs https; it's made only when a token needs it."""
    v = TokenValidator("http://issuer:8000", AUD, keys=minter.keys, dev=True)
    token, _ = ref_token(minter, {"buyer": ["*"]}, iss="http://issuer:8000")
    with pytest.raises(InvalidToken) as info:
        v.verify(token)
    assert info.value.reason == "permission sets unavailable"


def test_mcp_gatehouse_sees_the_resolved_perms(minter):
    token, sets = ref_token(minter, {"buyer": ["order.own.read", "-order.own.read.cost"]})
    verifier = IssuerTokenVerifier(ISS, AUD, keys=minter.keys, permission_sets=sets)
    access = anyio.run(verifier.verify_token, token)
    assert PermissionSet.from_claim(access.claims["perms"]).allows("order.own.read")
    assert not PermissionSet.from_claim(access.claims["perms"]).allows("order.own.read.cost")
    assert access.claims["perms_ref"]["sets"] == ["buyer"], "perms_ref stays beside it"


# --- the issuer ----------------------------------------------------------------------------------


def make_big(tmp_path, *, cookies=None, huge=HUGE, change=None) -> Harness:
    """alice is in a group with ~450 permissions; every audience but INLINE
    takes permission sets by reference."""
    overrides = {"audiences": [{"url": AGENT_AUD, "perms_by_reference": True}, {"url": MCP, "perms_by_reference": True},
                               {"url": API, "perms_by_reference": True}, INLINE]}
    if cookies:
        overrides["cookies"] = cookies
    h = Harness(tmp_path, overrides=overrides)

    def edit(raw):
        raw["clients"]["web"]["audiences"] = [AGENT_AUD, API, INLINE]
        raw["permission_sets"]["huge"] = list(huge)
        raw["groups"]["bulk"] = ["huge"]
        raw["members"][0]["groups"] = ["buyers", "bulk"]
        if change:
            change(raw)

    h.edit_config(edit)
    return h


@pytest.fixture
def big(tmp_path):
    return make_big(tmp_path)


def fetching(h):
    def fetch(url, timeout, max_bytes):
        r = h.http.get(url[len(ISSUER):])
        if r.status_code != 200:
            raise OSError(r.status_code)
        return r.content
    return PermissionSetCache(ISSUER, fetch=fetch)


def test_a_token_too_big_for_an_audience_that_doesnt_take_references_is_refused(big):
    r = big.sign_in(resource=INLINE)
    assert r.status_code == 500
    assert "over the 8192-byte budget" in r.json()["error_description"]
    assert "perms_by_reference" in r.json()["error_description"]


def test_a_token_too_big_carries_its_sets_by_reference(big):
    r = big.sign_in(resource=API)
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    claims = claims_of(token)
    assert len(token) < 2048
    assert claims["perms"] == ["*"], "a first-party token's ceiling is everything"
    assert claims["perms_ref"]["sets"] == ["buyer-basic", "huge"]
    verified = big.validator(API, permission_sets=fetching(big)).verify(token)
    assert verified.perms.allows("order.own.read")
    assert verified.perms.allows("r449.own.read.f449")
    assert not verified.perms.allows("order.own.read.cost")


def test_a_token_that_fits_stays_inline(big):
    r = big.sign_in("fb-dana", resource=API)
    assert "perms_ref" not in claims_of(r.json()["access_token"])


def test_the_document_is_public_and_immutable(big):
    token = big.sign_in(resource=API).json()["access_token"]
    version = claims_of(token)["perms_ref"]["v"]
    r = big.http.get("/permission-sets/" + version)
    assert r.status_code == 200
    assert r.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert r.headers["content-type"].startswith("application/json")
    assert document_version(r.content) == version
    assert set(json.loads(r.content)["permission_sets"]) == {"buyer-basic", "invoice-reader", "everything", "huge"}
    assert big.http.get("/permission-sets/" + "A" * 43).status_code == 404
    assert big.http.get("/permission-sets/not-a-version").status_code == 404


def test_no_documents_are_served_until_an_audience_takes_references(tmp_path):
    h = Harness(tmp_path)
    version, _ = h.issuer.directory.permission_set_document
    assert h.http.get("/permission-sets/" + version).status_code == 404


def test_a_refresh_keeps_the_reference(big):
    body = big.sign_in(resource=API).json()
    r = big.refresh(body["refresh_token"], resource=API)
    assert r.status_code == 200, r.text
    assert claims_of(r.json()["access_token"])["perms_ref"]["sets"] == ["buyer-basic", "huge"]


def test_a_pinned_refresh_of_a_referencing_session_is_inline_and_only_the_pin(big):
    """B65: the pins narrow her permissions to one action, so the token fits again."""
    body = big.sign_in(resource=API).json()
    pin = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]
    r = big.refresh(body["refresh_token"], resource=API, authorization_details=json.dumps(pin))
    assert r.status_code == 200, r.text
    claims = claims_of(r.json()["access_token"])
    assert "perms_ref" not in claims and claims["perms"] == ["order.own.cancel"]
    assert claims["authorization_details"] == pin


def test_an_agent_token_from_a_referencing_token_keeps_its_version(tmp_path):
    h = make_big(tmp_path, change=lambda raw: raw["agents"]["support-bot"].__setitem__("ceiling", ["*"]))
    user = h.sign_in().json()["access_token"]
    user_claims = claims_of(user)
    r = h.agent_exchange(user)
    assert r.status_code == 200, r.text
    agent = claims_of(r.json()["access_token"])
    assert agent["perms_ref"] == user_claims["perms_ref"]
    assert PermissionSet.from_claim(agent["perms"]).allows("anything.any.at.all"), "the ceiling is everything"
    verified = h.validator(MCP, permission_sets=fetching(h)).verify(r.json()["access_token"])
    assert verified.perms.allows("r100.own.read.f100")

    # Pinned to one order, the agent's token is small enough to be inline again.
    pinned = h.agent_exchange(user, authorization_details=json.dumps([{"type": "order", "actions": ["cancel"]}]))
    assert pinned.status_code == 200, pinned.text
    assert "perms_ref" not in claims_of(pinned.json()["access_token"])


def test_an_agent_token_from_a_referencing_token_narrows_by_its_ceiling(big):
    """support-bot's ceiling is small: its token is inline, and only what both allow."""
    user = big.sign_in().json()["access_token"]
    r = big.agent_exchange(user)
    assert r.status_code == 200, r.text
    agent = claims_of(r.json()["access_token"])
    assert "perms_ref" not in agent
    assert PermissionSet.from_claim(agent["perms"]).allows("order.own.cancel")
    assert not PermissionSet.from_claim(agent["perms"]).allows("r001.own.read.f001")


def test_a_service_clients_token_can_be_by_reference(tmp_path):
    h = make_big(tmp_path, change=lambda raw: raw["clients"]["billing"].__setitem__("groups", ["billing", "bulk"]))
    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type":
                          "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                          "client_assertion": h.assertion("billing"), "resource": API})
    assert r.status_code == 200, r.text
    assert claims_of(r.json()["access_token"])["perms_ref"]["sets"] == ["huge", "invoice-reader"]


def test_cookie_mode_uses_a_reference_to_fit_a_cookie(tmp_path):
    # About 5 KB inline: fine as a bearer token, too big for a cookie.
    h = make_big(tmp_path, cookies={"clients": ["web"]}, huge=HUGE[:200])
    assert "perms_ref" not in claims_of(h.sign_in(resource=API).json()["access_token"])
    browser = TestClient(create_app(h.issuer), base_url="https://testserver")
    form = {"client_id": "web", "subject_token": h.idp.id_token("fb-alice"), "resource": API}
    r = browser.post("/cookie/sign-in", data=form, headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 200, r.text
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith("__Host-gi_at="))
    token = cookie.split("=", 1)[1].split(";", 1)[0]
    assert "perms_ref" in claims_of(token)
    r = browser.post("/cookie/sign-in", data={**form, "resource": INLINE}, headers={"Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 500 and "over the 3800-byte budget" in r.json()["error_description"]


def test_a_version_outlives_an_edit_of_the_yaml(big):
    """A token minted before the permission sets changed names the old
    version; the store keeps it, so validators can still fetch it."""
    token = big.sign_in(resource=API).json()["access_token"]
    old = claims_of(token)["perms_ref"]["v"]
    big.edit_config(lambda raw: raw["permission_sets"]["huge"].append("extra.own.read"))
    assert big.issuer.directory.permission_set_document[0] != old
    assert big.http.get("/permission-sets/" + old).status_code == 200
    assert big.validator(API, permission_sets=fetching(big)).verify(token).perms.allows("r000.own.read.f000")
    new = claims_of(big.sign_in(resource=API).json()["access_token"])["perms_ref"]["v"]
    assert new != old and big.http.get("/permission-sets/" + new).status_code == 200


def test_versions_unused_past_every_tokens_life_are_dropped(big):
    store = big.issuer.sessions
    v1, b1 = doc({"a": ["*"]})
    v2, b2 = doc({"b": ["*"]})
    now = int(time.time())
    store.put_permission_sets(v1, b1, now=now - 1000, prune_before=0)
    assert store.permission_sets(v1) == b1
    store.put_permission_sets(v2, b2, now=now, prune_before=now - 500)
    assert store.permission_sets(v1) is None
    assert store.permission_sets(v2) == b2
    store.put_permission_sets(v2, b2, now=now - 900, prune_before=now - 500)
    assert store.permission_sets(v2) == b2, "an older touch never moves last use back"


def test_introspection_reports_what_a_referencing_token_allows(tmp_path):
    from .server_support import ASSERTION

    h = make_big(tmp_path, change=lambda raw: raw["clients"]["billing"].__setitem__("introspects", [API]))
    token = h.sign_in(resource=API).json()["access_token"]
    assert claims_of(token)["perms"] == ["*"]
    r = h.post("/introspect", {"token": token, "client_assertion_type": ASSERTION,
                               "client_assertion": h.assertion("billing")})
    body = r.json()
    assert body["active"] is True
    assert body["perms_ref"] == claims_of(token)["perms_ref"]
    perms = PermissionSet.from_claim(body["perms"])
    assert perms.allows("r001.own.read.f001") and not perms.allows("anything.any.at"), "not the ceiling"


def test_the_issuers_own_source_has_only_the_versions_it_served(big):
    with pytest.raises(SetsUnavailable, match="no document has that version"):
        big.issuer.permission_sets.get("A" * 43)
    current, _ = big.issuer.directory.permission_set_document
    assert "huge" in anyio.run(big.issuer.permission_sets.aget, current)


def test_a_token_naming_a_version_the_store_lost_gets_no_agent_token(tmp_path):
    """B39 keeps a version for as long as a token naming it can live. If
    the store lost it anyway, the user's token can't be resolved, and the
    exchange is refused rather than minted from anything wider."""
    h = make_big(tmp_path, change=lambda raw: raw["agents"]["support-bot"].__setitem__("ceiling", ["*"]))
    user = h.sign_in().json()["access_token"]
    old = claims_of(user)["perms_ref"]["v"]
    h.edit_config(lambda raw: raw["permission_sets"]["huge"].append("extra.own.read"))
    new_version, new_body = h.issuer.directory.permission_set_document
    assert new_version != old
    now = int(time.time())
    h.issuer.sessions.put_permission_sets(new_version, new_body, now=now, prune_before=now + 1)
    assert h.issuer.sessions.permission_sets(old) is None
    r = h.agent_exchange(user)
    assert r.status_code == 400
    assert r.json() == {"error": "invalid_grant",
                        "error_description": "the subject token was refused: permission sets unavailable"}


def test_a_replica_forgets_its_touches_once_they_are_a_minute_old(tmp_path):
    """Its record of what it wrote to the store stays small: a version it
    hasn't minted with for a minute is dropped from it."""
    clock = Clock()
    h = Harness(tmp_path, overrides={"audiences": [{"url": AGENT_AUD, "perms_by_reference": True}, MCP, API]},
                clock=clock)

    def grow(extra):
        def edit(raw):
            raw["permission_sets"]["huge"] = HUGE + extra
            raw["groups"]["bulk"] = ["huge"]
            raw["members"][0]["groups"] = ["buyers", "bulk"]
        return edit

    h.edit_config(grow([]))
    first = claims_of(h.sign_in().json()["access_token"])["perms_ref"]["v"]
    assert set(h.issuer.permission_sets._touched) == {first}
    h.edit_config(grow(["extra.own.read"]))
    clock.now += 61
    r = h.sign_in()
    assert r.status_code == 200, r.text
    second = claims_of(r.json()["access_token"])["perms_ref"]["v"]
    assert second != first
    assert set(h.issuer.permission_sets._touched) == {second}


def test_the_issuer_validates_its_own_referencing_tokens(big):
    token = big.sign_in().json()["access_token"]
    verified = big.issuer.own_validator(AGENT_AUD).verify(token)
    assert verified.perms.allows("r010.own.read.f010")


@pytest.mark.parametrize("entry,message", [
    ({"url": MCP, "perms_by_reference": "yes"}, "true or false"),
    ({"url": MCP, "by_reference": True}, "unknown key"),
    ({"perms_by_reference": True}, "must be a URL"),
])
def test_audience_entries_are_checked(tmp_path, entry, message):
    from gatehouse_issuer.server.membership import ConfigError, parse_directory

    from .server_support import base_config
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["audiences"] = [AGENT_AUD, entry, API]
    with pytest.raises(ConfigError, match=message):
        parse_directory(raw, issuer=ISSUER)


def test_an_audience_listed_twice_is_refused():
    from gatehouse_issuer.server.membership import ConfigError, parse_directory

    from .server_support import base_config
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["audiences"] = [AGENT_AUD, MCP, {"url": MCP, "perms_by_reference": True}, API]
    with pytest.raises(ConfigError, match="twice"):
        parse_directory(raw, issuer=ISSUER)
