"""The revocation list: strict mode without a key (B32 to B35)."""

from __future__ import annotations

import threading
import time

import anyio
import pytest

from gatehouse_issuer import ConfigurationError, InvalidToken, RevocationList
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import b64url, generate_es256, sign_jwt
from gatehouse_issuer.revocations import REVOCATIONS_TYP, Refused, parse_revocation_list
from gatehouse_issuer.server import ConfigError, parse_config

from .server_support import API, ISSUER, MCP, Harness, base_config
from .support import ISS, Clock, claims_of


def signed_list(minter, *, iat=None, since=None, sids=None, clients=None, header=None, **extra):
    now = int(time.time()) if iat is None else iat
    begins = (now if isinstance(now, int) else int(time.time())) - 330
    payload = {"iss": ISS, "iat": now, "since": begins if since is None else since,
               "sids": [] if sids is None else sids, "clients": {} if clients is None else clients, **extra}
    payload = {k: v for k, v in payload.items() if v is not ...}
    return sign_jwt({"typ": REVOCATIONS_TYP, **(header or {})}, payload, ring=minter.ring, now=int(time.time()))


def parse(minter, text, now=None):
    return parse_revocation_list(text, issuer=ISS, keys=minter.keys, now=int(time.time()) if now is None else now)


# --- the list's format --------------------------------------------------------------------------


def test_a_good_list_parses(minter):
    got = parse(minter, signed_list(minter, sids=["s-1", "s-2"], clients={"support-bot": 100}))
    assert got.sids == {"s-1", "s-2"} and got.clients == {"support-bot": 100}


@pytest.mark.parametrize("make", [
    lambda m: signed_list(m, header={"typ": "at+jwt"}),
    lambda m: signed_list(m, iss="https://evil.example.com"),
    lambda m: signed_list(m, extra=1),
    lambda m: signed_list(m, sids=["s", "s"]),
    lambda m: signed_list(m, sids=[""]),
    lambda m: signed_list(m, sids="s"),
    lambda m: signed_list(m, clients={"bot": "100"}),
    lambda m: signed_list(m, clients=["bot"]),
    lambda m: signed_list(m, iat=int(time.time()) + 120),
    lambda m: signed_list(m, iat=...),
    lambda m: signed_list(m, since=...),
    lambda m: signed_list(m, since=int(time.time()) + 1),
    lambda m: signed_list(m, since="0"),
    lambda m: signed_list(m, header={"jku": "https://evil.example.com"}),
    lambda m: signed_list(m).rsplit(".", 1)[0] + "." + b64url(b"\0" * 64),
    lambda m: m.raw({"alg": "none", "typ": REVOCATIONS_TYP, "kid": "x"}, {"iss": ISS}),
    lambda m: "not.a.list",
    lambda m: "é.é.é",
])
def test_a_list_that_doesnt_check_out_is_refused(minter, make):
    with pytest.raises(ValueError):
        parse(minter, make(minter))


def test_a_list_names_the_key_it_was_signed_with(minter):
    payload = {"iss": ISS, "iat": int(time.time()), "since": 0, "sids": [], "clients": {}}
    with pytest.raises(ValueError, match="no kid"):
        parse(minter, minter.raw({"alg": "ES256", "typ": REVOCATIONS_TYP}, payload))
    with pytest.raises(ValueError, match="unknown kid"):
        parse(minter, minter.raw({"alg": "ES256", "typ": REVOCATIONS_TYP, "kid": "nobody"}, payload))


def test_an_access_token_is_never_a_list(minter):
    with pytest.raises(ValueError):
        parse(minter, minter.token())


def test_a_list_is_never_an_access_token(minter):
    with pytest.raises(InvalidToken) as info:
        minter.validator().verify(signed_list(minter))
    assert info.value.reason == "not an access token (typ)"


# --- polling ------------------------------------------------------------------------------------


class Served:
    """A fake issuer endpoint: serves whatever list is set, and counts."""

    def __init__(self, minter, clock):
        self.minter, self.clock, self.calls, self.down = minter, clock, 0, False
        self.sids: list[str] = []
        self.clients: dict[str, int] = {}
        self.since: int | None = None

    def __call__(self, url, timeout, max_bytes):
        self.calls += 1
        if self.down:
            raise OSError("down")
        return signed_list(self.minter, iat=int(self.clock.now), since=self.since, sids=self.sids,
                           clients=self.clients).encode()


def strict(minter, clock=None, **kwargs):
    clock = clock or Clock()
    served = Served(minter, clock)
    rl = RevocationList(ISS, keys=minter.keys, fetch=served, clock=clock, **kwargs)
    return rl, served, clock


def test_the_list_is_polled_every_poll_seconds(minter):
    rl, served, clock = strict(minter)
    rl.current()
    rl.current()
    assert served.calls == 1
    clock.now += 5
    rl.current()
    assert served.calls == 2


def test_an_outage_keeps_the_last_list_until_max_stale_then_refuses_everything(minter):
    rl, served, clock = strict(minter, max_stale=30)
    rl.current()
    served.down = True
    clock.now += 20
    rl.current()  # 20 s old: still trusted
    clock.now += 11
    with pytest.raises(Refused) as info:
        rl.current()
    assert info.value.reason == "revocation list unavailable"
    calls = served.calls
    with pytest.raises(Refused):
        rl.current()
    assert served.calls == calls, "while there's nothing usable, retried at most once a second"
    clock.now += 1
    served.down = False
    assert rl.current().issued_at == int(clock.now), "back as soon as the issuer answers"


def test_no_list_yet_and_the_issuer_down_refuses(minter):
    rl, served, _ = strict(minter)
    served.down = True
    with pytest.raises(Refused):
        rl.current()


@pytest.mark.parametrize("kwargs", [{"max_stale": 0}, {"max_stale": 61}, {"poll_seconds": 30}, {"poll_seconds": 0}])
def test_the_list_must_stay_fresh(minter, kwargs):
    with pytest.raises(ValueError):
        RevocationList(ISS, keys=minter.keys, **kwargs)


@pytest.mark.parametrize("leeway", [-1, 301, 1.5, "30"])
def test_the_lists_leeway_is_whole_seconds_and_bounded(minter, leeway):
    with pytest.raises(ValueError, match="leeway"):
        RevocationList(ISS, keys=minter.keys, leeway=leeway)


def test_the_list_is_fetched_over_https_only(minter):
    with pytest.raises(ValueError):
        RevocationList("http://auth.example.com", keys=minter.keys)


def test_an_empty_url_is_refused_not_taken_for_the_default(minter):
    with pytest.raises(ValueError, match="^url is empty$"):
        RevocationList(ISS, keys=minter.keys, url="")
    assert RevocationList(ISS, keys=minter.keys, url=None).url == ISS + "/revocations"


class _Broken(Exception):
    """An error of a fetcher's or key source's own: none of the ones this package defines."""


def test_a_fetcher_failing_with_an_error_of_its_own_is_a_list_never_received(minter):
    """As in JavaScript (B75): refused, and chained to what the fetcher raised."""
    def broken(url, timeout, max_bytes):
        raise _Broken("fell over")

    rl = RevocationList(ISS, keys=minter.keys, fetch=broken, clock=Clock())
    with pytest.raises(Refused) as info:
        rl.current()
    assert info.value.reason == "revocation list unavailable"
    assert isinstance(info.value.__cause__, _Broken)
    with pytest.raises(InvalidToken) as refusal:
        minter.validator(revocations=RevocationList(ISS, keys=minter.keys, fetch=broken)).verify(minter.token())
    assert refusal.value.reason == "revocation list unavailable"
    assert isinstance(refusal.value.__cause__, _Broken), "the validator keeps the cause too"


def test_a_key_source_failing_with_an_error_of_its_own_is_a_list_that_doesnt_check_out(minter):
    class Broken:
        def get(self, kid):
            raise _Broken("fell over")

        async def aget(self, kid):
            raise _Broken("fell over")

    with pytest.raises(ValueError, match="unknown kid") as info:
        parse_revocation_list(signed_list(minter), issuer=ISS, keys=Broken(), now=int(time.time()))
    assert isinstance(info.value.__cause__, _Broken)
    clock = Clock()
    rl = RevocationList(ISS, keys=Broken(), fetch=Served(minter, clock), clock=clock)
    with pytest.raises(Refused, match="revocation list unavailable"):
        rl.current()


def test_an_interrupt_in_the_fetcher_gets_through_and_doesnt_stop_the_list(minter):
    clock = Clock()
    served = Served(minter, clock)
    interrupt = [True]

    def fetch(url, timeout, max_bytes):
        if interrupt.pop() if interrupt else False:
            raise KeyboardInterrupt
        return served(url, timeout, max_bytes)

    rl = RevocationList(ISS, keys=minter.keys, fetch=fetch, clock=clock)
    with pytest.raises(KeyboardInterrupt):
        rl.current()
    clock.now += 1
    assert rl.current().issued_at == int(clock.now), "the next check fetches again"


def test_while_one_thread_fetches_the_others_use_the_list_in_hand(minter):
    clock = Clock()
    gate, entered = threading.Event(), threading.Event()
    served = Served(minter, clock)
    first = [True]

    def slow(url, timeout, max_bytes):
        if not first[0]:
            entered.set()
            gate.wait(5)
        first[0] = False
        return served(url, timeout, max_bytes)

    rl = RevocationList(ISS, keys=minter.keys, fetch=slow, clock=clock)
    rl.current()
    clock.now += 6
    worker = threading.Thread(target=rl.current)
    worker.start()
    assert entered.wait(5)
    started = time.monotonic()
    assert rl.current() is not None  # doesn't wait for the slow fetch
    assert time.monotonic() - started < 1
    gate.set()
    worker.join(5)


def test_a_replayed_older_list_never_replaces_a_newer_one(minter):
    """Whoever can replay an old list could un-revoke a session: the newest
    list in hand stays until a newer one comes."""
    clock = Clock()
    newer = signed_list(minter, iat=int(clock.now), sids=["s-1"]).encode()
    older = signed_list(minter, iat=int(clock.now) - 3).encode()
    served = [newer]
    rl = RevocationList(ISS, keys=minter.keys, fetch=lambda url, t, m: served[0], clock=clock)
    assert rl.current().sids == {"s-1"}
    served[0] = older
    clock.now += 5
    assert rl.current().sids == {"s-1"}
    assert rl.current().issued_at == int(clock.now) - 5


def test_with_no_usable_list_the_others_wait_for_the_fetch_in_flight(minter):
    clock = Clock()
    served = Served(minter, clock)
    gate, entered = threading.Event(), threading.Event()

    def slow(url, timeout, max_bytes):
        entered.set()
        gate.wait(5)
        return served(url, timeout, max_bytes)

    rl = RevocationList(ISS, keys=minter.keys, fetch=slow, clock=clock)
    got = []
    first = threading.Thread(target=lambda: got.append(rl.current()))
    first.start()
    assert entered.wait(5)
    second = threading.Thread(target=lambda: got.append(rl.current()))
    second.start()
    time.sleep(0.1)
    assert got == [], "nothing usable: the second waits rather than trusting nothing"
    gate.set()
    first.join(5)
    second.join(5)
    assert len(got) == 2 and got[0] is got[1]
    assert served.calls == 1, "one fetch for both"


def test_a_list_that_never_meets_a_validator_fetches_the_issuers_jwks():
    from gatehouse_issuer.jwks import JWKSCache

    keys = RevocationList(ISS).keys
    assert isinstance(keys, JWKSCache) and keys.url == ISS + "/.well-known/jwks.json"
    assert RevocationList(ISS).keys is not keys


# --- the validator ---------------------------------------------------------------------------------


def test_a_revoked_session_is_refused(minter):
    rl, served, _ = strict(minter)
    v = minter.validator(revocations=rl)
    token = minter.token()
    assert v.verify(token)
    served.sids = ["s-1"]
    rl._last_attempt = None  # poll now
    with pytest.raises(InvalidToken) as info:
        v.verify(token)
    assert info.value.reason == "session revoked"


def test_a_removed_clients_older_tokens_are_refused_and_newer_ones_pass(minter):
    rl, served, _ = strict(minter)
    now = int(time.time())
    served.clients = {"web": now}
    v = minter.validator(revocations=rl)
    with pytest.raises(InvalidToken) as info:
        v.verify(minter.token(iat=now))
    assert info.value.reason == "client removed"
    assert v.verify(minter.token(iat=now + 1, nbf=now + 1)), "issued after the client was back"


def test_a_token_older_than_the_list_is_refused(minter):
    """However long the validator's leeway, a token issued before the list
    begins can't be cleared by it: its session might have dropped off."""
    rl, served, clock = strict(minter)
    now = int(clock.now)
    served.since = now - 330
    v = minter.validator(revocations=rl, leeway=300, clock=clock)
    old = minter.token(iat=now - 400, nbf=now - 400, exp=now - 100)  # expired 100 s ago: inside 300 s of leeway
    with pytest.raises(InvalidToken) as info:
        v.verify(old)
    assert info.value.reason == "older than the revocation list"
    assert v.verify(minter.token(iat=now - 330, nbf=now - 330, exp=now + 10)), "issued at since: covered"


def test_async_check(minter):
    rl, served, _ = strict(minter)
    served.sids = ["s-1"]
    v = minter.validator(revocations=rl)
    with pytest.raises(InvalidToken) as info:
        anyio.run(v.averify, minter.token())
    assert info.value.reason == "session revoked"


def test_another_issuers_list_is_a_configuration_error(minter):
    with pytest.raises(ConfigurationError):
        minter.validator(revocations=RevocationList("https://other.example.com", keys=minter.keys))


# --- the issuer ---------------------------------------------------------------------------------


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path, overrides={"revocations": {"enabled": True}})


def listed(h):
    h.issuer.reconciler.forget()  # past the 5 s reuse, for the test
    r = h.http.get("/revocations")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/jwt")
    assert r.headers["cache-control"] == "no-store"
    return parse_revocation_list(r.text, issuer=ISSUER, keys=h.published_keys(), now=int(time.time()))


def through(h):
    def fetch(url, timeout, max_bytes):
        h.issuer.reconciler.forget()
        return h.http.get("/revocations").content
    return RevocationList(ISSUER, keys=h.published_keys(), fetch=fetch, poll_seconds=0.001, max_stale=30)


def test_the_list_is_off_by_default(tmp_path):
    assert Harness(tmp_path).http.get("/revocations").status_code == 404


def test_the_section_is_checked(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["revocations"] = {"enabled": "yes"}
    with pytest.raises(ConfigError, match="true or false"):
        parse_config(raw, base_dir=tmp_path)
    raw["revocations"] = {"enable": True}
    with pytest.raises(ConfigError, match="unknown key"):
        parse_config(raw, base_dir=tmp_path)


def test_a_revoked_session_is_listed_and_refused_at_once(h):
    body = h.sign_in(resource=API).json()
    token = body["access_token"]
    validator = h.validator(API, revocations=through(h))
    assert validator.verify(token)
    assert h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"}).status_code == 200
    assert claims_of(token)["sid"] in listed(h).sids
    with pytest.raises(InvalidToken) as info:
        validator.verify(token)
    assert info.value.reason == "session revoked"


def test_reuse_detection_is_listed(h):
    first = h.sign_in().json()
    second = h.refresh(first["refresh_token"]).json()
    sid = claims_of(second["access_token"])["sid"]
    import dataclasses

    h.issuer.config = dataclasses.replace(h.issuer.config, tokens=dataclasses.replace(h.issuer.config.tokens,
                                                                                       refresh_grace_seconds=0))
    assert h.refresh(first["refresh_token"]).status_code == 400
    assert sid in listed(h).sids


def test_the_list_begins_one_token_lifetime_plus_leeway_ago(h):
    got = listed(h)
    assert got.issued_at - got.since == 330


def test_old_revocations_drop_off_the_list(tmp_path):
    clock = Clock()
    h = Harness(tmp_path, overrides={"revocations": {"enabled": True}}, clock=clock)
    body = h.sign_in().json()
    sid = claims_of(body["access_token"])["sid"]
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    assert sid in listed(h).sids
    clock.now += 331  # access lifetime 300 s plus 30 s leeway: no token from it can be live
    h.issuer.reconciler.forget()
    r = h.http.get("/revocations")
    keys = h.published_keys()
    assert sid not in parse_revocation_list(r.text, issuer=ISSUER, keys=keys, now=int(clock.now)).sids


def test_a_process_reuses_its_list_for_five_seconds(tmp_path):
    clock = Clock()
    h = Harness(tmp_path, overrides={"revocations": {"enabled": True}}, clock=clock)
    first = h.http.get("/revocations").text
    body = h.sign_in().json()
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    assert h.http.get("/revocations").text == first
    clock.now += 5
    assert h.http.get("/revocations").text != first


def test_a_member_removed_from_the_yaml_has_their_sessions_revoked_and_listed(h):
    token = h.sign_in().json()["access_token"]
    h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    got = listed(h)
    assert claims_of(token)["sid"] in got.sids
    assert any(e["reason"] == "member removed" and e["sub"] == "alice" for e in h.events("session_revoked"))


def test_a_removed_agent_is_listed_and_its_tokens_refused(h):
    user = h.sign_in().json()["access_token"]
    agent_token = h.agent_exchange(user).json()["access_token"]
    validator = h.validator(MCP, revocations=through(h))
    assert validator.verify(agent_token)
    agents = h.raw["agents"]
    h.edit_config(lambda raw: raw.__setitem__("agents", {}))
    assert "support-bot" in listed(h).clients
    with pytest.raises(InvalidToken) as info:
        validator.verify(agent_token)
    assert info.value.reason == "client removed"

    # Put back: tokens issued from then on are fine; the old one stays refused.
    time.sleep(1.01)
    h.edit_config(lambda raw: raw.__setitem__("agents", agents))
    fresh = h.agent_exchange(h.sign_in().json()["access_token"])
    assert fresh.status_code == 200, fresh.text
    assert validator.verify(fresh.json()["access_token"])
    with pytest.raises(InvalidToken):
        validator.verify(agent_token)


def test_a_removed_service_client_is_listed(h):
    r = h.post("/token", {"grant_type": "client_credentials",
                          "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                          "client_assertion": h.assertion("billing"), "resource": API})
    token = r.json()["access_token"]
    h.edit_config(lambda raw: raw["clients"].pop("billing"))
    assert "billing" in listed(h).clients
    with pytest.raises(InvalidToken) as info:
        h.validator(API, revocations=through(h)).verify(token)
    assert info.value.reason == "client removed"


def test_a_metadata_client_the_policy_no_longer_accepts_has_its_sessions_revoked(h):
    now = int(time.time())
    session = h.issuer.sessions.create_session(
        member_id="alice", client_id="https://app.example.com/client.json", audience=MCP, scope="", upstream_claims={},
        now=now, expires_at=now + 3600)
    h.issuer.reconciler.forget()  # as after a reload
    assert session.sid in listed(h).sids
    assert any(e["reason"] == "client_metadata no longer accepts this client" for e in h.events("session_revoked"))


def test_reconciling_runs_once_per_config(h):
    h.sign_in()
    before = len(h.events("session_revoked"))
    for _ in range(3):
        h.sign_in()
    assert len(h.events("session_revoked")) == before


def test_the_list_needs_a_signing_key(tmp_path):
    h = Harness(tmp_path, overrides={"revocations": {"enabled": True}})
    for record in list(h.issuer.keys.published(int(time.time()))):
        h.issuer.keys.revoke(record.kid, int(time.time()))
    r = h.http.get("/revocations")
    assert r.status_code == 503


def test_a_list_with_no_keys_of_its_own_uses_the_validators(minter):
    revocations = RevocationList(ISS)
    validator = minter.validator(revocations=revocations)
    assert revocations.keys is validator.keys, "one key source, so one JWKS cache"
    given = StaticKeys({"keys": []})
    separate = RevocationList(ISS, keys=given)
    minter.validator(revocations=separate)
    assert separate.keys is given, "keys given to the list are kept"
