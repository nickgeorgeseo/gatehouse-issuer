"""RFC 7662 introspection and strict-mode validators (B22)."""

from __future__ import annotations

import json
import time
import urllib.parse

import anyio
import pytest

from examples.support import Background, free_port
from gatehouse_issuer import Introspector, InvalidToken, TokenValidator
from gatehouse_issuer.client import make_client_assertion
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, create_app, parse_config

from .authorize_support import authorize_overrides
from .server_support import AGENT_AUD, API, ASSERTION, ISSUER, MCP, TOKEN, Harness, base_config, jwk_for
from .support import Clock

RS = "orders-rs"


def with_resource_server(h: Harness, introspects=(API, MCP)):
    key = generate_es256()
    h.edit_config(lambda raw: raw["clients"].__setitem__(
        RS, {"type": "service", "introspects": list(introspects), "jwk": jwk_for(key)}))
    return key


def introspect(h, token, key, client_id=RS, **extra):
    form = {"token": token, "client_assertion_type": ASSERTION,
            "client_assertion": make_client_assertion(key, client_id, TOKEN), **extra}
    return h.post("/introspect", form)


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


@pytest.fixture
def rs_key(h):
    return with_resource_server(h)


# --- the endpoint ------------------------------------------------------------------------------


def test_metadata_names_the_introspection_endpoint(h):
    meta = h.http.get("/.well-known/oauth-authorization-server").json()
    assert meta["introspection_endpoint"] == ISSUER + "/introspect"
    assert meta["introspection_endpoint_auth_methods_supported"] == ["private_key_jwt"]


def test_a_live_token_is_active(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    r = introspect(h, token, rs_key)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["active"] is True and body["token_type"] == "Bearer"
    assert body["sub"] == "alice" and body["aud"] == API and body["client_id"] == "web" and body["iss"] == ISSUER
    assert body["jti"] and body["sid"] and "order.own.read" in body["perms"] and body["perms_v"] == 1


def test_a_revoked_session_is_inactive_at_once(h, rs_key):
    body = h.sign_in(resource=API).json()
    assert introspect(h, body["access_token"], rs_key).json()["active"] is True
    assert h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"}).status_code == 200
    assert introspect(h, body["access_token"], rs_key).json() == {"active": False}


def test_tokens_for_audiences_the_caller_doesnt_serve_are_inactive(h):
    key = with_resource_server(h, introspects=[MCP])
    token = h.sign_in(resource=API).json()["access_token"]
    assert introspect(h, token, key).json() == {"active": False}, "RFC 7662 §4: nothing about other resources"


@pytest.mark.parametrize("token", ["garbage", "a.b.c", "gir_refresh"])
def test_anything_unrecognised_is_inactive(h, rs_key, token):
    r = introspect(h, token, rs_key)
    assert r.status_code == 200 and r.json() == {"active": False}


def test_no_token_is_a_bad_request(h, rs_key):
    r = introspect(h, "", rs_key)
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"


def test_an_expired_token_is_inactive_with_no_leeway(tmp_path):
    clock = Clock()
    h = Harness(tmp_path, clock=clock)
    key = with_resource_server(h)
    token = h.sign_in(resource=API).json()["access_token"]
    clock.now += 301
    assert introspect(h, token, key).json() == {"active": False}


def test_a_removed_member_is_inactive(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    assert introspect(h, token, rs_key).json() == {"active": False}


def test_client_credentials_tokens_live_while_their_client_does(h, rs_key):
    r = h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                          "client_assertion": h.assertion("billing"), "resource": API})
    token = r.json()["access_token"]
    assert introspect(h, token, rs_key).json()["sub"] == "billing"
    h.edit_config(lambda raw: raw["clients"].pop("billing"))
    assert introspect(h, token, rs_key).json() == {"active": False}


def test_agent_tokens_follow_the_users_session_and_the_agent(h, rs_key):
    user = h.sign_in(resource=AGENT_AUD).json()
    agent = h.agent_exchange(user["access_token"]).json()["access_token"]
    assert introspect(h, agent, rs_key).json()["act"] == {"sub": "agent:support-bot"}
    h.edit_config(lambda raw: raw["agents"].pop("support-bot"))
    assert introspect(h, agent, rs_key).json() == {"active": False}


@pytest.mark.parametrize("form,status,error", [
    ({}, 401, "invalid_client"),
    ({"client_id": "web"}, 401, "invalid_client"),
])
def test_callers_must_authenticate_as_service_clients(h, rs_key, form, status, error):
    token = h.sign_in(resource=API).json()["access_token"]
    r = h.post("/introspect", {"token": token, **form})
    assert r.status_code == status and r.json()["error"] == error
    assert h.events("introspection_refused")


def test_a_service_client_without_introspects_may_not(h):
    token = h.sign_in(resource=API).json()["access_token"]
    r = h.post("/introspect", {"token": token, "client_assertion_type": ASSERTION,
                               "client_assertion": h.assertion("billing")})
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"


def test_an_assertion_works_once(h, rs_key):
    token = h.sign_in(resource=API).json()["access_token"]
    assertion = make_client_assertion(rs_key, RS, TOKEN)
    form = {"token": token, "client_assertion_type": ASSERTION, "client_assertion": assertion}
    assert h.post("/introspect", form).status_code == 200
    assert h.post("/introspect", form).status_code == 401


def test_introspects_must_name_the_issuers_audiences(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["clients"]["rs"] = {"type": "service", "introspects": ["https://elsewhere.example.com"],
                            "jwk": jwk_for(generate_es256())}
    with pytest.raises(ConfigError, match="introspects"):
        parse_config(raw, base_dir=tmp_path)
    raw["clients"]["rs"]["introspects"] = [MCP]
    assert parse_config(raw, base_dir=tmp_path).directory.client("rs").introspects == {MCP}, \
        "a resource server needs no audiences of its own"


# --- strict-mode validators ---------------------------------------------------------------------


class Through:
    """An Introspector post() that goes to the harness's issuer."""

    def __init__(self, h):
        self.h = h
        self.calls = 0
        self.down = False

    def __call__(self, url, form):
        self.calls += 1
        if self.down:
            raise OSError("connection refused")
        assert url == ISSUER + "/introspect"
        r = self.h.http.post("/introspect", content=urllib.parse.urlencode(form),
                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        return r.status_code, r.content


def strict_validator(h, key, **kwargs):
    through = Through(h)
    clock = kwargs.pop("clock", time.time)
    introspector = Introspector(ISSUER, client_id=RS, private_key=key, post=through, clock=clock, **kwargs)
    return TokenValidator(ISSUER, API, keys=h.published_keys(), introspect=introspector), through


def test_a_strict_validator_sees_a_revocation_at_once(h, rs_key):
    validator, _ = strict_validator(h, rs_key, cache_seconds=0)
    body = h.sign_in(resource=API).json()
    assert validator.verify(body["access_token"]).subject == "alice"
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    with pytest.raises(InvalidToken, match="no longer active"):
        validator.verify(body["access_token"])
    plain = h.validator(API)
    assert plain.verify(body["access_token"]).subject == "alice", "offline validation can't see it"


def test_answers_are_cached_briefly(h, rs_key):
    clock = Clock()
    validator, through = strict_validator(h, rs_key, cache_seconds=10, clock=clock)
    token = h.sign_in(resource=API).json()["access_token"]
    for _ in range(5):
        validator.verify(token)
    assert through.calls == 1
    clock.now += 11
    validator.verify(token)
    assert through.calls == 2


def test_a_strict_validator_fails_closed(h, rs_key):
    validator, through = strict_validator(h, rs_key, cache_seconds=0)
    token = h.sign_in(resource=API).json()["access_token"]
    through.down = True
    with pytest.raises(InvalidToken, match="couldn't be reached"):
        validator.verify(token)


def test_a_wrong_or_garbled_answer_is_refused(h, rs_key):
    keys = h.published_keys()
    token = h.sign_in(resource=API).json()["access_token"]
    for status, body, why in [(200, b'{"active": true, "jti": "other"}', "no longer active"),
                              (500, b"{}", "HTTP 500"), (200, b"not json", "didn't confirm"),
                              (200, b'{"active": "true"}', "no longer active")]:
        introspector = Introspector(ISSUER, client_id=RS, private_key=rs_key,
                                    post=lambda url, form, s=status, b=body: (s, b))
        with pytest.raises(InvalidToken, match=why):
            TokenValidator(ISSUER, API, keys=keys, introspect=introspector).verify(token)


def test_cache_seconds_stays_short():
    with pytest.raises(ValueError, match="between 0 and 60"):
        Introspector(ISSUER, client_id=RS, private_key=generate_es256(), cache_seconds=300)


def test_the_mcp_verifier_in_strict_mode(h, rs_key):
    from gatehouse_issuer.gatehouse import IssuerTokenVerifier

    through = Through(h)
    verifier = IssuerTokenVerifier(
        ISSUER, API, keys=h.published_keys(),
        introspect=Introspector(ISSUER, client_id=RS, private_key=rs_key, post=through, cache_seconds=0),
    )
    body = h.sign_in(resource=API).json()
    assert anyio.run(verifier.verify_token, body["access_token"]).subject == "alice"
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    assert anyio.run(verifier.verify_token, body["access_token"]) is None


def test_the_cache_keeps_only_so_many_answers():
    asked = []

    def post(url, form):
        asked.append(form["token"])
        return 200, json.dumps({"active": True, "jti": form["token"]}).encode()

    introspector = Introspector(ISSUER, client_id=RS, private_key=generate_es256(), post=post, max_entries=2)
    for jti in ("j-0", "j-1", "j-2"):
        introspector.check(jti, jti)
    introspector.check("j-2", "j-2")
    assert len(asked) == 3, "the newest answers are kept"
    introspector.check("j-0", "j-0")
    assert len(asked) == 4, "the oldest was dropped, so it's asked again"


# --- strict mode over real HTTP -----------------------------------------------------------------


@pytest.fixture
def served(tmp_path):
    """The issuer on a free port, with a resource server allowed to introspect."""
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    h = Harness(tmp_path, overrides={"issuer": url})
    key = with_resource_server(h)
    with Background(create_app(h.issuer), port):
        yield h, url, key


def test_a_strict_validator_asks_the_issuer_over_http(served):
    h, url, key = served
    validator = TokenValidator(url, API, keys=h.published_keys(),
                               introspect=Introspector(url, client_id=RS, private_key=key, cache_seconds=0))
    body = h.sign_in(resource=API).json()
    assert validator.verify(body["access_token"]).subject == "alice"
    h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    with pytest.raises(InvalidToken, match="no longer active"):
        validator.verify(body["access_token"])


def test_an_issuer_that_refuses_the_caller_confirms_nothing(served):
    h, url, _ = served
    stranger = Introspector(url, client_id=RS, private_key=generate_es256(), cache_seconds=0)
    validator = TokenValidator(url, API, keys=h.published_keys(), introspect=stranger)
    with pytest.raises(InvalidToken, match=r"didn't confirm the token \(HTTP 401\)"):
        validator.verify(h.sign_in(resource=API).json()["access_token"])


def test_an_issuer_that_cant_be_reached_confirms_nothing(served):
    h, url, key = served
    nowhere = Introspector(url, client_id=RS, private_key=key, endpoint=f"http://127.0.0.1:{free_port()}/introspect")
    validator = TokenValidator(url, API, keys=h.published_keys(), introspect=nowhere)
    with pytest.raises(InvalidToken, match="couldn't be reached"):
        validator.verify(h.sign_in(resource=API).json()["access_token"])


# --- a metadata-document client's token lives while the policy accepts the client ---------------


def test_a_metadata_clients_token_goes_inactive_when_the_policy_drops_it(tmp_path):
    from .authorize_support import CIMD_CB, CIMD_URL, Flow

    raw = authorize_overrides()
    f = Flow(Harness(tmp_path, overrides=raw))
    key = with_resource_server(f.h, introspects=[MCP])
    page, verifier = f.sign_in(CIMD_URL, CIMD_CB)
    token = f.redeem(f.returned(page)["code"], verifier, CIMD_URL, CIMD_CB).json()["access_token"]
    assert introspect(f.h, token, key).json()["active"] is True
    f.h.edit_config(lambda r: r.__setitem__("client_metadata", {"audiences": [MCP], "allow_hosts": ["claude.ai"]}))
    assert introspect(f.h, token, key).json() == {"active": False}
    f.h.edit_config(lambda r: r.pop("client_metadata"))
    assert introspect(f.h, token, key).json() == {"active": False}
