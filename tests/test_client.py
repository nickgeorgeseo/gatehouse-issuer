"""TokenClient over real HTTP, against a real issuer on a free port: a
front end's sign-in, refresh and pins (B65), an agent's exchange, a
service's client_credentials, revocation, and how a refusal reaches the
caller."""

from __future__ import annotations

import base64
import http.server
import json
import threading
import time

import pytest

from examples.support import Background, free_port
from gatehouse_issuer import TokenValidator
from gatehouse_issuer.client import IssuerError, TokenClient, TokenResponse, load_private_key, make_client_assertion
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import generate_es256, jwk_thumbprint, public_jwk
from gatehouse_issuer.permissions import PermissionSet
from gatehouse_issuer.server import create_app

from .server_support import AGENT_AUD, API, MCP, Harness
from .support import claims_of

CANCEL_4418 = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]


class Live:
    """A Harness whose issuer is served over real HTTP at ``url``."""

    def __init__(self, tmp, **kwargs):
        port = free_port()
        self.url = f"http://127.0.0.1:{port}"
        overrides = {"issuer": self.url, **kwargs.pop("overrides", {})}
        self.h = Harness(tmp, overrides=overrides, **kwargs)
        self._server = Background(create_app(self.h.issuer), port)

    def __enter__(self) -> Live:
        self._server.__enter__()
        return self

    def __exit__(self, *exc) -> None:
        self._server.__exit__(*exc)

    def web(self) -> TokenClient:
        return TokenClient(self.url, client_id="web")

    def bot(self) -> TokenClient:
        return TokenClient(self.url, client_id="support-bot", private_key=self.h.agent_key)

    def billing(self) -> TokenClient:
        return TokenClient(self.url, client_id="billing", private_key=self.h.service_key)

    def signed_in(self, resource: str = AGENT_AUD, **kwargs) -> TokenResponse:
        return self.web().sign_in(self.h.idp.id_token(), resource=resource, **kwargs)

    def validator(self, audience: str) -> TokenValidator:
        return TokenValidator(self.url, audience, keys=StaticKeys(self.h.http.get("/.well-known/jwks.json").json()))


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    with Live(tmp_path_factory.mktemp("live")) as served:
        yield served


def refused(call) -> IssuerError:
    with pytest.raises(IssuerError) as info:
        call()
    return info.value


# --- a front end: sign-in, refresh, pins -----------------------------------------------------------


def test_sign_in_exchanges_an_id_token_for_a_pair(live):
    pair = live.signed_in()
    assert isinstance(pair, TokenResponse)
    assert pair.expires_in == 300 and pair.refresh_token
    assert pair.authorization_details is None
    verified = live.validator(AGENT_AUD).verify(pair.access_token)
    assert (verified.subject, verified.client_id, verified.audience) == ("alice", "web", AGENT_AUD)


def test_sign_in_with_a_scope_narrows_to_it(live):
    pair = live.signed_in(scope="orders:read")
    assert pair.scope == "orders:read"
    assert claims_of(pair.access_token)["scope"] == "orders:read"


def test_a_trailing_slash_on_the_issuer_url_is_dropped(live):
    client = TokenClient(live.url + "/", client_id="web")
    assert client.issuer == live.url and client.token_endpoint == live.url + "/token"
    assert client.sign_in(live.h.idp.id_token(), resource=AGENT_AUD).access_token


def test_refresh_rotates_the_pair_and_keeps_the_session(live):
    first = live.signed_in()
    second = live.web().refresh(first.refresh_token)
    assert second.refresh_token and second.refresh_token != first.refresh_token
    before, after = claims_of(first.access_token), claims_of(second.access_token)
    assert after["sid"] == before["sid"] and after["jti"] != before["jti"]
    assert after["aud"] == AGENT_AUD, "no resource: the session's own audience"


def test_refresh_for_another_resource(live):
    pair = live.web().refresh(live.signed_in().refresh_token, resource=API)
    assert claims_of(pair.access_token)["aud"] == API


def test_refresh_with_authorization_details_pins_only_that_access_token(live):
    """B65 and RFC 9396 §6.1, §7: the token is cut to the pin, the response
    says what was granted, and the session isn't narrowed."""
    web = live.web()
    picked = web.refresh(live.signed_in().refresh_token, resource=AGENT_AUD, authorization_details=CANCEL_4418)
    assert picked.authorization_details == CANCEL_4418
    claims = claims_of(picked.access_token)
    assert claims["authorization_details"] == CANCEL_4418
    assert claims["perms"] == ["order.own.cancel"]
    later = web.refresh(picked.refresh_token)
    assert later.authorization_details is None
    assert "authorization_details" not in claims_of(later.access_token)
    assert PermissionSet.from_claim(claims_of(later.access_token)["perms"]).allows("order.own.read")


def test_authorization_details_take_any_sequence_of_mappings(live):
    from types import MappingProxyType

    pin = (MappingProxyType(CANCEL_4418[0]),)
    picked = live.web().refresh(live.signed_in().refresh_token, authorization_details=pin)
    assert picked.authorization_details == CANCEL_4418


def test_an_empty_pin_is_refused_not_dropped(live):
    """The issuer answers authorization_details=[] with
    invalid_authorization_details (RFC 9396 §5). The client drops a falsy
    list before sending it, so a front end whose user picked nothing gets a
    token with every permission instead of an error."""
    err = refused(lambda: live.web().refresh(live.signed_in().refresh_token, authorization_details=[]))
    assert err.error == "invalid_authorization_details"


# --- an agent backend ------------------------------------------------------------------------------


def test_an_agent_exchange_is_for_the_mcp_server_and_names_the_agent(live):
    user = live.signed_in()
    agent = live.bot().exchange_for_agent(user.access_token, resource=MCP)
    assert agent.refresh_token is None, "an agent's token has no refresh token"
    verified = live.validator(MCP).verify(agent.access_token)
    assert verified.audience == MCP
    assert verified.client_id == "support-bot" and verified.agent == "agent:support-bot"
    assert verified.subject == "alice" and verified.session_id == claims_of(user.access_token)["sid"]
    assert verified.perms.allows("order.own.read") and not verified.perms.allows("invoice.own.read"), \
        "the user's permissions within the agent's ceiling"


def test_an_agent_exchange_with_a_scope(live):
    """The agent's scopes are the user token's ∩ the agent's."""
    user = live.signed_in(scope="orders:read orders:write")
    agent = live.bot().exchange_for_agent(user.access_token, resource=MCP, scope="orders:read")
    assert agent.scope == "orders:read"
    assert claims_of(agent.access_token)["scope"] == "orders:read"


def test_an_agent_may_pin_its_own_token(live):
    pin = [{"type": "order", "identifier": "4417", "actions": ["read"]}]
    agent = live.bot().exchange_for_agent(live.signed_in().access_token, resource=MCP, authorization_details=pin)
    assert agent.authorization_details == pin
    perms = PermissionSet.from_claim(claims_of(agent.access_token)["perms"])
    assert perms.allows("order.own.read") and not perms.allows("order.own.note"), "cut to the pinned action"
    assert not perms.allows("order.own.read.cost"), "the user's denial stays"


def test_an_agents_token_from_a_pinned_user_token_keeps_the_pin(live):
    picked = live.web().refresh(live.signed_in().refresh_token, authorization_details=CANCEL_4418)
    agent = live.bot().exchange_for_agent(picked.access_token, resource=MCP)
    assert agent.authorization_details == CANCEL_4418
    assert claims_of(agent.access_token)["authorization_details"] == CANCEL_4418


def test_an_agent_exchange_for_a_resource_it_may_not_reach_is_an_issuer_error(live):
    err = refused(lambda: live.bot().exchange_for_agent(live.signed_in().access_token, resource=API))
    assert err.status == 400 and err.error == "invalid_target" and err.description
    assert str(err) == f"400 invalid_target: {err.description}"


def test_calls_that_sign_an_assertion_need_the_private_key(live):
    keyless = TokenClient(live.url, client_id="support-bot")
    with pytest.raises(ValueError, match="private key"):
        keyless.exchange_for_agent("whatever", resource=MCP)
    with pytest.raises(ValueError, match="private key"):
        keyless.client_credentials(resource=API)


def test_the_client_key_command_makes_a_key_load_private_key_reads(tmp_path, capsys):
    """README: `gatehouse-issuer client-key support-bot --out support-bot.pem`
    prints the JWK for the config; the agent loads the PEM."""
    from gatehouse_issuer.server.cli import main

    pem = tmp_path / "support-bot.pem"
    assert main(["client-key", "support-bot", "--out", str(pem)]) == 0
    jwk = json.loads(capsys.readouterr().out.split("jwk: ", 1)[1])
    key = load_private_key(pem)
    assert jwk_thumbprint(public_jwk(key)) == jwk["kid"]

    def with_key(raw):
        raw["agents"]["support-bot"]["jwk"] = jwk

    (tmp_path / "issuer").mkdir()
    with Live(tmp_path / "issuer") as served:
        served.h.edit_config(with_key)
        user = served.signed_in()
        bot = TokenClient(served.url, client_id="support-bot", private_key=key)
        assert bot.exchange_for_agent(user.access_token, resource=MCP).access_token


def test_load_private_key_expands_the_home_directory(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization

    key = generate_es256()
    (tmp_path / "bot.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    monkeypatch.setenv("HOME", str(tmp_path))
    assert public_jwk(load_private_key("~/bot.pem")) == public_jwk(key)


# --- a service ----------------------------------------------------------------------------------


def test_client_credentials(live):
    token = live.billing().client_credentials(resource=API)
    assert token.refresh_token is None
    verified = live.validator(API).verify(token.access_token)
    assert verified.subject == "billing" and verified.client_id == "billing"
    assert verified.perms.allows("invoice.org.read")


def test_client_credentials_with_a_scope(live):
    token = live.billing().client_credentials(resource=API, scope="invoices:read")
    assert token.scope == "invoices:read"
    assert refused(lambda: live.billing().client_credentials(resource=API, scope="orders:write")).error == \
        "invalid_scope"


# --- revocation ---------------------------------------------------------------------------------


def test_a_public_client_revokes_its_session_by_client_id(live):
    web = live.web()
    pair = live.signed_in()
    assert web.revoke(pair.refresh_token) is None
    assert refused(lambda: web.refresh(pair.refresh_token)).error == "invalid_grant"
    revoked = live.h.events("session_revoked")[-1]
    assert revoked["sid"] == claims_of(pair.access_token)["sid"] and revoked["client_id"] == "web"


def test_a_client_with_a_key_revokes_with_an_assertion(live):
    """Revoking an agent's token ends the session it shares with the user."""
    user = live.signed_in()
    agent = live.bot().exchange_for_agent(user.access_token, resource=MCP)
    live.bot().revoke(agent.access_token)
    assert live.h.events("session_revoked")[-1]["client_id"] == "support-bot"
    assert refused(lambda: live.web().refresh(user.refresh_token)).error == "invalid_grant"


def test_a_token_the_issuer_doesnt_know_revokes_quietly(live):
    assert live.web().revoke("not-a-token") is None


def test_revoking_another_clients_token_is_refused(live):
    pair = live.signed_in()
    err = refused(lambda: live.bot().revoke(pair.refresh_token))
    assert err.error == "unauthorized_client"
    assert live.web().refresh(pair.refresh_token).access_token, "the session lives on"


# --- what reaches the caller --------------------------------------------------------------------


def test_a_refusal_carries_the_oauth_error(live):
    err = refused(lambda: live.web().sign_in("not-a-jwt", resource=AGENT_AUD))
    assert err.status in (400, 401) and err.error == "invalid_grant"
    assert "not-a-jwt" not in str(err)


def test_an_error_page_that_isnt_json_is_still_an_issuer_error(live):
    err = refused(lambda: TokenClient(live.url + "/nowhere", client_id="web").refresh("x"))
    assert (err.status, err.error, err.description) == (404, "error", "")


def test_the_response_never_prints_a_token(live):
    pair = live.signed_in()
    shown = repr(pair)
    assert pair.access_token not in shown and pair.refresh_token not in shown
    assert shown == "TokenResponse(expires_in=300, scope=None, refresh_token=…)"
    agent = live.bot().exchange_for_agent(pair.access_token, resource=MCP)
    assert "refresh_token=None" in repr(agent)


class Canned(http.server.BaseHTTPRequestHandler):
    """Answers every POST with the server's canned status and body."""

    def do_POST(self):  # noqa: N802 - the stdlib's name
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.seen.append(dict(self.headers))
        status, body = self.server.answer
        time.sleep(self.server.delay)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def canned():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Canned)
    server.answer, server.seen, server.delay = (200, b""), [], 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def stub(server, **kwargs) -> TokenClient:
    return TokenClient(f"http://127.0.0.1:{server.server_address[1]}", client_id="web", **kwargs)


def test_an_error_with_no_body_is_an_issuer_error(canned):
    canned.answer = (503, b"")
    assert (lambda e: (e.status, e.error, e.description))(refused(lambda: stub(canned).refresh("x"))) == \
        (503, "error", "")


def test_the_client_posts_a_form_and_asks_for_json(canned):
    canned.answer = (200, b'{"access_token": "a", "expires_in": "60"}')
    assert stub(canned).refresh("x").expires_in == 60
    headers = canned.seen[0]
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert headers["Accept"] == "application/json"


def test_a_slow_issuer_times_out(canned):
    canned.delay = 2
    started = time.monotonic()
    with pytest.raises(OSError):
        stub(canned, timeout=0.2).refresh("x")
    assert time.monotonic() - started < 1.5


def test_an_error_body_that_isnt_an_object_is_still_an_issuer_error(canned):
    canned.answer = (502, b'["bad gateway"]')
    assert refused(lambda: stub(canned).refresh("x")).error == "error"


# --- the assertion ------------------------------------------------------------------------------


def test_a_client_assertion_is_short_lived_single_use_and_names_the_token_endpoint():
    key = generate_es256()
    first = make_client_assertion(key, "support-bot", "https://auth.example.com/token")
    second = make_client_assertion(key, "support-bot", "https://auth.example.com/token", ttl=30)
    header = json.loads(base64.urlsafe_b64decode(first.split(".")[0] + "=="))
    assert header == {"alg": "ES256", "typ": "JWT", "kid": jwk_thumbprint(public_jwk(key))}
    claims = claims_of(first)
    assert claims["iss"] == claims["sub"] == "support-bot"
    assert claims["aud"] == "https://auth.example.com/token"
    assert claims["exp"] - claims["iat"] == 60 and abs(claims["iat"] - time.time()) < 5
    assert claims_of(second)["exp"] - claims_of(second)["iat"] == 30
    assert claims["jti"] != claims_of(second)["jti"]


def test_an_assertion_is_accepted_once(live):
    """A replayed assertion is refused: what the client signs per call is single-use."""
    user = live.signed_in()
    assertion = make_client_assertion(live.h.agent_key, "support-bot", live.url + "/token")
    form = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange", "subject_token": user.access_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token", "actor_token": assertion,
            "actor_token_type": "urn:ietf:params:oauth:token-type:jwt", "resource": MCP}
    assert live.h.post("/token", form).status_code == 200
    assert live.h.post("/token", form).status_code in (400, 401)
