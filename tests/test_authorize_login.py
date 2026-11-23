"""The other ways /authorize signs users in (B14): the issuer as an OIDC
provider's client, and the --dev form."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import urllib.parse

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from starlette.testclient import TestClient

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import build_issuer, create_app, parse_config
from gatehouse_issuer.server.audit import CallableSink
from gatehouse_issuer.server.authorize import OidcLogin
from gatehouse_issuer.server.authorize import login as login_module
from gatehouse_issuer.server.upstream import UpstreamRejected
from gatehouse_issuer.server.upstream.oidc import OidcUpstream

from .authorize_support import PARTNER_CB, Flow, authorize_overrides, pkce
from .server_support import IDP, IDP_CLIENT, ISSUER, MCP, Harness
from .support import Clock

EXPIRED = "This sign-in has expired or was already used. Start again from your app."

AUTHORIZE = IDP + "/oauth/authorize"
TOKEN_ENDPOINT = IDP + "/oauth/token"


class Provider:
    """The upstream's side of the code flow."""

    def __init__(self, h: Harness, *, s256=True, iss_supported=True):
        self.h = h
        self.metadata = {"issuer": IDP, "authorization_endpoint": AUTHORIZE, "token_endpoint": TOKEN_ENDPOINT,
                         "jwks_uri": IDP + "/jwks", "authorization_response_iss_parameter_supported": iss_supported,
                         "code_challenge_methods_supported": ["S256"] if s256 else ["plain"]}
        self.requests: list[tuple[str, dict, dict]] = []
        self.nonce: str | None = None
        self.reply: tuple[int, dict | bytes] | None = None
        self.sub = "fb-alice"
        self.fetch_error: Exception | None = None
        self.post_error: Exception | None = None
        self.on_post = None
        self.fetches = 0

    def fetch(self, url, timeout, max_bytes):
        assert url == IDP + "/.well-known/openid-configuration"
        self.fetches += 1
        if self.fetch_error is not None:
            raise self.fetch_error
        return json.dumps(self.metadata).encode()

    def post(self, url, form, headers):
        self.requests.append((url, dict(form), dict(headers)))
        if self.on_post is not None:
            self.on_post()
        if self.post_error is not None:
            raise self.post_error
        if self.reply is not None:
            status, body = self.reply
            return status, body if isinstance(body, bytes) else json.dumps(body).encode()
        return 200, json.dumps({"access_token": "upstream-at", "token_type": "Bearer",
                                "id_token": self.h.idp.id_token(self.sub, nonce=self.nonce)}).encode()


def oidc_flow(tmp_path, *, key=False, clock=None, login_clock=None, **provider_kwargs):
    if key:
        private = generate_es256() if key is True else key
        pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption())
        (tmp_path / "upstream.pem").write_bytes(pem)
        os.chmod(tmp_path / "upstream.pem", 0o600)
        login = {"private_key_file": "upstream.pem"}
    else:
        (tmp_path / "upstream.secret").write_text("s3cr:et\n")
        os.chmod(tmp_path / "upstream.secret", 0o600)
        login = {"client_secret_file": "upstream.secret"}
    overrides = authorize_overrides()
    overrides["upstream"] = {"oidc": IDP, "client_id": IDP_CLIENT, "login": login}
    h = Harness(tmp_path, overrides=overrides, clock=clock)
    provider = Provider(h, **provider_kwargs)
    settings = h.config.upstream.login
    h.issuer.login = OidcLogin(
        issuer_url=ISSUER, upstream_issuer=IDP, client_id=IDP_CLIENT, scopes=("openid", "email"),
        verifier=h.issuer.upstream, private_key_file=settings.private_key_file,
        client_secret_file=settings.client_secret_file, fetch=provider.fetch, post=provider.post,
        **({"clock": login_clock} if login_clock else {}),
    )
    return Flow(h), provider


def go_to_provider(f: Flow, provider: Provider, **kwargs):
    verifier, challenge = pkce()
    r = f.authorize(challenge=challenge, **kwargs)
    assert r.status_code == 302, r.text
    location = r.headers["location"]
    assert location.startswith(AUTHORIZE + "?")
    params = dict(urllib.parse.parse_qsl(location.split("?", 1)[1]))
    provider.nonce = params["nonce"]
    return params, verifier


def callback(f: Flow, params: dict, browser=None, **override):
    query = {"code": "upstream-code", "state": params["state"], "iss": IDP, **override}
    query = {k: v for k, v in query.items() if v is not None}
    return (browser or f.browser).get("/authorize/callback?" + urllib.parse.urlencode(query))


def test_the_issuer_sends_the_user_to_the_provider_with_pkce(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    assert params["response_type"] == "code" and params["client_id"] == IDP_CLIENT
    assert params["redirect_uri"] == ISSUER + "/authorize/callback"
    assert params["scope"] == "openid email" and params["code_challenge_method"] == "S256"
    assert len(params["state"]) >= 43 and len(params["nonce"]) >= 32 and len(params["code_challenge"]) == 43


def test_the_callback_swaps_the_code_and_signs_alice_in(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, verifier = go_to_provider(f, provider)
    page = callback(f, params)
    assert page.status_code == 200 and "Allow Partner Desk?" in page.text
    url, form, headers = provider.requests[0]
    assert url == TOKEN_ENDPOINT and form["grant_type"] == "authorization_code" and form["code"] == "upstream-code"
    assert form["redirect_uri"] == ISSUER + "/authorize/callback"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
    assert challenge == params["code_challenge"], "the issuer's own PKCE towards the provider"
    expected = base64.b64encode(f"{IDP_CLIENT}:s3cr%3Aet".encode()).decode()
    assert headers["Authorization"] == f"Basic {expected}", "client_secret_basic, form-encoded (RFC 6749 §2.3.1)"
    handle = html.unescape(page.text).split("name=request value='")[1].split("'")[0]
    back = f.returned(f.consent(handle))
    r = f.redeem(back["code"], verifier)
    assert r.status_code == 200 and f.h.validator(MCP).verify(r.json()["access_token"]).subject == "alice"


def test_private_key_jwt_towards_the_provider(tmp_path):
    f, provider = oidc_flow(tmp_path, key=True)
    params, _ = go_to_provider(f, provider)
    assert callback(f, params).status_code == 200
    _, form, headers = provider.requests[0]
    assert "Authorization" not in headers and form["client_id"] == IDP_CLIENT
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    key = serialization.load_pem_private_key((tmp_path / "upstream.pem").read_bytes(), password=None)
    claims = jwt.decode(form["client_assertion"], key.public_key(), algorithms=["ES256"], audience=TOKEN_ENDPOINT)
    assert claims["iss"] == claims["sub"] == IDP_CLIENT and claims["exp"] - claims["iat"] == 60 and claims["jti"]


@pytest.mark.parametrize("override,text", [
    ({"iss": "https://evil.example.com"}, "different provider"),
    ({"iss": None}, "no iss"),
    ({"error": "access_denied", "code": None}, "didn't complete"),
    ({"code": None}, "no code"),
])
def test_callback_problems_go_back_to_the_client(tmp_path, override, text):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    back = f.returned(callback(f, params, **override))
    assert back["_to"] == PARTNER_CB and back["error"] == "access_denied" and text in back["error_description"]
    assert back["state"] == "st-123" and back["iss"] == ISSUER


def test_iss_may_be_absent_when_the_provider_doesnt_send_it(tmp_path):
    f, provider = oidc_flow(tmp_path, iss_supported=False)
    params, _ = go_to_provider(f, provider)
    assert callback(f, params, iss=None).status_code == 200


def test_a_nonce_that_doesnt_match_is_refused(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    provider.nonce = "someone-elses-nonce"
    back = f.returned(callback(f, params))
    assert back["error"] == "access_denied" and "nonce" in back["error_description"]


def test_a_refused_code_at_the_provider(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    provider.reply = (400, {"error": "invalid_grant"})
    back = f.returned(callback(f, params))
    assert back["error"] == "access_denied" and "refused the code (invalid_grant)" in back["error_description"]


def test_an_unknown_or_replayed_state_is_a_page(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    r = callback(f, params, state="made-up")
    assert r.status_code == 400 and "expired" in r.text
    assert callback(f, params).status_code == 200
    again = callback(f, params)
    assert again.status_code == 400


def test_the_callback_must_reach_the_browser_that_started(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    r = callback(f, params, browser=f.new_browser())
    assert r.status_code == 403 and provider.requests == [], "the code isn't even swapped"


def test_a_provider_without_s256_isnt_used(tmp_path):
    f, provider = oidc_flow(tmp_path, s256=False)
    _, challenge = pkce()
    back = f.returned(f.authorize(challenge=challenge))
    assert back["error"] == "server_error" and "PKCE" in back["error_description"]


# --- the provider's metadata ---------------------------------------------------------------------


@pytest.mark.parametrize("change,error,text", [
    (lambda p: setattr(p, "fetch_error", OSError("unreachable")), "temporarily_unavailable",
     "the identity provider's metadata couldn't be fetched (OSError)"),
    (lambda p: setattr(p, "fetch_error", ValueError("not json")), "temporarily_unavailable",
     "the identity provider's metadata couldn't be fetched (ValueError)"),
    (lambda p: p.metadata.update(issuer="https://evil.example.com"), "server_error",
     "the identity provider's metadata names a different issuer"),
    (lambda p: p.metadata.pop("authorization_endpoint"), "server_error",
     "the identity provider's metadata has no authorization_endpoint"),
    (lambda p: p.metadata.update(token_endpoint=["not", "a", "url"]), "server_error",
     "the identity provider's metadata has no token_endpoint"),
])
def test_metadata_that_doesnt_check_out_goes_back_to_the_client(tmp_path, change, error, text):
    f, provider = oidc_flow(tmp_path)
    change(provider)
    _, challenge = pkce()
    back = f.returned(f.authorize(challenge=challenge))
    assert back["_to"] == PARTNER_CB and back["error"] == error and back["error_description"] == text
    assert back["state"] == "st-123" and back["iss"] == ISSUER


def test_metadata_is_kept_an_hour_and_stale_metadata_beats_none(tmp_path):
    clock = Clock()
    f, provider = oidc_flow(tmp_path, login_clock=clock)
    params, _ = go_to_provider(f, provider)
    assert callback(f, params).status_code == 200
    assert provider.fetches == 1, "the callback used the metadata the start fetched"
    clock.now += 3601
    provider.fetch_error = OSError("unreachable")
    params, _ = go_to_provider(f, provider)
    assert callback(f, params).status_code == 200, "the provider's last good metadata still works"
    assert provider.fetches == 4, "the start, the callback and the code swap each tried again"


def test_metadata_is_checked_again_at_the_callback(tmp_path):
    clock = Clock()
    f, provider = oidc_flow(tmp_path, login_clock=clock)
    params, _ = go_to_provider(f, provider)
    clock.now += 3601
    provider.metadata["issuer"] = "https://evil.example.com"
    back = f.returned(callback(f, params))
    assert back["error"] == "server_error" and "names a different issuer" in back["error_description"]
    assert provider.requests == [], "the code isn't swapped"


# --- the provider's token endpoint ---------------------------------------------------------------


@pytest.mark.parametrize("setup,error,text", [
    (lambda p: setattr(p, "post_error", OSError("refused")), "temporarily_unavailable",
     "the identity provider's token endpoint couldn't be reached (OSError)"),
    (lambda p: setattr(p, "reply", (200, b"{" + b" " * (64 * 1024) + b"}")), "server_error",
     "the identity provider's token response is too large"),
    (lambda p: setattr(p, "reply", (200, b"<html>oops</html>")), "access_denied",
     "the identity provider refused the code (200)"),
    (lambda p: setattr(p, "reply", (200, [1, 2])), "access_denied", "the identity provider refused the code (200)"),
    (lambda p: setattr(p, "reply", (502, b"Bad Gateway")), "access_denied",
     "the identity provider refused the code (502)"),
    (lambda p: setattr(p, "reply", (400, {"error": 7})), "access_denied",
     "the identity provider refused the code (400)"),
    (lambda p: setattr(p, "reply", (400, {"error": "x" * 100})), "access_denied",
     f"the identity provider refused the code ({'x' * 64})"),
    (lambda p: setattr(p, "reply", (200, {"access_token": "upstream-at", "token_type": "Bearer"})), "server_error",
     "the identity provider returned no ID token"),
    (lambda p: setattr(p, "reply", (200, {"id_token": 7})), "server_error",
     "the identity provider returned no ID token"),
])
def test_token_endpoint_problems_go_back_to_the_client(tmp_path, setup, error, text):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    setup(provider)
    back = f.returned(callback(f, params))
    assert back["_to"] == PARTNER_CB and back["error"] == error and back["error_description"] == text
    assert back["state"] == "st-123" and back["iss"] == ISSUER
    assert f.h.events("code_issued") == []
    assert f.h.events("authorize_refused")[-1]["reason"] == f"{error}: {text}"


def test_an_id_token_the_upstream_refuses_goes_back_to_the_client(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    provider.reply = (200, {"id_token": f.h.idp.id_token("fb-alice", nonce=provider.nonce, aud="another-rp")})
    back = f.returned(callback(f, params))
    assert back["error"] == "access_denied"
    assert back["error_description"] == "the ID token was refused: ID token is for another client"


def test_an_id_token_without_a_nonce_is_refused(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    provider.reply = (200, {"id_token": f.h.idp.id_token("fb-alice")})
    back = f.returned(callback(f, params))
    assert back["error"] == "access_denied"
    assert back["error_description"] == "the ID token's nonce doesn't match this sign-in"


def test_a_sign_in_that_expires_while_the_code_is_swapped_is_refused(tmp_path):
    clock = Clock()
    f, provider = oidc_flow(tmp_path, clock=clock)
    params, _ = go_to_provider(f, provider)
    provider.on_post = lambda: setattr(clock, "now", clock.now + 601)  # a slow provider
    r = callback(f, params)
    assert r.status_code == 400 and EXPIRED in html.unescape(r.text) and "location" not in r.headers
    assert f.h.events("code_issued") == []


def test_a_repeated_parameter_at_the_callback_is_a_page(tmp_path):
    f, provider = oidc_flow(tmp_path)
    params, _ = go_to_provider(f, provider)
    query = urllib.parse.urlencode([("state", params["state"]), ("code", "a"), ("code", "b")])
    r = f.browser.get("/authorize/callback?" + query)
    assert r.status_code == 400 and "The parameter code appears more than once." in r.text
    assert provider.requests == []


# --- the issuer's credential at the provider ------------------------------------------------------


def test_an_rsa_key_signs_its_assertion_with_rs256(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    f, provider = oidc_flow(tmp_path, key=key)
    params, _ = go_to_provider(f, provider)
    assert callback(f, params).status_code == 200
    _, form, _ = provider.requests[0]
    assert jwt.get_unverified_header(form["client_assertion"])["alg"] == "RS256"
    jwt.decode(form["client_assertion"], key.public_key(), algorithms=["RS256"], audience=TOKEN_ENDPOINT)


def test_a_key_that_isnt_ec_or_rsa_is_a_server_error(tmp_path):
    f, provider = oidc_flow(tmp_path, key=ed25519.Ed25519PrivateKey.generate())
    params, _ = go_to_provider(f, provider)
    back = f.returned(callback(f, params))
    assert back["error"] == "server_error"
    assert back["error_description"] == "upstream.login.private_key_file must be an EC P-256 or RSA key"
    assert provider.requests == [], "nothing is sent to the provider"


@pytest.mark.parametrize("files", [{}, {"private_key_file": "a.pem", "client_secret_file": "b"}])
def test_oidc_login_needs_exactly_one_credential(tmp_path, files):
    files = {name: tmp_path / value for name, value in files.items()}
    with pytest.raises(ValueError, match="exactly one of private_key_file or client_secret_file"):
        OidcLogin(issuer_url=ISSUER, upstream_issuer=IDP, client_id=IDP_CLIENT, scopes=("openid",),
                  verifier=OidcUpstream(IDP, IDP_CLIENT), **files)


def test_the_token_endpoint_is_called_with_a_timeout(monkeypatch):
    calls = []

    def post_form(url, form, *, timeout, headers):
        calls.append((url, dict(form), timeout, dict(headers)))
        return 200, b"{}"

    monkeypatch.setattr(login_module, "post_form", post_form)
    assert login_module._post(TOKEN_ENDPOINT, {"code": "c"}, {"Authorization": "Basic x"}) == (200, b"{}")
    assert calls == [(TOKEN_ENDPOINT, {"code": "c"}, 10, {"Authorization": "Basic x"})]


# --- dev ----------------------------------------------------------------------------------------


def test_the_dev_form(tmp_path):
    raw = {
        "issuer": "http://localhost:8000", "upstream": {"dev": True}, "audiences": [MCP],
        "scopes": {"orders:read": ["order.own.read"]},
        "clients": {"cli": {"type": "public", "audiences": [MCP], "scopes": ["orders:read"],
                            "redirect_uris": ["http://127.0.0.1/callback"]}},
        "groups": {"buyers": ["buyer"]}, "permission_sets": {"buyer": ["order.own.read"]},
        "members": [{"id": "alice", "sub_from_upstream": "alice@dev", "groups": ["buyers"]}],
    }
    config = parse_config(raw, base_dir=tmp_path, dev=True)
    audit: list = []
    issuer = build_issuer(config, audit=CallableSink(audit.append))
    browser = TestClient(create_app(issuer), base_url="https://testserver", follow_redirects=False)
    verifier, challenge = pkce()
    query = urllib.parse.urlencode({"response_type": "code", "client_id": "cli", "redirect_uri": "http://127.0.0.1:5000/callback",
                                    "code_challenge": challenge, "code_challenge_method": "S256", "scope": "orders:read",
                                    "resource": MCP})
    page = browser.get("/authorize?" + query)
    assert page.status_code == 200 and "Dev sign-in" in page.text and "--dev" in page.text
    handle = page.text.split("name=request value='")[1].split("'")[0]
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://localhost:8000"}
    consent = browser.post("/authorize/dev", content=urllib.parse.urlencode({"request": handle, "subject": "alice@dev"}),
                           headers=headers)
    assert consent.status_code == 200 and "Allow cli?" in consent.text
    r = browser.post("/authorize/consent", content=urllib.parse.urlencode({"request": handle, "decision": "allow"}),
                     headers=headers)
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))["code"]
    token = browser.post("/token", content=urllib.parse.urlencode({
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier, "client_id": "cli",
        "redirect_uri": "http://127.0.0.1:5000/callback", "resource": MCP}),
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert token.status_code == 200, token.text
    claims = jwt.decode(token.json()["access_token"], options={"verify_signature": False})
    assert claims["dev"] is True and claims["sub"] == "alice" and claims["act"] == {"sub": "client:cli"}


DEV_ISSUER = "http://localhost:8000"
DEV_CB = "http://127.0.0.1:5000/callback"


def dev_issuer(tmp_path, **kwargs):
    raw = {
        "issuer": DEV_ISSUER, "upstream": {"dev": True}, "audiences": [MCP],
        "scopes": {"orders:read": ["order.own.read"]},
        "clients": {"cli": {"type": "public", "audiences": [MCP], "scopes": ["orders:read"],
                            "redirect_uris": ["http://127.0.0.1/callback"]}},
        "groups": {"buyers": ["buyer"]}, "permission_sets": {"buyer": ["order.own.read"]},
        "members": [{"id": "alice", "sub_from_upstream": "alice@dev", "groups": ["buyers"]}],
    }
    config = parse_config(raw, base_dir=tmp_path, dev=True)
    return build_issuer(config, audit=CallableSink([].append), **kwargs)


def dev_start(tmp_path):
    """A dev issuer, a browser, and the handle of the sign-in the browser started."""
    issuer = dev_issuer(tmp_path)
    browser = TestClient(create_app(issuer), base_url="https://testserver", follow_redirects=False)
    _, challenge = pkce()
    query = urllib.parse.urlencode({"response_type": "code", "client_id": "cli", "redirect_uri": DEV_CB,
                                    "code_challenge": challenge, "code_challenge_method": "S256",
                                    "scope": "orders:read", "resource": MCP, "state": "st-dev"})
    page = browser.get("/authorize?" + query)
    assert page.status_code == 200, page.text
    return issuer, browser, page.text.split("name=request value='")[1].split("'")[0]


def dev_post(browser, handle, subject="alice@dev", origin=DEV_ISSUER):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin:
        headers["Origin"] = origin
    return browser.post("/authorize/dev", content=urllib.parse.urlencode({"request": handle, "subject": subject}),
                        headers=headers)


@pytest.mark.parametrize("origin", [None, "https://evil.example"])
def test_the_dev_form_must_come_from_the_issuers_own_page(tmp_path, origin):
    _, browser, handle = dev_start(tmp_path)
    r = dev_post(browser, handle, origin=origin)
    assert r.status_code == 403 and "This form must be sent from the issuer's own page." in html.unescape(r.text)
    assert "Allow cli?" in dev_post(browser, handle).text, "the request is still good from the issuer's page"


def test_the_dev_form_from_another_browser_is_refused(tmp_path):
    issuer, _, handle = dev_start(tmp_path)
    other = TestClient(create_app(issuer), base_url="https://testserver", follow_redirects=False)
    r = dev_post(other, handle)
    assert r.status_code == 403 and "This sign-in was started in another browser." in r.text


@pytest.mark.parametrize("subject", ["", "   ", "x" * 256])
def test_a_dev_subject_that_isnt_one_shows_the_form_again(tmp_path, subject):
    _, browser, handle = dev_start(tmp_path)
    r = dev_post(browser, handle, subject=subject)
    assert r.status_code == 200 and "Type an upstream subject." in r.text and f"value='{handle}'" in r.text
    assert "Allow cli?" in dev_post(browser, handle).text, "the same request goes on"


def test_a_refused_dev_token_goes_back_to_the_client(tmp_path):
    issuer, browser, handle = dev_start(tmp_path)

    async def refuse(token):
        raise UpstreamRejected("ID token expired")

    issuer.login.upstream.verify = refuse
    r = dev_post(browser, handle)
    assert r.status_code == 303
    back = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(r.headers["location"]).query))
    assert r.headers["location"].startswith(DEV_CB + "?")
    assert back == {"error": "access_denied", "error_description": "the ID token was refused: ID token expired",
                    "state": "st-dev", "iss": DEV_ISSUER}


def test_the_dev_form_needs_the_dev_upstream(tmp_path):
    with pytest.raises(RuntimeError, match="the dev sign-in form needs the dev upstream"):
        dev_issuer(tmp_path, upstream=OidcUpstream(IDP, IDP_CLIENT))
