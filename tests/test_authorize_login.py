"""Phase 2, step 3: the other ways /authorize signs users in (B14): the
issuer as an OIDC provider's client, and the --dev form. Plus the store's
move from schema 1 to schema 2."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import sqlite3
import time
import urllib.parse

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from starlette.testclient import TestClient

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import build_issuer, create_app, parse_config
from gatehouse_issuer.server.audit import CallableSink
from gatehouse_issuer.server.authorize import OidcLogin
from gatehouse_issuer.server.sessions import _SCHEMA, SqliteSessionStore

from .authorize_support import PARTNER_CB, Flow, authorize_overrides, pkce
from .server_support import IDP, IDP_CLIENT, ISSUER, MCP, Harness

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
        self.reply: tuple[int, dict] | None = None
        self.sub = "fb-alice"

    def fetch(self, url, timeout, max_bytes):
        assert url == IDP + "/.well-known/openid-configuration"
        return json.dumps(self.metadata).encode()

    def post(self, url, form, headers):
        self.requests.append((url, dict(form), dict(headers)))
        if self.reply is not None:
            status, body = self.reply
            return status, json.dumps(body).encode()
        return 200, json.dumps({"access_token": "upstream-at", "token_type": "Bearer",
                                "id_token": self.h.idp.id_token(self.sub, nonce=self.nonce)}).encode()


def oidc_flow(tmp_path, *, key=False, **provider_kwargs):
    if key:
        pem = generate_es256().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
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
    h = Harness(tmp_path, overrides=overrides)
    provider = Provider(h, **provider_kwargs)
    settings = h.config.upstream.login
    h.issuer.login = OidcLogin(
        issuer_url=ISSUER, upstream_issuer=IDP, client_id=IDP_CLIENT, scopes=("openid", "email"),
        verifier=h.issuer.upstream, private_key_file=settings.private_key_file,
        client_secret_file=settings.client_secret_file, fetch=provider.fetch, post=provider.post,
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


# --- the store ----------------------------------------------------------------------------------


def test_a_schema_1_store_moves_to_the_current_schema(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript(_SCHEMA)
    db.execute("INSERT INTO meta (key, value) VALUES ('schema', '1')")
    now = int(time.time())
    db.execute("INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at, expires_at)"
               " VALUES ('s_old', 'alice', 'web', 'https://api.example.com', '', '{}', ?, ?)", (now, now + 3600))
    db.commit()
    db.close()
    store = SqliteSessionStore(path)
    assert store.session("s_old").origin == "id_token"
    assert store._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()["value"] == "3"
    store.create_pending(binding="b", request={}, upstream={}, state=None, now=now, expires_at=now + 60)
    store.close()
    assert SqliteSessionStore(path).session("s_old") is not None, "and opens again"


def test_a_store_from_a_newer_version_is_refused(tmp_path):
    path = tmp_path / "new.db"
    SqliteSessionStore(path).close()
    db = sqlite3.connect(path)
    db.execute("UPDATE meta SET value = '4' WHERE key = 'schema'")
    db.commit()
    db.close()
    with pytest.raises(RuntimeError, match="schema 4"):
        SqliteSessionStore(path)


def test_codes_and_consents_in_the_store(tmp_path):
    store = SqliteSessionStore(tmp_path / "s.db")
    now = int(time.time())
    code = store.issue_code({"client_id": "c"}, now=now, expires_at=now + 60)
    assert store.redeem_code(code, now=now).status == "ok"
    assert store.redeem_code(code, now=now).status == "reused"
    assert store.bind_code_session(code, "s_1") is False, "a reuse meanwhile is reported"
    assert store.redeem_code("gic_unknown", now=now).status == "unknown"
    assert store.redeem_code("not-a-code", now=now).status == "unknown"
    late = store.issue_code({}, now=now, expires_at=now + 60)
    assert store.redeem_code(late, now=now + 61).status == "expired"
    row = store._db.execute("SELECT * FROM authorization_codes WHERE grant_data LIKE '%\"c\"%'").fetchone()
    assert code not in json.dumps(dict(row)), "only the hash is stored"

    store.remember_consent(member_id="alice", client_id="c", resource="r", scope="b a", now=now, expires_at=now + 10)
    assert store.consented(member_id="alice", client_id="c", resource="r", scope="a", now=now)
    assert store.consented(member_id="alice", client_id="c", resource="r", scope="a b", now=now)
    assert not store.consented(member_id="alice", client_id="c", resource="r", scope="a b c", now=now)
    assert not store.consented(member_id="alice", client_id="c", resource="other", scope="a", now=now)
    assert not store.consented(member_id="alice", client_id="c", resource="r", scope="a", now=now + 10)
    assert [c.scope for c in store.consents(member_id="alice", now=now)] == ["a b"]
    assert store.revoke_consents("alice") == 1 and store.consents(now=now) == []
