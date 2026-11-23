"""Cookie mode (B18, B25). /cookie/* set an HttpOnly __Host- access cookie
and a path-scoped __Secure- refresh cookie, return no tokens, and refuse
cross-site requests; CookieBearer lets a service accept the cookie behind
the same check."""

from __future__ import annotations

import copy
import urllib.parse

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from gatehouse_issuer import InvalidToken
from gatehouse_issuer.csrf import ACCESS_COOKIE, REFRESH_COOKIE, CookieBearer, CsrfRefused, check_csrf, token_from_cookie
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, create_app, parse_config

from .server_support import API, ISSUER, Harness, base_config

APP_ORIGIN = "https://app.example.com"


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path, overrides={"cookies": {"clients": ["web"], "origins": [APP_ORIGIN]}})


@pytest.fixture
def browser(h):
    return TestClient(create_app(h.issuer), base_url="https://testserver")


def post(browser, path, form, *, origin=ISSUER, site=None):
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin:
        headers["Origin"] = origin
    if site:
        headers["Sec-Fetch-Site"] = site
    return browser.post(path, content=urllib.parse.urlencode(form), headers=headers)


def sign_in(h, browser, **kwargs):
    form = {"client_id": "web", "subject_token": h.idp.id_token("fb-alice"), "resource": API}
    return post(browser, "/cookie/sign-in", form, **kwargs)


def set_cookies(r) -> dict[str, str]:
    return {line.split("=", 1)[0]: line for line in r.headers.get_list("set-cookie")}


# --- the issuer's endpoints --------------------------------------------------------------------


def test_sign_in_sets_the_cookies_and_returns_no_tokens(h, browser):
    r = sign_in(h, browser)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body == {"token_type": "cookie", "expires_in": 300}
    assert r.headers["cache-control"] == "no-store"
    cookies = set_cookies(r)
    access, refresh = cookies[ACCESS_COOKIE].lower(), cookies[REFRESH_COOKIE].lower()
    for attribute in ("httponly", "secure", "path=/;", "samesite=lax", "max-age=300"):
        assert attribute in access + ";", attribute
    for attribute in ("httponly", "secure", "path=/cookie", "samesite=strict", "max-age=3600"):
        assert attribute in refresh, attribute
    assert "domain" not in access and "domain" not in refresh
    token = browser.cookies.get(ACCESS_COOKIE)
    assert h.validator(API).verify(token).subject == "alice"
    assert h.events("token_issued")[-1]["grant"] == "id_token", "the same grant as /token"


@pytest.mark.parametrize("origin,site,why", [
    (None, None, "neither Sec-Fetch-Site nor Origin"),
    (None, "cross-site", "cross-site"),
    (None, "same-site", "same-site"),
    ("https://evil.example", None, "another origin"),
    (ISSUER, "cross-site", "cross-site"),  # Sec-Fetch-Site is the stronger signal
])
def test_cross_site_requests_are_refused(h, browser, origin, site, why):
    r = sign_in(h, browser, origin=origin, site=site)
    assert r.status_code == 403 and r.json()["error"] == "invalid_request" and why in r.json()["error_description"]
    assert ACCESS_COOKIE not in set_cookies(r)


@pytest.mark.parametrize("origin,site", [(None, "same-origin"), (ISSUER, None), (APP_ORIGIN, None)])
def test_same_origin_and_listed_origins_pass(h, browser, origin, site):
    assert sign_in(h, browser, origin=origin, site=site).status_code == 200


def test_refresh_rotates_the_cookie(h, browser):
    sign_in(h, browser)
    first_refresh = browser.cookies.get(REFRESH_COOKIE)
    r = post(browser, "/cookie/refresh", {"client_id": "web"})
    assert r.status_code == 200, r.text
    assert r.json()["token_type"] == "cookie" and "refresh_token" not in r.json()
    assert browser.cookies.get(REFRESH_COOKIE) != first_refresh
    assert h.validator(API).verify(browser.cookies.get(ACCESS_COOKIE)).subject == "alice"


def test_refresh_needs_the_cookie_and_never_takes_the_token_in_the_body(h, browser):
    r = post(browser, "/cookie/refresh", {"client_id": "web"})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    sign_in(h, browser)
    r = post(browser, "/cookie/refresh", {"client_id": "web", "refresh_token": "gir_x"})
    assert r.status_code == 400 and "never in the body" in r.json()["error_description"]


def test_cookie_mode_doesnt_pin_tokens_yet(h, browser):
    """B67: a pinned access cookie would replace the front end's own."""
    sign_in(h, browser)
    before = browser.cookies.get(ACCESS_COOKIE)
    r = post(browser, "/cookie/refresh", {"client_id": "web", "authorization_details": '[{"type": "order"}]'})
    assert r.status_code == 400 and "doesn't pin tokens yet" in r.json()["error_description"]
    assert browser.cookies.get(ACCESS_COOKIE) == before
    assert post(browser, "/cookie/refresh", {"client_id": "web"}).status_code == 200, "the refresh cookie wasn't spent"


def test_a_reused_refresh_cookie_revokes_the_session_and_clears_the_cookies(tmp_path):
    h = Harness(tmp_path, overrides={"cookies": {"clients": ["web"]}, "tokens": {"refresh_grace_seconds": 0}})
    browser = TestClient(create_app(h.issuer), base_url="https://testserver")
    sign_in(h, browser)
    stolen = browser.cookies.get(REFRESH_COOKIE)
    assert post(browser, "/cookie/refresh", {"client_id": "web"}).status_code == 200
    thief = TestClient(create_app(h.issuer), base_url="https://testserver")
    thief.cookies.set(REFRESH_COOKIE, stolen, domain="testserver.local", path="/cookie")
    r = thief.post("/cookie/refresh", content="client_id=web",
                   headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": ISSUER,
                            "Cookie": f"{REFRESH_COOKIE}={stolen}"})
    assert r.status_code == 400 and h.events("refresh_reuse_detected")
    assert 'max-age=0' in set_cookies(r)[ACCESS_COOKIE].lower()
    assert post(browser, "/cookie/refresh", {"client_id": "web"}).status_code == 400, "the real session is gone too"


def test_sign_out_revokes_and_clears(h, browser):
    sign_in(h, browser)
    r = post(browser, "/cookie/sign-out", {"client_id": "web"})
    assert r.status_code == 200
    cookies = set_cookies(r)
    assert "max-age=0" in cookies[ACCESS_COOKIE].lower() and "max-age=0" in cookies[REFRESH_COOKIE].lower()
    assert h.events("session_revoked")
    assert post(browser, "/cookie/refresh", {"client_id": "web"}).status_code == 400


def test_only_cookie_clients_may(h, browser):
    form = {"client_id": "spa", "subject_token": h.idp.id_token("fb-alice"), "resource": API}
    r = post(browser, "/cookie/sign-in", form)
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"


def test_a_token_too_big_for_a_cookie_is_refused(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["permission_sets"]["huge"] = [f"r{i:03d}.own.read.f{i:03d}" for i in range(220)]
    raw["groups"]["huge"] = ["huge"]
    raw["members"][0]["groups"] = ["huge"]
    h = Harness(tmp_path, overrides={"cookies": {"clients": ["web"]}, "permission_sets": raw["permission_sets"],
                                     "groups": raw["groups"], "members": raw["members"]})
    browser = TestClient(create_app(h.issuer), base_url="https://testserver")
    r = sign_in(h, browser)
    assert r.status_code == 500 and "over the 3800-byte budget" in r.json()["error_description"]
    assert h.sign_in(resource=API).status_code == 200, "the same token is fine as a bearer token"


def test_token_stays_standard(h):
    body = h.sign_in(resource=API).json()
    assert body["access_token"] and body["refresh_token"]


def test_cookie_routes_exist_only_in_cookie_mode(tmp_path):
    h = Harness(tmp_path)
    assert h.post("/cookie/sign-in", {"client_id": "web"}).status_code == 404


@pytest.mark.parametrize("cookies,match", [
    ({"clients": ["nobody"]}, "isn't a public client"),
    ({"clients": ["billing"]}, "isn't a public client"),
    ({"clients": ["web"], "origins": ["https://app.example.com/path"]}, "must be an origin"),
    ({"clients": ["web"], "origins": ["app.example.com"]}, "must be an origin"),
    ({"clients": ["web"], "domain": "example.com"}, "unknown key"),
])
def test_bad_cookie_config(tmp_path, cookies, match):
    raw = base_config(generate_es256(), generate_es256())
    raw["cookies"] = cookies
    with pytest.raises(ConfigError, match=match):
        parse_config(raw, base_dir=tmp_path)


def test_cookie_mode_needs_https(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["issuer"] = "http://auth.example.com"
    raw["cookies"] = {"clients": ["web"]}
    with pytest.raises(ConfigError, match="https"):
        parse_config(raw, base_dir=tmp_path, dev=False)
    raw2 = copy.deepcopy(raw)
    raw2["issuer"] = "https://auth.example.com"
    assert parse_config(raw2, base_dir=tmp_path).cookies.origins == ("https://auth.example.com",)


# --- services ------------------------------------------------------------------------------------


@pytest.mark.parametrize("method,headers,refused", [
    ("GET", {}, False),
    ("HEAD", {}, False),
    ("post", {}, True),
    ("POST", {"sec-fetch-site": "same-origin"}, False),
    ("POST", {"sec-fetch-site": "none"}, True),
    ("DELETE", {"origin": "https://APP.example.com"}, False),
    ("PUT", {"origin": "https://other.example.com"}, True),
])
def test_check_csrf(method, headers, refused):
    if refused:
        with pytest.raises(CsrfRefused):
            check_csrf(method, headers, [APP_ORIGIN])
    else:
        check_csrf(method, headers, [APP_ORIGIN])


def test_token_from_cookie():
    assert token_from_cookie(f"a=1; {ACCESS_COOKIE}=tok.en.x; b=2") == "tok.en.x"
    assert token_from_cookie("a=1") is None and token_from_cookie(None) is None and token_from_cookie('x="') is None


def service(h):
    validator = h.validator(API)

    async def whoami(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            return JSONResponse({"error": "no token"}, status_code=401)
        try:
            token = validator.verify(auth[7:])
        except InvalidToken as exc:
            return JSONResponse({"error": exc.reason}, status_code=401)
        return JSONResponse({"sub": token.subject, "header": request.headers.get("authorization")[:12]})

    app = Starlette(routes=[Route("/api/me", whoami, methods=["GET", "POST"])])
    return TestClient(CookieBearer(app, origins=[APP_ORIGIN]), base_url="https://testserver")


def test_a_service_accepts_the_cookie_for_reads(h, browser):
    sign_in(h, browser)
    api = service(h)
    api.cookies.set(ACCESS_COOKIE, browser.cookies.get(ACCESS_COOKIE))
    r = api.get("/api/me")
    assert r.status_code == 200 and r.json()["sub"] == "alice"


def test_a_service_refuses_a_cross_site_write_with_the_cookie(h, browser):
    sign_in(h, browser)
    api = service(h)
    api.cookies.set(ACCESS_COOKIE, browser.cookies.get(ACCESS_COOKIE))
    assert api.post("/api/me").status_code == 403
    assert api.post("/api/me", headers={"Origin": "https://evil.example"}).status_code == 403
    assert api.post("/api/me", headers={"Origin": APP_ORIGIN}).json()["sub"] == "alice"
    assert api.post("/api/me", headers={"Sec-Fetch-Site": "same-origin"}).json()["sub"] == "alice"


def test_a_refusal_is_json_whatever_the_headers_hold(h, browser):
    sign_in(h, browser)
    api = service(h)
    api.cookies.set(ACCESS_COOKIE, browser.cookies.get(ACCESS_COOKIE))
    r = api.post("/api/me", headers={"Sec-Fetch-Site": 'cross-site"\\'})
    assert r.status_code == 403 and r.json()["error"] == "invalid_request"


def test_an_authorization_header_wins_over_the_cookie(h, browser):
    sign_in(h, browser)
    api = service(h)
    api.cookies.set(ACCESS_COOKIE, "not-a-token")
    token = h.sign_in(resource=API).json()["access_token"]
    r = api.post("/api/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, "a bearer header isn't ambient, so it needs no CSRF check"


def test_no_cookie_passes_through(h):
    assert service(h).get("/api/me").status_code == 401


def test_cookie_bearer_needs_origins():
    with pytest.raises(ValueError, match="origin"):
        CookieBearer(lambda s, r, w: None, origins=[])


# --- more of the issuer's endpoints ------------------------------------------------------------


def test_cookie_endpoints_are_rate_limited(tmp_path):
    h = Harness(tmp_path, overrides={"cookies": {"clients": ["web"]},
                                     "rate_limits": {"per_ip": {"per_minute": 1, "burst": 1}}})
    browser = TestClient(create_app(h.issuer), base_url="https://testserver")
    assert sign_in(h, browser).status_code == 200
    r = sign_in(h, browser)
    assert r.status_code == 429 and r.json()["error"] == "temporarily_unavailable"
    assert int(r.headers["retry-after"]) >= 1 and ACCESS_COOKIE not in set_cookies(r)


def test_sign_out_without_cookies_still_clears_them(h, browser):
    r = post(browser, "/cookie/sign-out", {"client_id": "web"})
    assert r.status_code == 200 and r.content == b""
    cookies = set_cookies(r)
    assert "max-age=0" in cookies[ACCESS_COOKIE].lower() and "max-age=0" in cookies[REFRESH_COOKIE].lower()
    assert h.events("session_revoked") == []


def test_sign_out_needs_a_cookie_client(h, browser):
    r = post(browser, "/cookie/sign-out", {"client_id": "spa"})
    assert r.status_code == 400 and r.json()["error"] == "unauthorized_client"


# --- services, more ------------------------------------------------------------------------------


def test_a_cookie_header_that_doesnt_parse_gives_no_token():
    """Fail closed: a header the cookie parser refuses yields no token, never a guess."""
    assert token_from_cookie(f"odd@name=1; {ACCESS_COOKIE}=tok.en.x") is None


def test_a_websocket_never_gets_the_cookie_as_a_bearer_token():
    """Only http requests are bearer-ised: a cross-site WebSocket handshake
    carries the cookie, and gets no Authorization header from it."""
    from starlette.routing import WebSocketRoute

    async def ws(websocket):
        await websocket.accept()
        await websocket.send_json({"authorization": websocket.headers.get("authorization")})
        await websocket.close()

    app = Starlette(routes=[WebSocketRoute("/ws", ws)])
    client = TestClient(CookieBearer(app, origins=[APP_ORIGIN]), base_url="https://testserver")
    with client.websocket_connect("/ws", headers={"cookie": f"{ACCESS_COOKIE}=tok.en.x",
                                                  "origin": "https://evil.example"}) as socket:
        assert socket.receive_json() == {"authorization": None}
