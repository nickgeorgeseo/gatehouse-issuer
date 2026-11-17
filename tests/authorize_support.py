"""Driving /authorize in tests: a browser (an https test client that keeps
the binding cookie), the hand-off sign-in page, consent, and the code swap."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import urllib.parse
from typing import Any

from starlette.testclient import TestClient

from gatehouse_issuer.server import create_app
from gatehouse_issuer.server.clients.cimd import Fetched, MetadataDocuments

from .server_support import API, IDP, IDP_CLIENT, ISSUER, MCP, Harness

HANDOFF = "https://app.example.com/issuer-login"
HANDOFF_ORIGIN = "https://app.example.com"
PARTNER_CB = "https://partner.example.com/cb"
SPA_CB = "https://app.example.com/cb"
CIMD_URL = "https://client.example.com/oauth/client.json"
CIMD_CB = "http://127.0.0.1/callback"


def authorize_overrides(**extra: Any) -> dict[str, Any]:
    raw = {
        "upstream": {"oidc": IDP, "client_id": IDP_CLIENT, "session_claims": ["agreement_version"],
                     "login": {"handoff": HANDOFF}},
        "scopes": {"orders:read": ["order.own.read"], "orders:write": ["order.own.note", "order.own.cancel"]},
        "clients": {
            "web": {"type": "public", "audiences": ["https://agent.example.com", API], "scopes": ["orders:read"]},
            "spa": {"type": "public", "audiences": [API, MCP], "scopes": ["orders:read"], "redirect_uris": [SPA_CB],
                    "first_party": True},
            "partner": {"type": "public", "name": "Partner Desk", "audiences": [MCP],
                        "scopes": ["orders:read", "orders:write"], "redirect_uris": [PARTNER_CB],
                        "ceiling": ["order.own.read", "order.own.note"], "tokens": {"refresh_idle_seconds": 7200}},
            "cli": {"type": "public", "audiences": [MCP], "scopes": ["orders:read"],
                    "redirect_uris": ["http://127.0.0.1/callback"]},
        },
        "client_metadata": {"audiences": [MCP]},
    }
    raw.update(extra)
    return raw


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def cimd_document(**overrides: Any) -> dict[str, Any]:
    doc = {"client_id": CIMD_URL, "client_name": "Example MCP Client", "redirect_uris": [CIMD_CB],
           "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
           "token_endpoint_auth_method": "none"}
    doc.update(overrides)
    return doc


class Flow:
    """One harness, one browser."""

    def __init__(self, h: Harness, documents: dict[str, dict] | None = None):
        self.h = h
        self.docs = dict(documents or {CIMD_URL: cimd_document()})
        self.fetches: list[str] = []

        def fetch(url: str) -> Fetched:
            self.fetches.append(url)
            from gatehouse_issuer.server.clients.cimd import DocumentRejected

            if url not in self.docs:
                raise DocumentRejected("fetching the client's metadata document returned HTTP 404")
            return Fetched(json.dumps(self.docs[url]).encode(), 300)

        h.issuer.documents = MetadataDocuments(fetch=fetch, clock=h.issuer._clock)
        self.app = create_app(h.issuer)
        self.browser = self.new_browser()

    def new_browser(self) -> TestClient:
        return TestClient(self.app, base_url="https://testserver", follow_redirects=False)

    # --- the browser's side -------------------------------------------------------

    def authorize(self, client_id="partner", redirect_uri=PARTNER_CB, scope="orders:read", resource=MCP,
                  challenge=None, state="st-123", browser=None, **extra):
        params = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
                  "code_challenge": challenge, "code_challenge_method": "S256", "state": state, "scope": scope,
                  "resource": resource, **extra}
        query = urllib.parse.urlencode([(k, v) for k, v in params.items() if v is not None], doseq=True)
        return (browser or self.browser).get("/authorize?" + query)

    @staticmethod
    def handle_from_handoff(response) -> str:
        assert response.status_code == 303, response.text
        location = response.headers["location"]
        assert location.startswith(HANDOFF + "#")
        fragment = urllib.parse.parse_qs(location.split("#", 1)[1])
        assert set(fragment) == {"gatehouse_request"}, "never where to post: the page has that built in"
        return fragment["gatehouse_request"][0]

    def complete(self, handle: str, sub="fb-alice", id_token=None, origin=HANDOFF_ORIGIN, browser=None, **claims):
        browser = browser or self.browser
        form = {"gatehouse_request": handle, "id_token": id_token or self.h.idp.id_token(sub, **claims)}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if origin:
            headers["Origin"] = origin
        return browser.post("/authorize/complete", content=urllib.parse.urlencode(form), headers=headers)

    def resume(self, response, browser=None):
        assert response.status_code == 303, response.text
        location = response.headers["location"]
        assert location.startswith(ISSUER + "/authorize/continue?")
        return (browser or self.browser).get(location[len(ISSUER):])

    def consent(self, handle: str, decision="allow", origin=ISSUER, browser=None, site=None):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if origin:
            headers["Origin"] = origin
        if site:
            headers["Sec-Fetch-Site"] = site
        return (browser or self.browser).post(
            "/authorize/consent", content=urllib.parse.urlencode({"request": handle, "decision": decision}),
            headers=headers,
        )

    def sign_in(self, client_id="partner", redirect_uri=PARTNER_CB, scope="orders:read", sub="fb-alice",
                decision="allow", **kwargs):
        """The whole browser side. Returns (redirect back to the client, verifier)."""
        verifier, challenge = pkce()
        handle = self.handle_from_handoff(self.authorize(client_id, redirect_uri, scope, challenge=challenge, **kwargs))
        page = self.resume(self.complete(handle, sub))
        if page.status_code == 200 and "Allow" in page.text:
            page = self.consent(handle, decision)
        return page, verifier

    # --- the client's side ---------------------------------------------------------

    @staticmethod
    def returned(response) -> dict[str, str]:
        assert response.status_code == 303, response.text
        location = response.headers["location"]
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
        return {"_to": location.split("?", 1)[0], **query}

    def redeem(self, code: str, verifier: str, client_id="partner", redirect_uri=PARTNER_CB, resource=MCP, **extra):
        form = {"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                "redirect_uri": redirect_uri, "client_id": client_id, "resource": resource, **extra}
        return self.h.post("/token", {k: v for k, v in form.items() if v is not None})

    def tokens(self, client_id="partner", redirect_uri=PARTNER_CB, scope="orders:read", resource=MCP, **kwargs):
        page, verifier = self.sign_in(client_id, redirect_uri, scope, resource=resource, **kwargs)
        back = self.returned(page)
        r = self.redeem(back["code"], verifier, client_id, redirect_uri, resource)
        assert r.status_code == 200, r.text
        return r.json()
