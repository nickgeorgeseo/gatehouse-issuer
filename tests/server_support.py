"""Shared setup for the issuer server tests: a fake upstream IdP, client and
agent keys, and an issuer app behind Starlette's test client."""

from __future__ import annotations

import copy
import json
import os
import secrets
import time
import urllib.parse
from pathlib import Path
from typing import Any

import yaml
from starlette.testclient import TestClient

from gatehouse_issuer import TokenValidator
from gatehouse_issuer.client import make_client_assertion
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import KeyRing, b64url, es256_sign, generate_es256, jwk_thumbprint, public_jwk, sign_jwt
from gatehouse_issuer.keys.localfile import LocalFileKeyBackend
from gatehouse_issuer.server import build_issuer, create_app, load_config
from gatehouse_issuer.server.audit import CallableSink
from gatehouse_issuer.server.upstream.oidc import OidcUpstream

ISSUER = "http://localhost:9100"
TOKEN = ISSUER + "/token"
AGENT_AUD = "https://agent.example.com"
MCP = "https://mcp.example.com"
API = "https://api.example.com"
IDP = "https://idp.example.com"
IDP_CLIENT = "web-idp"

#: Set to a DSN (password in PGPASSWORD) to run the server tests on Postgres.
POSTGRES = os.environ.get("GATEHOUSE_ISSUER_TEST_POSTGRES") or None

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"
JWT = "urn:ietf:params:oauth:token-type:jwt"
ASSERTION = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def jwk_for(key) -> dict[str, str]:
    return {**public_jwk(key), "kid": jwk_thumbprint(public_jwk(key)), "alg": "ES256", "use": "sig"}


class FakeIdP:
    """An upstream OIDC provider with its own signing key."""

    def __init__(self, tmp: Path):
        backend = LocalFileKeyBackend.initialise(tmp / "idp-keys.json", now=int(time.time()) - 60)
        self.ring = KeyRing(backend, retain_seconds=3600, publish_lead_seconds=0)

    @property
    def keys(self) -> StaticKeys:
        return StaticKeys(self.ring.jwks(int(time.time())), allowed_algs=("ES256",))

    def id_token(self, sub: str = "fb-alice", **claims: Any) -> str:
        now = int(time.time())
        payload = {"iss": IDP, "aud": IDP_CLIENT, "sub": sub, "iat": now, "exp": now + 3600, "auth_time": now}
        payload.update(claims)
        return sign_jwt({"typ": "JWT"}, payload, ring=self.ring, now=now)


def base_config(agent_key, service_key) -> dict[str, Any]:
    return {
        "issuer": ISSUER,
        "upstream": {"oidc": IDP, "client_id": IDP_CLIENT, "session_claims": ["agreement_version"]},
        "audiences": [AGENT_AUD, MCP, API],
        "clients": {
            "web": {"type": "public", "audiences": [AGENT_AUD, API], "scopes": ["orders:read", "orders:write"]},
            "billing": {"type": "service", "audiences": [API], "scopes": ["invoices:read"], "groups": ["billing"],
                        "org": "acme", "jwk": jwk_for(service_key)},
        },
        "agents": {
            "support-bot": {
                "audience": AGENT_AUD,
                "resources": [MCP],
                "ceiling": ["order.own.read", "order.own.cancel", "order.own.note"],
                "scopes": ["orders:read"],
                "jwk": jwk_for(agent_key),
            }
        },
        "groups": {"buyers": ["buyer-basic"], "billing": ["invoice-reader"], "admins": ["everything"]},
        "permission_sets": {
            "buyer-basic": ["order.own.read", "-order.own.read.cost", "order.own.cancel", "order.own.note",
                            "invoice.own.read"],
            "invoice-reader": ["invoice.org.read"],
            "everything": ["*"],
        },
        "members": [
            {"id": "alice", "sub_from_upstream": "fb-alice", "groups": ["buyers"], "org": "acme",
             "metadata": {"tier": "gold"}},
            {"id": "dana", "sub_from_upstream": "fb-dana", "groups": ["buyers"], "org": "acme"},
            {"id": "root", "sub_from_upstream": "fb-root", "groups": ["admins"]},
        ],
        "rate_limits": {"per_ip": {"per_minute": 6000, "burst": 1000}, "per_client": {"per_minute": 6000, "burst": 1000}},
    }


class Harness:
    def __init__(self, tmp: Path, *, overrides: dict | None = None, hooks=None, dev: bool = False, clock=None):
        self.tmp = tmp
        self.idp = FakeIdP(tmp)
        self.agent_key = generate_es256()
        self.service_key = generate_es256()
        self.raw = base_config(self.agent_key, self.service_key)
        for key, value in (overrides or {}).items():
            self.raw[key] = value
        if POSTGRES and "store" not in self.raw:
            # The whole server suite runs on Postgres too: one fresh schema per harness.
            self.raw["store"] = {"postgres": POSTGRES, "schema": "t_" + secrets.token_hex(8)}
        self.config_path = tmp / "issuer.yaml"
        self.write_config(self.raw)
        self.config = load_config(self.config_path, dev=dev)
        LocalFileKeyBackend.initialise(self.config.keys_file, now=int(time.time()) - 60)
        self.audit: list[dict[str, Any]] = []
        kwargs = {"clock": clock} if clock else {}
        self.issuer = build_issuer(
            self.config, audit=CallableSink(self.audit.append), hooks=hooks,
            upstream=OidcUpstream(IDP, IDP_CLIENT, keys=self.idp.keys), **kwargs,
        )
        self.issuer._source._check_interval = 0
        self.http = TestClient(create_app(self.issuer))

    def write_config(self, raw: dict) -> None:
        self.config_path.write_text(yaml.safe_dump(raw))

    def edit_config(self, change) -> None:
        raw = copy.deepcopy(self.raw)
        change(raw)
        self.raw = raw
        # Make sure the file's mtime moves on fast filesystems.
        time.sleep(0.01)
        self.write_config(raw)

    # --- requests ---------------------------------------------------------------

    def post(self, path: str, form: dict | list, **kwargs):
        pairs = list(form.items()) if isinstance(form, dict) else list(form)
        return self.http.post(
            path, content=urllib.parse.urlencode(pairs),
            headers={"Content-Type": "application/x-www-form-urlencoded"}, **kwargs,
        )

    def sign_in(self, sub: str = "fb-alice", resource: str = AGENT_AUD, **extra):
        form = {"grant_type": EXCHANGE, "subject_token": self.idp.id_token(sub, **extra.pop("claims", {})),
                "subject_token_type": ID_TOKEN, "client_id": "web", "resource": resource}
        form.update(extra)
        return self.post("/token", form)

    def assertion(self, client_id: str = "support-bot", key=None, **overrides) -> str:
        key = key or (self.agent_key if client_id == "support-bot" else self.service_key)
        if not overrides:
            return make_client_assertion(key, client_id, TOKEN)
        now = int(time.time())
        payload = {"iss": client_id, "sub": client_id, "aud": TOKEN, "iat": now, "exp": now + 60,
                   "jti": secrets.token_urlsafe(8)}
        payload.update(overrides)
        payload = {k: v for k, v in payload.items() if v is not ...}
        header = {"alg": "ES256", "typ": "JWT", "kid": jwk_thumbprint(public_jwk(key))}
        signing_input = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(payload).encode())
        return signing_input + "." + b64url(es256_sign(key, signing_input.encode()))

    def agent_exchange(self, subject_token: str, resource: str = MCP, actor_token: str | None = None, **extra):
        form = {"grant_type": EXCHANGE, "subject_token": subject_token, "subject_token_type": ACCESS,
                "actor_token": actor_token or self.assertion(), "actor_token_type": JWT, "resource": resource}
        form.update(extra)
        return self.post("/token", form)

    def refresh(self, refresh_token: str, client_id: str = "web", **extra):
        return self.post("/token", {"grant_type": "refresh_token", "refresh_token": refresh_token,
                                    "client_id": client_id, **extra})

    def published_keys(self) -> StaticKeys:
        """The keys the issuer publishes, as a validator would fetch them."""
        return StaticKeys(self.http.get("/.well-known/jwks.json").json())

    def validator(self, audience: str, **kwargs) -> TokenValidator:
        return TokenValidator(ISSUER, audience, keys=self.published_keys(), **kwargs)

    def events(self, name: str) -> list[dict[str, Any]]:
        return [e for e in self.audit if e["event"] == name]
