"""Calling the issuer from Python: sign-in, refresh, an agent's exchange,
``client_credentials`` and revocation. Standard library HTTP only.

An agent backend, acting for a user whose token it received::

    from gatehouse_issuer.client import TokenClient, load_private_key

    issuer = TokenClient("https://auth.example.com", client_id="support-bot",
                         private_key=load_private_key("support-bot.pem"))
    mcp_token = issuer.exchange_for_agent(user_token, resource="https://mcp.example.com")

The agent never forwards the user's token: it sends the exchanged one,
whose audience is the MCP server and whose ``act`` names the agent.
"""

from __future__ import annotations

import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives import serialization

from ._jose import ES256
from .keys import b64url, es256_sign, jwk_thumbprint, jws_signing_input, public_jwk

__all__ = [
    "IssuerError",
    "TokenClient",
    "TokenResponse",
    "load_private_key",
    "make_client_assertion",
]

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
JWT = "urn:ietf:params:oauth:token-type:jwt"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class IssuerError(Exception):
    """The issuer refused. ``error`` is the OAuth error code."""

    def __init__(self, status: int, error: str, description: str) -> None:
        super().__init__(f"{status} {error}: {description}")
        self.status = status
        self.error = error
        self.description = description


@dataclass(frozen=True)
class TokenResponse:
    access_token: str
    expires_in: int
    refresh_token: str | None = None
    scope: str | None = None
    authorization_details: list[dict[str, Any]] | None = None
    """The entries the token is pinned to, as granted (RFC 9396 §7)."""

    def __repr__(self) -> str:  # never print a token
        return f"TokenResponse(expires_in={self.expires_in}, scope={self.scope!r}, refresh_token={'…' if self.refresh_token else None})"


def _details_json(entries: Sequence[Mapping[str, Any]]) -> str:
    return json.dumps([dict(entry) for entry in entries])


def load_private_key(path: str | Path) -> Any:
    return serialization.load_pem_private_key(Path(path).expanduser().read_bytes(), password=None)


def make_client_assertion(private_key: Any, client_id: str, audience: str, *, ttl: int = 60) -> str:
    """A ``private_key_jwt`` assertion (RFC 7523), ES256, single-use."""
    now = int(time.time())
    header = {"alg": ES256, "typ": "JWT", "kid": jwk_thumbprint(public_jwk(private_key))}
    payload = {"iss": client_id, "sub": client_id, "aud": audience, "iat": now, "exp": now + ttl,
               "jti": secrets.token_urlsafe(16)}
    signing_input = jws_signing_input(header, payload)
    return signing_input + "." + b64url(es256_sign(private_key, signing_input.encode("ascii")))


class TokenClient:
    def __init__(self, issuer: str, *, client_id: str, private_key: Any = None, timeout: float = 10) -> None:
        self.issuer = issuer.rstrip("/")
        self.token_endpoint = self.issuer + "/token"
        self.client_id = client_id
        self.private_key = private_key
        self.timeout = timeout

    def _assertion(self) -> str:
        if self.private_key is None:
            raise ValueError("this call needs the client's private key")
        return make_client_assertion(self.private_key, self.client_id, self.token_endpoint)

    def _post(self, path: str, form: Sequence[tuple[str, str]]) -> dict[str, Any]:
        body = urllib.parse.urlencode(list(form)).encode()
        request = urllib.request.Request(
            self.issuer + path, data=body, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                detail = json.loads(exc.read() or b"{}")
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {}
            raise IssuerError(exc.code, detail.get("error", "error"), detail.get("error_description", "")) from None
        return json.loads(raw) if raw else {}

    @staticmethod
    def _response(body: Mapping[str, Any]) -> TokenResponse:
        return TokenResponse(body["access_token"], int(body["expires_in"]), body.get("refresh_token"), body.get("scope"),
                             body.get("authorization_details"))

    def sign_in(self, id_token: str, *, resource: str, scope: str | None = None) -> TokenResponse:
        """Exchange an upstream ID token for a token pair (public clients)."""
        form = [("grant_type", TOKEN_EXCHANGE), ("subject_token", id_token), ("subject_token_type", ID_TOKEN),
                ("client_id", self.client_id), ("resource", resource)]
        if scope:
            form.append(("scope", scope))
        return self._response(self._post("/token", form))

    def refresh(
        self,
        refresh_token: str,
        *,
        resource: str | None = None,
        authorization_details: Sequence[Mapping[str, Any]] | None = None,
    ) -> TokenResponse:
        """Rotate the refresh token for a new pair. With
        ``authorization_details``, the access token is pinned to the task the
        user picked, for the front end to hand an agent; the session isn't
        narrowed (decision B65). Keep the new refresh token either way."""
        form = [("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", self.client_id)]
        if resource:
            form.append(("resource", resource))
        if authorization_details is not None:
            # An empty list is sent too, for the issuer to refuse: dropping it
            # would turn "pin to nothing" into a token pinned to nothing at all.
            form.append(("authorization_details", _details_json(authorization_details)))
        return self._response(self._post("/token", form))

    def exchange_for_agent(
        self,
        subject_token: str,
        *,
        resource: str,
        authorization_details: Sequence[Mapping[str, Any]] | None = None,
        scope: str | None = None,
    ) -> TokenResponse:
        """An agent's exchange: the user's token for one scoped to ``resource``."""
        form = [("grant_type", TOKEN_EXCHANGE), ("subject_token", subject_token), ("subject_token_type", ACCESS_TOKEN),
                ("actor_token", self._assertion()), ("actor_token_type", JWT), ("resource", resource)]
        if authorization_details is not None:
            # An empty list is sent too, for the issuer to refuse: dropping it
            # would turn "pin to nothing" into a token pinned to nothing at all.
            form.append(("authorization_details", _details_json(authorization_details)))
        if scope:
            form.append(("scope", scope))
        return self._response(self._post("/token", form))

    def client_credentials(self, *, resource: str, scope: str | None = None) -> TokenResponse:
        form = [("grant_type", "client_credentials"), ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", self._assertion()), ("resource", resource)]
        if scope:
            form.append(("scope", scope))
        return self._response(self._post("/token", form))

    def revoke(self, token: str) -> None:
        form = [("token", token)]
        if self.private_key is None:
            form.append(("client_id", self.client_id))
        else:
            form += [("client_assertion_type", ASSERTION_TYPE), ("client_assertion", self._assertion())]
        self._post("/revoke", form)
