"""How ``/authorize`` signs the user in at the upstream (decision B14).

Every way ends the same: an upstream ID token, checked as the phase 1
sign-in checks it, then the member mapping and the ``login`` hooks
(``AuthorizeEndpoint.signed_in``).

- :class:`DevLogin`: a form, with ``--dev`` only. It mints through the fake
  upstream, so the ID-token check that runs is the real one.
- :class:`OidcLogin`: the issuer is the provider's OIDC client. It sends the
  browser to the provider's ``authorization_endpoint`` with PKCE (S256),
  ``state`` and ``nonce``, swaps the code at the provider's token endpoint
  (``private_key_jwt``, or a client secret), checks the ID token and its
  ``nonce``, and checks ``iss`` on the callback (RFC 9207).
- :class:`HandoffLogin`: a sign-in page the deployer hosts (Firebase, say).
  The issuer sends the browser there with the pending request's handle in
  the URL *fragment*, which never reaches a server log or a ``Referer``.
  The page posts the ID token back to ``/authorize/complete`` from its own
  origin. That post can't carry the binding cookie (it's cross-site), so
  the issuer answers it with a one-time proof, in the redirect to
  ``/authorize/continue``, which needs both the proof and the binding
  cookie. The browser that signed in and the browser that started must be
  the same one: a link to someone else's sign-in can't be finished by the
  person who sent it. The page has the issuer's URL built in and never
  takes it from the link (see ``examples/firebase_login``).
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping, Protocol, runtime_checkable

import jwt
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ...jwks import _fetch, check_fetch_url
from ..sessions import PendingAuthorization, hash_secret
from ..upstream import UpstreamRejected
from ..upstream.oidc import OidcUpstream
from . import pages

if TYPE_CHECKING:
    from . import AuthorizeEndpoint

__all__ = ["DevLogin", "HandoffLogin", "LoginDelegate", "LoginFailed", "OidcLogin", "pkce_challenge"]


class LoginFailed(Exception):
    """The upstream sign-in didn't produce a usable identity."""

    def __init__(self, reason: str, *, error: str = "access_denied") -> None:
        super().__init__(reason)
        self.reason = reason
        self.error = error


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


@runtime_checkable
class LoginDelegate(Protocol):
    kind: str

    def prepare(self) -> tuple[dict[str, Any], str | None]:
        """What to keep with the pending request, and the upstream ``state``
        to look it up by (or ``None``)."""

    async def start(self, flow: AuthorizeEndpoint, pending: PendingAuthorization, state: str | None,
                    request: Request) -> Response:
        """The response that sends the user off to sign in."""

    def routes(self, flow: AuthorizeEndpoint) -> list[Route]:
        """The endpoints the sign-in comes back to."""


# --- dev --------------------------------------------------------------------------------------


class DevLogin:
    kind = "dev"

    def __init__(self, upstream: Any) -> None:
        self.upstream = upstream  # a DevUpstream: it can mint

    def prepare(self) -> tuple[dict[str, Any], str | None]:
        return {}, None

    async def start(self, flow: AuthorizeEndpoint, pending: PendingAuthorization, state: str | None,
                    request: Request) -> Response:
        return pages.dev_login(flow.url("/authorize/dev"), pending.handle, redirect_uri=pending.request["redirect_uri"])

    def routes(self, flow: AuthorizeEndpoint) -> list[Route]:
        async def submit(request: Request) -> Response:
            form, problem = await flow.form(request)
            if problem is not None:
                return problem
            pending = await flow.bound_pending(request, form.get("request", ""))
            if isinstance(pending, Response):
                return pending
            subject = form.get("subject", "").strip()
            if not subject or len(subject) > 255:
                return pages.dev_login(flow.url("/authorize/dev"), pending.handle,
                                       redirect_uri=pending.request["redirect_uri"], problem="Type an upstream subject.")
            try:
                identity = await self.upstream.verify(self.upstream.mint(subject))
            except UpstreamRejected as exc:
                return await flow.fail(pending, "access_denied", f"the ID token was refused: {exc.reason}")
            return await flow.signed_in(pending, identity, request)

        return [Route("/authorize/dev", submit, methods=["POST"])]


# --- an OIDC provider ------------------------------------------------------------------------


Post = Callable[[str, Mapping[str, str], Mapping[str, str]], tuple[int, bytes]]


def _post(url: str, form: Mapping[str, str], headers: Mapping[str, str]) -> tuple[int, bytes]:
    data = urllib.parse.urlencode(form).encode("ascii")
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
        "User-Agent": "gatehouse-issuer", **headers,
    })
    from ...jwks import _OPENER

    try:
        with _OPENER.open(req, timeout=10) as response:
            return response.status, response.read(64 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024 + 1)


class OidcLogin:
    kind = "oidc"

    def __init__(
        self,
        *,
        issuer_url: str,
        upstream_issuer: str,
        client_id: str,
        scopes: tuple[str, ...],
        verifier: OidcUpstream,
        private_key_file: Path | None = None,
        client_secret_file: Path | None = None,
        fetch: Callable[[str, float, int], bytes] = _fetch,
        post: Post = _post,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if (private_key_file is None) == (client_secret_file is None):
            raise ValueError("OidcLogin needs exactly one of private_key_file or client_secret_file")
        self.callback = issuer_url.rstrip("/") + "/authorize/callback"
        self.upstream_issuer = upstream_issuer
        self.client_id = client_id
        self.scopes = scopes
        self.verifier = verifier
        self._key_file = private_key_file
        self._secret_file = client_secret_file
        self._fetch = fetch
        self._post = post
        self._clock = clock
        self._lock = threading.Lock()
        self._metadata: dict[str, Any] | None = None
        self._metadata_at = 0.0

    # The provider's metadata, refreshed hourly.
    def metadata(self) -> dict[str, Any]:
        with self._lock:
            now = self._clock()
            if self._metadata is not None and now - self._metadata_at < 3600:
                return self._metadata
            url = check_fetch_url(self.upstream_issuer.rstrip("/") + "/.well-known/openid-configuration")
            try:
                doc = json.loads(self._fetch(url, 5, 256 * 1024))
            except (OSError, ValueError) as exc:
                if self._metadata is not None:
                    return self._metadata
                raise LoginFailed(f"the identity provider's metadata couldn't be fetched ({type(exc).__name__})",
                                  error="temporarily_unavailable") from None
            if not isinstance(doc, dict) or doc.get("issuer") != self.upstream_issuer:
                raise LoginFailed("the identity provider's metadata names a different issuer", error="server_error")
            for name in ("authorization_endpoint", "token_endpoint"):
                if not isinstance(doc.get(name), str):
                    raise LoginFailed(f"the identity provider's metadata has no {name}", error="server_error")
                check_fetch_url(doc[name])
            if "S256" not in (doc.get("code_challenge_methods_supported") or []):
                # Without PKCE the provider's code could be swapped in; refuse rather than run unprotected.
                raise LoginFailed("the identity provider doesn't advertise PKCE with S256", error="server_error")
            self._metadata, self._metadata_at = doc, now
            return doc

    def prepare(self) -> tuple[dict[str, Any], str | None]:
        state = secrets.token_urlsafe(32)
        return {"nonce": secrets.token_urlsafe(24), "verifier": secrets.token_urlsafe(48)}, state

    async def start(self, flow: AuthorizeEndpoint, pending: PendingAuthorization, state: str | None,
                    request: Request) -> Response:
        try:
            meta = await flow.issuer.db(self.metadata)
        except LoginFailed as exc:
            return await flow.fail(pending, exc.error, exc.reason)
        assert state is not None
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": self.client_id, "redirect_uri": self.callback,
            "scope": " ".join(self.scopes), "state": state, "nonce": pending.upstream["nonce"],
            "code_challenge": pkce_challenge(pending.upstream["verifier"]), "code_challenge_method": "S256",
        })
        endpoint = meta["authorization_endpoint"]
        return pages.redirect(endpoint + ("&" if "?" in endpoint else "?") + query, status=302)

    def _client_auth(self, token_endpoint: str) -> tuple[dict[str, str], dict[str, str]]:
        """Form fields and headers that authenticate the issuer to the provider."""
        if self._secret_file is not None:
            secret = self._secret_file.read_text(encoding="utf-8").strip()
            basic = base64.b64encode(
                f"{urllib.parse.quote(self.client_id, safe='')}:{urllib.parse.quote(secret, safe='')}".encode()
            ).decode("ascii")
            return {}, {"Authorization": f"Basic {basic}"}
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        assert self._key_file is not None
        key = serialization.load_pem_private_key(self._key_file.read_bytes(), password=None)
        alg = "ES256" if isinstance(key, ec.EllipticCurvePrivateKey) else "RS256" if isinstance(
            key, rsa.RSAPrivateKey) else None
        if alg is None:
            raise LoginFailed("upstream.login.private_key_file must be an EC P-256 or RSA key", error="server_error")
        now = int(self._clock())
        assertion = jwt.encode(
            {"iss": self.client_id, "sub": self.client_id, "aud": token_endpoint, "iat": now, "exp": now + 60,
             "jti": secrets.token_urlsafe(16)},
            key, algorithm=alg,
        )
        return {"client_id": self.client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion}, {}

    def _redeem(self, code: str, verifier: str) -> str:
        meta = self.metadata()
        endpoint = meta["token_endpoint"]
        fields, headers = self._client_auth(endpoint)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.callback,
                "code_verifier": verifier, **fields}
        if "client_id" not in form and "Authorization" not in headers:
            form["client_id"] = self.client_id
        try:
            status, body = self._post(endpoint, form, headers)
        except OSError as exc:
            raise LoginFailed(f"the identity provider's token endpoint couldn't be reached ({type(exc).__name__})",
                              error="temporarily_unavailable") from None
        if len(body) > 64 * 1024:
            raise LoginFailed("the identity provider's token response is too large", error="server_error")
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        if status != 200 or not isinstance(doc, dict):
            error = doc.get("error") if isinstance(doc, dict) and isinstance(doc.get("error"), str) else str(status)
            raise LoginFailed(f"the identity provider refused the code ({error[:64]})")
        id_token = doc.get("id_token")
        if not isinstance(id_token, str):
            raise LoginFailed("the identity provider returned no ID token", error="server_error")
        return id_token

    def routes(self, flow: AuthorizeEndpoint) -> list[Route]:
        async def callback(request: Request) -> Response:
            params, problem = flow.query(request)
            if problem is not None:
                return problem
            pending = await flow.issuer.db(flow.store.pending_by_state, params.get("state", ""))
            if pending is None:
                return pages.error("This sign-in has expired or was already used. Start again from your app.")
            bound = await flow.bound_pending(request, pending.handle)
            if isinstance(bound, Response):
                return bound
            try:
                meta = await flow.issuer.db(self.metadata)
            except LoginFailed as exc:
                return await flow.fail(pending, exc.error, exc.reason)
            iss = params.get("iss")
            if iss is not None and iss != self.upstream_issuer:
                return await flow.fail(pending, "access_denied", "the sign-in came back from a different provider")
            if iss is None and meta.get("authorization_response_iss_parameter_supported") is True:
                return await flow.fail(pending, "access_denied", "the provider's response has no iss (RFC 9207)")
            if "error" in params:
                return await flow.fail(pending, "access_denied", "the sign-in at the identity provider didn't complete")
            code = params.get("code")
            if not code:
                return await flow.fail(pending, "access_denied", "the identity provider sent no code")
            try:
                id_token = await flow.issuer.db(self._redeem, code, pending.upstream["verifier"])
                identity = await self.verifier.verify(id_token)
            except LoginFailed as exc:
                return await flow.fail(pending, exc.error, exc.reason)
            except UpstreamRejected as exc:
                return await flow.fail(pending, "access_denied", f"the ID token was refused: {exc.reason}")
            nonce = identity.claims.get("nonce")
            if not isinstance(nonce, str) or not secrets.compare_digest(
                hash_secret(nonce), hash_secret(pending.upstream["nonce"])
            ):
                return await flow.fail(pending, "access_denied", "the ID token's nonce doesn't match this sign-in")
            return await flow.signed_in(pending, identity, request)

        return [Route("/authorize/callback", callback, methods=["GET"])]


# --- a page the deployer hosts ---------------------------------------------------------------


class HandoffLogin:
    kind = "handoff"

    def __init__(self, url: str, upstream: Any) -> None:
        self.url = url
        parts = urllib.parse.urlsplit(url)
        self.origin = f"{parts.scheme}://{parts.netloc}".lower()
        self.upstream = upstream

    def prepare(self) -> tuple[dict[str, Any], str | None]:
        return {}, None

    async def start(self, flow: AuthorizeEndpoint, pending: PendingAuthorization, state: str | None,
                    request: Request) -> Response:
        # Only the handle. Where the page posts the ID token is fixed in the
        # page itself: a URL passed in here could be swapped by whoever
        # crafts the link, and the page would hand the user's ID token over.
        base = self.url.split("#", 1)[0]
        fragment = urllib.parse.urlencode({"gatehouse_request": pending.handle})
        return pages.redirect(f"{base}#{fragment}", status=303)

    def routes(self, flow: AuthorizeEndpoint) -> list[Route]:
        async def complete(request: Request) -> Response:
            origin = (request.headers.get("origin") or "").lower()
            if origin != self.origin:
                return pages.error("This sign-in must come from the configured sign-in page.", status=403)
            form, problem = await flow.form(request, same_origin=False)
            if problem is not None:
                return problem
            pending = await flow.issuer.db(flow.store.pending, form.get("gatehouse_request", ""))
            now = flow.issuer.now()
            if pending is None or not pending.live(now) or pending.identity is not None:
                return pages.error("This sign-in has expired or was already used. Start again from your app.")
            try:
                identity = await self.upstream.verify(form.get("id_token", ""))
            except UpstreamRejected as exc:
                return await flow.fail(pending, "access_denied", f"the ID token was refused: {exc.reason}")
            # Only the browser this answer goes to learns the proof, and
            # /continue also needs the binding cookie of the browser that started.
            proof = secrets.token_urlsafe(32)
            record = {**flow.identity_record(identity), "proof_hash": hash_secret(proof)}
            if not await flow.issuer.db(flow.store.attach_identity, pending.handle, record, now=now):
                return pages.error("This sign-in has expired or was already used. Start again from your app.")
            return pages.redirect(flow.url("/authorize/continue") + "?" + urllib.parse.urlencode(
                {"request": pending.handle, "proof": proof}), status=303)

        async def resume(request: Request) -> Response:
            params, problem = flow.query(request)
            if problem is not None:
                return problem
            pending = await flow.bound_pending(request, params.get("request", ""), signed_in=True)
            if isinstance(pending, Response):
                return pending
            assert pending.identity is not None
            expected = pending.identity.get("proof_hash")
            proof = params.get("proof", "")
            if not isinstance(expected, str) or not proof or not secrets.compare_digest(hash_secret(proof), expected):
                await flow.issuer.db(flow.store.finish_pending, pending.handle, now=flow.issuer.now())
                flow.issuer.record("authorize_refused", outcome="refused",
                                   reason="the sign-in was finished in another browser",
                                   client_id=pending.request.get("client_id"))
                return pages.error("This sign-in was finished in another browser. Start again from your app.",
                                   status=403)
            return await flow.after_sign_in(pending, request)

        return [Route("/authorize/complete", complete, methods=["POST"]),
                Route("/authorize/continue", resume, methods=["GET"])]
