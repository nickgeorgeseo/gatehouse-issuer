"""``/authorize``: the authorization code flow with PKCE, for MCP clients
and for your own front ends (decisions B14 to B16, B23, B24).

1. ``GET /authorize`` checks the client and its redirect URI first. Until
   both are known good, an error is a page and never a redirect (RFC 6749
   §4.1.2.1). Then it checks the rest (``response_type=code``, PKCE with
   S256, one ``resource`` the client may reach, the scopes), records the
   request for ten minutes, binds it to this browser with a ``__Host-``
   cookie, and sends the user to sign in (:mod:`.login`).
2. Back from the upstream, the issuer maps the user to a member (or, with
   ``new_members:``, makes one, decision B69) and runs the ``login``
   admission hooks.
3. A client that isn't first-party gets a consent page, unless the member
   consented to the same client, resource and scopes in the last
   ``authorize.consent_days``.
4. The browser goes back to the client with a code (single use, 60 s,
   stored hashed), ``state`` untouched, and ``iss`` (RFC 9207). Every error
   from here on goes back the same way.

The token endpoint side is :class:`~..grants.authorization_code.AuthorizationCodeGrant`.
"""

from __future__ import annotations

import json
import re
import secrets
import urllib.parse
from typing import TYPE_CHECKING, Any, Callable, Mapping

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ...csrf import CsrfRefused, check_csrf
from ..access_requests import profile
from ..clients.redirects import is_loopback_redirect, redirect_matches
from ..errors import OAuthError
from ..joining import sign_in_member
from ..store import PendingAuthorization, hash_secret
from ..upstream import UpstreamIdentity
from . import pages
from .login import DevLogin, HandoffLogin, LoginDelegate, LoginFailed, OidcLogin, pkce_challenge

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = [
    "AuthorizeEndpoint",
    "BINDING_COOKIE",
    "DevLogin",
    "HandoffLogin",
    "LoginDelegate",
    "LoginFailed",
    "OidcLogin",
    "pkce_challenge",
]

BINDING_COOKIE = "__Host-gi_authz"
PENDING_SECONDS = 600
CODE_SECONDS = 60
MAX_FORM = 16 * 1024
_PKCE = re.compile(r"[A-Za-z0-9._~-]{43,128}")
_BINDING = re.compile(r"[A-Za-z0-9_-]{43}")


class AuthorizeEndpoint:
    def __init__(
        self, issuer: Issuer, login: LoginDelegate, *, limit: Callable[[Request], Response | None] | None = None
    ) -> None:
        self.issuer = issuer
        self.login = login
        self.store = issuer.authorizations
        self._limit = limit
        parts = urllib.parse.urlsplit(issuer.config.issuer)
        self.origin = f"{parts.scheme}://{parts.netloc}".lower()

    def url(self, path: str) -> str:
        return self.issuer.config.issuer.rstrip("/") + path

    def routes(self) -> list[Route]:
        return [
            Route("/authorize", self.authorize, methods=["GET"]),
            Route("/authorize/consent", self.consent, methods=["POST"]),
            *self.login.routes(self),
        ]

    # --- reading requests -------------------------------------------------------------------

    def query(self, request: Request, *, repeatable: tuple[str, ...] = ()) -> tuple[dict[str, Any], Response | None]:
        if self._limit is not None and (refusal := self._limit(request)) is not None:
            return {}, refusal
        raw = request.url.query
        if len(raw) > 8192:
            return {}, pages.error("The request is too long.")
        params: dict[str, Any] = {}
        for name, value in urllib.parse.parse_qsl(raw, keep_blank_values=True):
            if name in repeatable:
                params.setdefault(name, []).append(value)
            elif name in params:
                return {}, pages.error(f"The parameter {name[:40]} appears more than once.")
            else:
                params[name] = value
        return params, None

    def same_origin(self, request: Request) -> bool:
        """The issuer's own forms are posted from its own pages (B18's rule)."""
        try:
            check_csrf("POST", request.headers, [self.origin])
        except CsrfRefused:
            return False
        return True

    async def form(self, request: Request, *, same_origin: bool = True) -> tuple[dict[str, str], Response | None]:
        if self._limit is not None and (refusal := self._limit(request)) is not None:
            return {}, refusal
        if same_origin and not self.same_origin(request):
            return {}, pages.error("This form must be sent from the issuer's own page.", status=403)
        content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            return {}, pages.error("Unexpected form encoding.")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_FORM:
                return {}, pages.error("The form is too large.", status=413)
        try:
            pairs = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            return {}, pages.error("The form doesn't parse.")
        form: dict[str, str] = {}
        for name, value in pairs:
            if name in form:
                return {}, pages.error(f"The field {name[:40]} appears more than once.")
            form[name] = value
        return form, None

    def _binding(self, request: Request) -> str | None:
        value = request.cookies.get(BINDING_COOKIE)
        return value if value and _BINDING.fullmatch(value) else None

    async def bound_pending(self, request: Request, handle: str, *, signed_in: bool = False) -> PendingAuthorization | Response:
        """The pending request ``handle``, if it's live and was started in this browser."""
        pending = await self.issuer.db(self.store.pending, handle)
        if pending is None or not pending.live(self.issuer.now()):
            return pages.error(pages.EXPIRED)
        binding = self._binding(request)
        if binding is None or not secrets.compare_digest(hash_secret(binding), pending.binding_hash):
            return pages.error("This sign-in was started in another browser. Start again from your app.", status=403)
        if signed_in != (pending.identity is not None):
            return pages.error("This sign-in step is out of order. Start again from your app.")
        return pending

    # --- going back to the client ------------------------------------------------------------

    def _back(self, request: Mapping[str, Any], **params: str) -> Response:
        query = {**params, **({"state": request["state"]} if request.get("state") is not None else {}),
                 "iss": self.issuer.config.issuer}
        uri = request["redirect_uri"]
        return pages.redirect(uri + ("&" if "?" in uri else "?") + urllib.parse.urlencode(query), status=303)

    def _refuse(self, request: Mapping[str, Any], error: str, description: str, *, record: bool = True,
                audit_reason: str | None = None, **audit: Any) -> Response:
        if record:
            self.issuer.record("authorize_refused", outcome="refused", reason=f"{error}: {audit_reason or description}",
                               client_id=request.get("client_id"), aud=request.get("resource"), **audit)
        return self._back(request, error=error, error_description=description)

    async def fail(self, pending: PendingAuthorization, error: str, description: str, *, record: bool = True,
                   audit_reason: str | None = None, **audit: Any) -> Response:
        await self.issuer.db(self.store.finish_pending, pending.handle, now=self.issuer.now())
        return self._refuse(pending.request, error, description, record=record, audit_reason=audit_reason, **audit)

    # --- the endpoints -------------------------------------------------------------------------

    async def authorize(self, request: Request) -> Response:
        params, problem = self.query(request, repeatable=("resource",))
        if problem is not None:
            return problem
        client_id, redirect_uri = params.get("client_id"), params.get("redirect_uri")
        if not client_id:
            return pages.error("The app didn't say who it is (no client_id).")
        try:
            client = await self.issuer.resolve_client(client_id)
        except OAuthError as exc:
            self.issuer.record("authorize_refused", outcome="refused", reason=exc.audit_reason, client_id=client_id[:256])
            return pages.error(f"This app can't sign in here: {exc.description}")
        if client is None or not client.redirect_uris:
            self.issuer.record("authorize_refused", outcome="refused", reason="unknown client", client_id=client_id[:256])
            return pages.error("This app isn't registered to sign in here.")
        if not redirect_uri:
            return pages.error("The app didn't say where to return (no redirect_uri).")
        if not redirect_matches(client.redirect_uris, redirect_uri):
            self.issuer.record("authorize_refused", outcome="refused", reason="redirect_uri not registered",
                               client_id=client.id)
            return pages.error("The app asked to return somewhere it hasn't registered.")
        state = params.get("state")
        if state is not None and len(state) > 1024:
            return pages.error("The app's state parameter is too long.")
        back = {"client_id": client.id, "redirect_uri": redirect_uri, "state": state}

        # From here on, errors go back to the client.
        if params.get("response_type") != "code":
            return self._refuse(back, "unsupported_response_type", "only response_type=code is supported")
        if params.get("response_mode") not in (None, "query"):
            return self._refuse(back, "invalid_request", "only response_mode=query is supported")
        if "request" in params or "request_uri" in params:
            return self._refuse(back, "invalid_request", "request objects aren't supported")
        challenge = params.get("code_challenge")
        if not challenge or params.get("code_challenge_method") != "S256":
            return self._refuse(back, "invalid_request", "PKCE is required: code_challenge with code_challenge_method=S256")
        if not _PKCE.fullmatch(challenge):
            return self._refuse(back, "invalid_request", "code_challenge isn't a valid S256 challenge")
        if params.get("prompt") == "none":
            return self._refuse(back, "login_required", "this issuer can't sign in without showing a page")
        resources = params.get("resource") or []
        if len(resources) != 1 or not resources[0]:
            return self._refuse(back, "invalid_target", "ask for exactly one resource: the URL of the server the token is for")
        resource = resources[0]
        if resource not in self.issuer.directory.audiences or resource not in client.audiences:
            return self._refuse(back, "invalid_target", "this app may not get tokens for that resource")
        try:
            scope = self.issuer.authorization_scope(client, params.get("scope"))
        except OAuthError as exc:
            return self._refuse(back, exc.error, exc.description)

        now = self.issuer.now()
        upstream, upstream_state = self.login.prepare()
        binding = self._binding(request) or secrets.token_urlsafe(32)
        handle = await self.issuer.db(
            self.store.create_pending, binding=binding, state=upstream_state, upstream=upstream, now=now,
            expires_at=now + PENDING_SECONDS,
            request={**back, "code_challenge": challenge, "resource": resource, "scope": scope},
        )
        pending = await self.issuer.db(self.store.pending, handle)
        assert pending is not None
        response = await self.login.start(self, pending, upstream_state, request)
        response.set_cookie(BINDING_COOKIE, binding, max_age=PENDING_SECONDS, path="/", secure=True, httponly=True,
                            samesite="lax")
        return response

    def identity_record(self, identity: UpstreamIdentity) -> dict[str, Any]:
        """What the pending request keeps of the sign-in: the upstream
        ``iss`` and ``sub``, and the claims hooks may read (B5). With
        ``access_requests: true``, also the email and name an access request
        would keep (B58), apart from what sessions and codes get."""
        stored = {"iss": identity.issuer, "sub": identity.subject}
        for name in self.issuer.config.upstream.session_claims:
            if name in identity.claims:
                stored[name] = identity.claims[name]
        record: dict[str, Any] = {"upstream": json.loads(json.dumps(stored, default=str))}
        if self.issuer.access_requests is not None:
            record["profile"] = profile(identity.claims)
        settings = self.issuer.directory.new_members
        if settings is not None:
            # What deciding a join reads (B69, B72), kept until the sign-in ends.
            join = {name: identity.claims[name] for name in settings.claims if name in identity.claims}
            record["join"] = json.loads(json.dumps(join, default=str))
        return record

    async def signed_in(self, pending: PendingAuthorization, identity: UpstreamIdentity, request: Request) -> Response:
        if not await self.issuer.db(self.store.attach_identity, pending.handle, self.identity_record(identity),
                                    now=self.issuer.now()):
            return pages.error(pages.EXPIRED)
        fresh = await self.issuer.db(self.store.pending, pending.handle)
        assert fresh is not None
        return await self.after_sign_in(fresh, request)

    async def after_sign_in(self, pending: PendingAuthorization, request: Request) -> Response:
        assert pending.identity is not None
        upstream = pending.identity["upstream"]
        try:
            member = await sign_in_member(self.issuer, upstream["sub"], claims=pending.identity.get("join", {}),
                                          hook_claims=upstream, grant="authorization_code",
                                          client_id=pending.request["client_id"], upstream_issuer=upstream.get("iss", ""),
                                          profile=pending.identity.get("profile"))
        except OAuthError as exc:
            return await self.fail(pending, "access_denied", exc.description, audit_reason=exc.audit_reason,
                                   **exc.audit_fields)
        client = await self.still_registered(pending, member.id)
        if isinstance(client, Response):
            return client
        req = pending.request
        if client.first_party or await self.issuer.db(
            self.store.consented, member_id=member.id, client_id=client.id, resource=req["resource"],
            scope=req["scope"], now=self.issuer.now(),
        ):
            return await self._issue(pending, member.id)
        perms, _ = self.issuer.authorization_grant(client, member, req["scope"])
        return pages.consent(
            action=self.url("/authorize/consent"), handle=pending.handle, client_name=client.display_name,
            client_host=getattr(client, "host", None), redirect_uri=req["redirect_uri"],
            loopback_only=all(is_loopback_redirect(u) for u in client.redirect_uris), member_id=member.id,
            resource=req["resource"], scopes=req["scope"].split(), perms=perms.to_claim(),
        )

    async def still_registered(self, pending: PendingAuthorization, member_id: str | None) -> Any:
        """The client, if it and the request's ``redirect_uri`` are still
        registered; else the request ends with a page on the issuer. A
        redirect URI that's no longer registered isn't known good, so nothing
        is sent to it, not even an error (RFC 6749 §4.1.2.1)."""
        req = pending.request
        try:
            client = await self.issuer.resolve_client(req["client_id"])
        except OAuthError as exc:
            client, reason = None, exc.audit_reason
        else:
            reason = "unknown client"
        if client is not None and redirect_matches(client.redirect_uris, req["redirect_uri"]):
            return client
        if client is not None:
            reason = "redirect_uri not registered"
        await self.issuer.db(self.store.finish_pending, pending.handle, now=self.issuer.now())
        self.issuer.record("authorize_refused", outcome="refused", reason=f"access_denied: {reason}",
                           client_id=req["client_id"], aud=req.get("resource"), sub=member_id)
        return pages.error("This app is no longer registered to sign in here.")

    async def consent(self, request: Request) -> Response:
        form, problem = await self.form(request)
        if problem is not None:
            return problem
        pending = await self.bound_pending(request, form.get("request", ""), signed_in=True)
        if isinstance(pending, Response):
            return pending
        assert pending.identity is not None
        member = self.issuer.directory.member_by_upstream(pending.identity["upstream"]["sub"])
        client = await self.still_registered(pending, member.id if member is not None else None)
        if isinstance(client, Response):
            return client
        if member is None:
            return await self.fail(pending, "access_denied", "this user isn't a member")
        req = pending.request
        audit = {"sub": member.id, "client_id": req["client_id"], "aud": req["resource"], "scope": req["scope"]}
        decision = form.get("decision")
        if decision != "allow":
            self.issuer.record("consent_denied", outcome="refused", reason="the user denied access", **audit)
            return await self.fail(pending, "access_denied", "the user denied access", record=False)
        days = self.issuer.directory.authorize.consent_days
        now = self.issuer.now()
        if days:
            await self.issuer.db(self.store.remember_consent, member_id=member.id, client_id=req["client_id"],
                                 resource=req["resource"], scope=req["scope"], now=now, expires_at=now + days * 86400)
        self.issuer.record("consent_granted", outcome="ok",
                           reason=f"remembered for {days} days" if days else "asked every time", **audit)
        return await self._issue(pending, member.id)

    async def _issue(self, pending: PendingAuthorization, member_id: str) -> Response:
        now = self.issuer.now()
        if not await self.issuer.db(self.store.finish_pending, pending.handle, now=now):
            return pages.error(pages.EXPIRED)
        req = pending.request
        assert pending.identity is not None
        grant = {
            "client_id": req["client_id"], "redirect_uri": req["redirect_uri"], "code_challenge": req["code_challenge"],
            "resource": req["resource"], "scope": req["scope"], "member_id": member_id,
            "upstream_claims": pending.identity["upstream"],
        }
        code = await self.issuer.db(self.store.issue_code, grant, now=now, expires_at=now + CODE_SECONDS)
        self.issuer.record("code_issued", outcome="ok", sub=member_id, client_id=req["client_id"], aud=req["resource"],
                           scope=req["scope"])
        return self._back(req, code=code)


def login_for(issuer: Issuer) -> LoginDelegate | None:
    """The sign-in the config asks for, or ``None`` when ``/authorize`` is off."""
    from ..upstream.dev import DevUpstream

    settings = issuer.config.upstream
    login = settings.login
    if login is None:
        return None
    if login.kind == "dev":
        if not isinstance(issuer.upstream, DevUpstream):
            raise RuntimeError("the dev sign-in form needs the dev upstream")
        return DevLogin(issuer.upstream)
    if login.kind == "handoff":
        assert login.handoff_url is not None
        return HandoffLogin(login.handoff_url, issuer.upstream)
    from ..upstream.oidc import OidcUpstream

    assert settings.issuer is not None and login.client_id is not None
    verifier = issuer.upstream if (login.client_id == settings.client_id and isinstance(issuer.upstream, OidcUpstream)) \
        else OidcUpstream(settings.issuer, login.client_id, algorithms=settings.algorithms,
                          leeway=issuer.config.tokens.leeway_seconds)
    return OidcLogin(
        issuer_url=issuer.config.issuer, upstream_issuer=settings.issuer, client_id=login.client_id,
        scopes=login.scopes, verifier=verifier, private_key_file=login.private_key_file,
        client_secret_file=login.client_secret_file,
    )
