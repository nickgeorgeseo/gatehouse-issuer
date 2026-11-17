"""The HTTP surface: a Starlette app over one :class:`Issuer`.

=========================================== =============================
``GET  /.well-known/oauth-authorization-server`` metadata (RFC 8414)
``GET  /.well-known/openid-configuration``    the same document
``GET  /.well-known/jwks.json``               public keys
``POST /token``                               the grants
``POST /revoke``                              RFC 7009
``POST /introspect``                          RFC 7662, for strict-mode validators
``GET  /healthz``                             liveness and readiness
``GET  /authorize`` and its sign-in steps     with ``upstream.login`` set
``POST /cookie/sign-in|refresh|sign-out``     with ``cookies.clients`` set
``/admin/...``                                with ``<issuer>/admin`` in ``audiences``
=========================================== =============================

Request bodies are form-encoded, capped at 64 KB, and every parameter may
appear once (RFC 6749 §3.2). Parameters in the query string are refused,
so a token never sits in a URL that a proxy or access log keeps. Token
responses carry ``Cache-Control: no-store``.
"""

from __future__ import annotations

import sys
import urllib.parse
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from .client_auth import AssertionRejected
from .errors import OAuthError, invalid_request
from .grants import TokenRequest
from .issuer import Issuer
from .ratelimit import RateLimiter, client_ip

__all__ = ["create_app"]

MAX_BODY = 64 * 1024
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
_SECURITY = {"X-Content-Type-Options": "nosniff"}


def _json(body: Any, status: int = 200, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={**_SECURITY, **(headers or {})})


def _error(exc: OAuthError) -> JSONResponse:
    return _json(exc.body(), exc.status, {**_NO_STORE, **exc.headers})


async def _read_form(request: Request) -> TokenRequest:
    if request.url.query:
        raise invalid_request("send parameters in the form body, never in the URL")
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise invalid_request("the body must be application/x-www-form-urlencoded")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > MAX_BODY:
            raise OAuthError("invalid_request", "request body too large", status=413)
    try:
        pairs = urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=bool(body))
    except (UnicodeDecodeError, ValueError):
        raise invalid_request("the form body doesn't parse") from None
    params: dict[str, str] = {}
    resources: list[str] = []
    for name, value in pairs:
        if name == "resource":
            resources.append(value)
            continue
        if name in params:
            raise invalid_request(f"{name[:40]} appears more than once")
        params[name] = value
    return TokenRequest(params=params, resources=tuple(r for r in resources if r))


def create_app(issuer: Issuer) -> Starlette:
    limits = issuer.config.rate_limits
    per_ip = RateLimiter(limits.per_ip)
    per_client = RateLimiter(limits.per_client)
    proxies = issuer.config.trusted_proxies

    def limited(request: Request, form: TokenRequest) -> OAuthError | None:
        ip = client_ip(request.client.host if request.client else None, request.headers.get("x-forwarded-for"), proxies)
        wait = per_ip.allow("ip:" + ip)
        if wait is None:
            claimed = form.get("client_id")
            for name in ("client_assertion", "actor_token"):
                if claimed is None and form.get(name):
                    try:
                        claimed = issuer.authenticator.claimed_client(form.params[name])
                    except AssertionRejected:
                        pass
            if claimed:
                wait = per_client.allow("client:" + claimed[:128])
        if wait is None:
            return None
        return OAuthError(
            "temporarily_unavailable", "too many requests; retry later", status=429,
            headers={"Retry-After": str(max(1, int(wait + 0.999)))},
        )

    async def run(request: Request, endpoint: str) -> Response:
        try:
            form = await _read_form(request)
            refusal = limited(request, form)
            if refusal is not None:
                return _error(refusal)
            if endpoint == "token":
                return _json(await issuer.token(form), headers=_NO_STORE)
            if endpoint == "introspect":
                return _json(await issuer.introspect(form), headers=_NO_STORE)
            await issuer.revoke(form)
            return Response(status_code=200, headers={**_NO_STORE, **_SECURITY})
        except OAuthError as exc:
            return _error(exc)
        except Exception as exc:  # noqa: BLE001 - never a stack trace, never a token, in a response
            sys.stderr.write(f"gatehouse-issuer: /{endpoint} failed: {type(exc).__name__}\n")
            return _error(OAuthError("server_error", "internal error", status=500))

    async def token(request: Request) -> Response:
        return await run(request, "token")

    async def revoke(request: Request) -> Response:
        return await run(request, "revoke")

    async def introspect(request: Request) -> Response:
        return await run(request, "introspect")

    async def metadata(request: Request) -> Response:
        return _json(issuer.metadata(), headers={"Cache-Control": "public, max-age=300"})

    async def jwks(request: Request) -> Response:
        return _json(
            issuer.jwks(), headers={"Cache-Control": f"public, max-age={issuer.config.jwks_cache_seconds}"}
        )

    async def healthz(request: Request) -> Response:
        ok, checks = issuer.health()
        return _json({"status": "ok" if ok else "unavailable", "checks": checks}, 200 if ok else 503,
                     {"Cache-Control": "no-store"})

    def limit_ip(request: Request) -> Response | None:
        ip = client_ip(request.client.host if request.client else None, request.headers.get("x-forwarded-for"), proxies)
        wait = per_ip.allow("ip:" + ip)
        if wait is None:
            return None
        from .authorize import pages

        response = pages.error("Too many requests. Wait a moment and try again.", status=429)
        response.headers["Retry-After"] = str(max(1, int(wait + 0.999)))
        return response

    routes = [
        Route("/.well-known/oauth-authorization-server", metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", metadata, methods=["GET"]),
        Route("/.well-known/jwks.json", jwks, methods=["GET"]),
        Route("/token", token, methods=["POST"]),
        Route("/revoke", revoke, methods=["POST"]),
        Route("/introspect", introspect, methods=["POST"]),
        Route("/healthz", healthz, methods=["GET"]),
    ]
    if issuer.login is not None:
        from .authorize import AuthorizeEndpoint

        routes.extend(AuthorizeEndpoint(issuer, issuer.login, limit=limit_ip).routes())
    from .admin import admin_enabled

    if admin_enabled(issuer):
        from .admin import admin_routes

        routes.extend(admin_routes(issuer))
        if issuer.config.admin_ui:
            from .admin.ui import admin_ui_routes

            routes.extend(admin_ui_routes(issuer, limit=limit_ip))
    from .permsets import permission_set_routes

    routes.extend(permission_set_routes(issuer))
    if issuer.config.revocations.enabled:
        from .revocations import revocation_routes

        routes.extend(revocation_routes(issuer))
    if issuer.config.cookies.enabled:
        from .cookies import cookie_routes

        routes.extend(cookie_routes(issuer, read_form=_read_form, limited=limited, error=_error))
    app = Starlette(routes=routes)
    app.state.issuer = issuer
    return app
