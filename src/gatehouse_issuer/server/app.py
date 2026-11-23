"""The HTTP surface: a Starlette app over one :class:`Issuer`.

============================================== ========================================
``GET  /.well-known/oauth-authorization-server`` metadata (RFC 8414)
``GET  /.well-known/openid-configuration``     the same document
``GET  /.well-known/jwks.json``                public keys
``POST /token``                                the grants
``POST /revoke``                               RFC 7009
``POST /introspect``                           RFC 7662, for strict-mode validators
``GET  /healthz``                              liveness and readiness
``GET  /permission-sets/<v>``                  a permission-set document (B37)
``GET  /authorize`` and its sign-in steps      with ``upstream.login`` set
``POST /cookie/sign-in|refresh|sign-out``      with ``cookies.clients`` set
``GET  /revocations``                          with ``revocations.enabled``
``/admin/...``                                 with ``<issuer>/admin`` in ``audiences``
``/admin/ui/...``                              with ``admin_ui: true``
============================================== ========================================

How form bodies are read, and what every answer carries, is in :mod:`.web`.
"""

from __future__ import annotations

import sys
from typing import Any, Awaitable, Callable

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .admin import admin_enabled, admin_routes
from .authorize import AuthorizeEndpoint, pages
from .client_auth import AssertionRejected
from .cookies import cookie_routes
from .errors import OAuthError
from .grants import TokenRequest
from .issuer import Issuer
from .permsets import permission_set_routes
from .ratelimit import RateLimiter, client_ip
from .revocations import revocation_routes
from .web import NO_STORE, NOSNIFF, error_response, json_response, read_token_form, retry_after

__all__ = ["create_app"]


def create_app(issuer: Issuer) -> Starlette:
    """The issuer's ASGI app. Run it as the CLI does: with uvicorn's access
    log off, since it would record URLs, and a token must never reach a log."""
    limits = issuer.config.rate_limits
    per_ip = RateLimiter(limits.per_ip)
    per_client = RateLimiter(limits.per_client)
    proxies = issuer.config.trusted_proxies

    def ip_of(request: Request) -> str:
        # Repeated header lines are one list, in order (RFC 9110 §5.3): a proxy
        # that adds its own line mustn't leave the client's line as the only one read.
        forwarded = ", ".join(request.headers.getlist("x-forwarded-for")) or None
        return client_ip(request.client.host if request.client else None, forwarded, proxies)

    def limited(request: Request, form: TokenRequest) -> OAuthError | None:
        """A refusal when this IP, or the client the form names, is over its rate limit."""
        wait = per_ip.allow("ip:" + ip_of(request))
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
        return OAuthError("temporarily_unavailable", "too many requests; retry later", status=429,
                          headers={"Retry-After": retry_after(wait)})

    def limit_ip(request: Request) -> Response | None:
        """For the HTML pages: an error page when this IP is over its rate limit."""
        wait = per_ip.allow("ip:" + ip_of(request))
        if wait is None:
            return None
        response = pages.error("Too many requests. Wait a moment and try again.", status=429)
        response.headers["Retry-After"] = retry_after(wait)
        return response

    def form_endpoint(name: str, handle: Callable[[TokenRequest], Awaitable[Any]]):
        """A POST endpoint over a form: JSON from ``handle``, or an empty 200 when it returns None."""

        async def endpoint(request: Request) -> Response:
            try:
                form = await read_token_form(request)
                refusal = limited(request, form)
                if refusal is not None:
                    return error_response(refusal)
                body = await handle(form)
                if body is None:
                    return Response(status_code=200, headers={**NO_STORE, **NOSNIFF})
                return json_response(body, headers=NO_STORE)
            except OAuthError as exc:
                return error_response(exc)
            except Exception as exc:  # noqa: BLE001 - never a stack trace, never a token, in a response
                sys.stderr.write(f"gatehouse-issuer: /{name} failed: {type(exc).__name__}\n")
                return error_response(OAuthError("server_error", "internal error", status=500))

        return endpoint

    async def metadata(request: Request) -> Response:
        return json_response(issuer.metadata(), headers={"Cache-Control": "public, max-age=300"})

    async def jwks(request: Request) -> Response:
        return json_response(issuer.jwks(), headers={"Cache-Control": f"public, max-age={issuer.config.jwks_cache_seconds}"})

    async def healthz(request: Request) -> Response:
        ok, checks = await anyio.to_thread.run_sync(issuer.health)  # it pings the store
        return json_response({"status": "ok" if ok else "unavailable", "checks": checks}, 200 if ok else 503,
                             {"Cache-Control": "no-store"})

    routes = [
        Route("/.well-known/oauth-authorization-server", metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", metadata, methods=["GET"]),
        Route("/.well-known/jwks.json", jwks, methods=["GET"]),
        Route("/token", form_endpoint("token", issuer.token), methods=["POST"]),
        Route("/revoke", form_endpoint("revoke", issuer.revoke), methods=["POST"]),
        Route("/introspect", form_endpoint("introspect", issuer.introspect), methods=["POST"]),
        Route("/healthz", healthz, methods=["GET"]),
        *permission_set_routes(issuer),
    ]
    if issuer.login is not None:
        routes.extend(AuthorizeEndpoint(issuer, issuer.login, limit=limit_ip).routes())
    if admin_enabled(issuer):
        routes.extend(admin_routes(issuer))
        if issuer.config.admin_ui:
            from .admin.ui import admin_ui_routes  # its pages are only imported when it's on

            routes.extend(admin_ui_routes(issuer, limit=limit_ip))
    if issuer.config.revocations.enabled:
        routes.extend(revocation_routes(issuer))
    if issuer.config.cookies.enabled:
        routes.extend(cookie_routes(issuer, limited=limited))
    app = Starlette(routes=routes)
    app.state.issuer = issuer
    return app
