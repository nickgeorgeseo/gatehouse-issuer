"""Cookie mode for services, with its CSRF defence (decisions B18, B25).

In cookie mode the issuer and your services share one host (routed by
path behind your load balancer), and the access token travels in an
``HttpOnly`` ``__Host-`` cookie that browser JavaScript can't read. A cookie
is sent automatically, so a request that changes something must prove it
came from your own pages:

- ``Sec-Fetch-Site: same-origin`` (every current browser sends it), or
- with no ``Sec-Fetch-Site``, an ``Origin`` on your list.

A request with neither header is refused. ``GET``, ``HEAD`` and
``OPTIONS`` change nothing and need neither.

:class:`CookieBearer` is plain ASGI middleware (no framework, no
dependency) that puts the cookie's token in the ``Authorization`` header
once the request passes, so the service validates it as it validates any
bearer token. An ``Authorization`` header the browser sent wins and the
cookie is ignored.
"""

from __future__ import annotations

import json
from http.cookies import CookieError, SimpleCookie
from typing import Any, Awaitable, Callable, Iterable, Mapping

__all__ = ["ACCESS_COOKIE", "REFRESH_COOKIE", "CookieBearer", "CsrfRefused", "check_csrf", "token_from_cookie"]

ACCESS_COOKIE = "__Host-gi_at"
REFRESH_COOKIE = "__Secure-gi_rt"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class CsrfRefused(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def check_csrf(method: str, headers: Mapping[str, str], origins: Iterable[str]) -> None:
    """Raise ``CsrfRefused`` unless ``method`` is safe or the request came
    from one of ``origins`` (``headers`` keys lower-case)."""
    if method.upper() in SAFE_METHODS:
        return
    site = headers.get("sec-fetch-site")
    if site is not None:
        if site != "same-origin":
            raise CsrfRefused(f"a {site} request can't use the session cookie")
        return
    origin = headers.get("origin")
    if origin is None:
        raise CsrfRefused("a request with neither Sec-Fetch-Site nor Origin can't use the session cookie")
    if origin.lower() not in {o.lower() for o in origins}:
        raise CsrfRefused("a request from another origin can't use the session cookie")


def token_from_cookie(cookie_header: str | None, name: str = ACCESS_COOKIE) -> str | None:
    if not cookie_header:
        return None
    jar = SimpleCookie()
    try:
        jar.load(cookie_header)
    except CookieError:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel is not None and morsel.value else None


ASGIApp = Callable[[Mapping[str, Any], Callable[[], Awaitable[Any]], Callable[[Any], Awaitable[None]]], Awaitable[None]]


class CookieBearer:
    """``app = CookieBearer(app, origins=["https://app.example.com"])``."""

    def __init__(self, app: ASGIApp, *, origins: Iterable[str], cookie: str = ACCESS_COOKIE) -> None:
        self.app = app
        self.origins = tuple(o.lower() for o in origins)
        if not self.origins:
            raise ValueError("CookieBearer needs the origin(s) of your own pages")
        self.cookie = cookie

    async def __call__(self, scope: Mapping[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        if "authorization" in headers:
            await self.app(scope, receive, send)
            return
        token = token_from_cookie(headers.get("cookie"), self.cookie)
        if token is None:
            await self.app(scope, receive, send)
            return
        try:
            check_csrf(scope.get("method", "GET"), headers, self.origins)
        except CsrfRefused as exc:
            body = json.dumps({"error": "invalid_request", "error_description": exc.reason}).encode()
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return
        raw = [(k, v) for k, v in scope.get("headers", []) if k.lower() != b"authorization"]
        raw.append((b"authorization", f"Bearer {token}".encode("latin-1")))
        await self.app({**scope, "headers": raw}, receive, send)
