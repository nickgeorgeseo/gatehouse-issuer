"""Cookie mode at the issuer (decisions B18, B25): ``/token`` stays
standard, and a browser front end listed under ``cookies.clients`` uses
these instead, which set cookies and return no tokens:

==================================== ==============================================
``POST /cookie/sign-in``              the sign-in exchange: ``client_id``,
                                      ``subject_token`` (the upstream ID token),
                                      ``resource``, optional ``scope``
``POST /cookie/refresh``              rotate the refresh cookie; optional ``resource``
``POST /cookie/sign-out``             revoke the session and clear both cookies
==================================== ==============================================

Each runs the same grant as ``/token`` (the same checks, the same audit
lines) and moves the tokens into cookies:

- the access token in ``__Host-gi_at``: ``HttpOnly``, ``Secure``,
  ``SameSite=Lax``, ``Path=/``, so every service on this host gets it;
- the refresh token in ``__Secure-gi_rt``: ``HttpOnly``, ``Secure``,
  ``SameSite=Strict``, host-only, scoped to the issuer's ``/cookie`` path,
  so no service ever sees it. (A ``__Host-`` cookie must have ``Path=/``,
  so this one can't be.)

Every request passes the CSRF check in :mod:`gatehouse_issuer.csrf`, and a
token too large for a 4 KB cookie is refused.
"""

from __future__ import annotations

import urllib.parse
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ..csrf import ACCESS_COOKIE, REFRESH_COOKIE, CsrfRefused, check_csrf, token_from_cookie
from .errors import OAuthError, invalid_grant, invalid_request, unauthorized_client
from .grants import ID_TOKEN_TYPE, TOKEN_EXCHANGE, TokenRequest

if TYPE_CHECKING:
    from .issuer import Issuer

__all__ = ["MAX_COOKIE_TOKEN", "cookie_routes"]

#: Browsers keep at most about 4096 bytes per cookie, name and attributes included.
MAX_COOKIE_TOKEN = 3800
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache", "X-Content-Type-Options": "nosniff"}


def cookie_routes(
    issuer: Issuer,
    *,
    read_form: Callable[[Request], Awaitable[TokenRequest]],
    limited: Callable[[Request, TokenRequest], OAuthError | None],
    error: Callable[[OAuthError], Response],
) -> list[Route]:
    settings = issuer.config.cookies
    prefix = urllib.parse.urlsplit(issuer.config.issuer).path.rstrip("/")
    refresh_path = prefix + "/cookie"

    def client_of(form: TokenRequest) -> str:
        client_id = form.require("client_id")
        if client_id not in settings.clients:
            raise unauthorized_client("this client doesn't use cookie mode (cookies.clients)")
        return client_id

    def set_cookies(response: Response, body: dict[str, Any]) -> dict[str, Any]:
        token = body.pop("access_token")
        if len(token) > MAX_COOKIE_TOKEN:
            raise OAuthError("server_error", f"the token is {len(token)} bytes, too large for a cookie "
                             f"({MAX_COOKIE_TOKEN}); trim the member's permission sets or use bearer tokens",
                             status=500)
        response.set_cookie(ACCESS_COOKIE, token, max_age=body["expires_in"], path="/", secure=True, httponly=True,
                            samesite="lax")
        refresh = body.pop("refresh_token", None)
        if refresh is not None:
            idle, _ = issuer.lifetimes(issuer.directory.client(body.pop("_client_id")))
            response.set_cookie(REFRESH_COOKIE, refresh, max_age=idle, path=refresh_path, secure=True,
                                httponly=True, samesite="strict")
        body.pop("_client_id", None)
        body.pop("issued_token_type", None)
        body["token_type"] = "cookie"
        return body

    def clear(response: Response) -> None:
        response.delete_cookie(ACCESS_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        response.delete_cookie(REFRESH_COOKIE, path=refresh_path, secure=True, httponly=True, samesite="strict")

    def guarded(handler: Callable[[Request, TokenRequest, Response], Awaitable[dict[str, Any] | None]]):
        async def endpoint(request: Request) -> Response:
            try:
                headers = {k.lower(): v for k, v in request.headers.items()}
                try:
                    check_csrf(request.method, headers, settings.origins)
                except CsrfRefused as exc:
                    raise OAuthError("invalid_request", exc.reason, status=403) from None
                form = await read_form(request)
                refusal = limited(request, form)
                if refusal is not None:
                    return error(refusal)
                carrier = Response(headers=_NO_STORE)
                try:
                    body = await handler(request, form, carrier)
                except OAuthError as exc:
                    # A refused refresh still clears what it set aside to clear.
                    return _with_cookies(error(exc), carrier)
                final = Response(status_code=200, headers=_NO_STORE) if body is None else \
                    JSONResponse(body, headers=_NO_STORE)
                return _with_cookies(final, carrier)
            except OAuthError as exc:
                return error(exc)

        return endpoint

    async def sign_in(request: Request, form: TokenRequest, response: Response) -> dict[str, Any]:
        client_id = client_of(form)
        exchange = TokenRequest(
            params={**form.params, "grant_type": TOKEN_EXCHANGE, "subject_token_type": ID_TOKEN_TYPE,
                    "client_id": client_id},
            resources=form.resources, client_ip=form.client_ip, max_token_bytes=MAX_COOKIE_TOKEN,
        )
        body = await issuer.token(exchange)
        return set_cookies(response, {**body, "_client_id": client_id})

    async def refresh(request: Request, form: TokenRequest, response: Response) -> dict[str, Any]:
        client_id = client_of(form)
        token = token_from_cookie(request.headers.get("cookie"), REFRESH_COOKIE)
        if token is None:
            raise invalid_grant("no refresh cookie: sign in again")
        if form.get("refresh_token") is not None:
            raise invalid_request("cookie mode sends the refresh token as a cookie, never in the body")
        rotate = TokenRequest(
            params={**form.params, "grant_type": "refresh_token", "refresh_token": token, "client_id": client_id},
            resources=form.resources, client_ip=form.client_ip, max_token_bytes=MAX_COOKIE_TOKEN,
        )
        try:
            body = await issuer.token(rotate)
        except OAuthError:
            clear(response)
            raise
        return set_cookies(response, {**body, "_client_id": client_id})

    async def sign_out(request: Request, form: TokenRequest, response: Response) -> None:
        client_id = client_of(form)
        token = token_from_cookie(request.headers.get("cookie"), REFRESH_COOKIE) or token_from_cookie(
            request.headers.get("cookie"), ACCESS_COOKIE)
        if token is not None:
            await issuer.revoke(TokenRequest(params={"token": token, "client_id": client_id}, client_ip=form.client_ip))
        clear(response)
        return None

    return [
        Route("/cookie/sign-in", guarded(sign_in), methods=["POST"]),
        Route("/cookie/refresh", guarded(refresh), methods=["POST"]),
        Route("/cookie/sign-out", guarded(sign_out), methods=["POST"]),
    ]


def _with_cookies(response: Response, carrier: Response) -> Response:
    """Copy every Set-Cookie line (there can be two; a dict would keep one)."""
    for name, value in carrier.raw_headers:
        if name.lower() == b"set-cookie":
            response.raw_headers.append((name, value))
    return response
