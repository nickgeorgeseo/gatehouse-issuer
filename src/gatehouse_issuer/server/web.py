"""What the issuer's JSON endpoints share: reading a form body, and the
headers and shapes of their answers.

Request bodies are form-encoded, capped at 64 KB, and every parameter may
appear once (RFC 6749 §3.2). Parameters in the query string are refused,
so a token never sits in a URL that a proxy or access log keeps. Answers
that carry a token, or a refusal, are ``no-store``.
"""

from __future__ import annotations

import urllib.parse
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .errors import OAuthError, invalid_request
from .grants import TokenRequest

__all__ = ["MAX_BODY", "NOSNIFF", "NO_STORE", "error_response", "json_response", "read_token_form", "retry_after"]

MAX_BODY = 64 * 1024
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
NOSNIFF = {"X-Content-Type-Options": "nosniff"}


def json_response(body: Any, status: int = 200, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={**NOSNIFF, **(headers or {})})


def error_response(exc: OAuthError) -> JSONResponse:
    return json_response(exc.body(), exc.status, {**NO_STORE, **exc.headers})


def retry_after(wait: float) -> str:
    """A ``Retry-After`` value: whole seconds, at least one."""
    return str(max(1, int(wait + 0.999)))


async def read_token_form(request: Request) -> TokenRequest:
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
