"""HTTP for everything this package fetches: the JWKS, permission-set
documents, the revocation list, introspection, and on the server the
upstream's discovery document and token endpoint.

Every request goes through one opener that never follows a redirect, reads
at most a set number of bytes, and has a timeout. URLs are HTTPS, or HTTP to
a loopback host for development. Standard library only.
"""

from __future__ import annotations

import ipaddress
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping

__all__ = [
    "Fetch",
    "check_fetch_url",
    "check_positive",
    "fetch",
    "is_loopback",
    "is_secure_url",
    "issuer_url",
    "post_form",
    "request",
    "to_thread",
]

USER_AGENT = "gatehouse-issuer"

#: ``(url, timeout_seconds, max_bytes) -> body``; raises for anything but a 200 within the limits.
Fetch = Callable[[str, float, int], bytes]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def request(
    url: str, *, timeout: float, max_bytes: int, form: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """One request, never redirected: a GET, or a form POST with ``form``.
    Returns the status and at most ``max_bytes + 1`` bytes of the body, one
    more than allowed so the caller can tell a body that's too big. An HTTP
    error status is returned, not raised."""
    data = None if form is None else urllib.parse.urlencode(form).encode("ascii")
    all_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    if data is not None:
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, method="GET" if data is None else "POST", headers=all_headers)
    try:
        with _OPENER.open(req, timeout=timeout) as response:
            return response.status, response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(max_bytes + 1)


def fetch(url: str, timeout: float, max_bytes: int, *, accept: str = "application/json") -> bytes:
    """GET ``url``: the body of a 200 no bigger than ``max_bytes``, else ``OSError``."""
    status, body = request(url, timeout=timeout, max_bytes=max_bytes, headers={"Accept": accept})
    if status != 200:
        raise OSError(f"{url} returned HTTP {status}")
    if len(body) > max_bytes:
        raise OSError(f"{url} returned more than {max_bytes} bytes")
    return body


def post_form(
    url: str, form: Mapping[str, str], *, timeout: float, max_bytes: int = 64 * 1024,
    headers: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """POST a form and accept JSON; :func:`request`'s status and body."""
    return request(url, timeout=timeout, max_bytes=max_bytes, form=form,
                   headers={"Accept": "application/json", **(headers or {})})


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_secure_url(url: str, *, dev: bool = False) -> bool:
    """An https URL with a host, or http to a loopback host (to any host with ``dev``)."""
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and (dev or is_loopback(parts.hostname)))


def check_fetch_url(url: str) -> str:
    """HTTPS, or HTTP to a loopback host for development. Anything else raises."""
    if not isinstance(url, str) or not is_secure_url(url):
        raise ValueError(f"key URLs must be https (or http to localhost), not {url!r}")
    return url


def issuer_url(issuer: str, path: str) -> str:
    """A URL under the issuer: ``issuer_url("https://a.example/", "/x")`` is ``https://a.example/x``."""
    return issuer.rstrip("/") + path


def check_positive(name: str, value: Any, *, zero: bool = False) -> None:
    """A finite, positive number (or zero, with ``zero``): NaN or infinity
    would switch a staleness or size check off."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0 \
            or (value == 0 and not zero):
        raise ValueError(f"{name} must be a finite{'' if zero else ', positive'} number")


async def to_thread(fn: Callable[..., Any], *args: Any) -> Any:
    """Run a blocking call (a fetch, a lock wait) off the event loop."""
    try:
        import anyio.to_thread
    except ImportError:  # pragma: no cover - anyio comes with every ASGI stack we target
        import asyncio

        return await asyncio.to_thread(fn, *args)
    return await anyio.to_thread.run_sync(fn, *args)
