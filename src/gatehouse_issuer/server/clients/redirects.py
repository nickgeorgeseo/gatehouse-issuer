"""Redirect URIs (decision B16).

A redirect URI is one of:

- **https**, matched exactly, character for character: hosted clients
  (claude.ai and the like);
- **loopback http** (``http://127.0.0.1``, ``http://[::1]`` or
  ``http://localhost``), matched on everything but the port: a native
  client picks a free port at run time, and RFC 8252 §7.3 says the
  authorization server must allow any.

Nothing else: no custom schemes (the MCP spec allows only localhost or
https), no plain http to another host, no fragment, no user info.
"""

from __future__ import annotations

import urllib.parse
from typing import Iterable

__all__ = ["LOOPBACK_HOSTS", "check_redirect_uri", "is_loopback_redirect", "redirect_matches"]

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "[::1]", "localhost"})
MAX_LENGTH = 2048


def _netloc_host(parts: urllib.parse.SplitResult) -> str:
    """The host as written, brackets kept for IPv6, lower-cased."""
    netloc = parts.netloc
    if netloc.startswith("["):
        return netloc[: netloc.index("]") + 1].lower() if "]" in netloc else ""
    return netloc.rsplit(":", 1)[0].lower() if ":" in netloc else netloc.lower()


def check_redirect_uri(uri: object) -> str:
    """``uri`` if it's an acceptable redirect URI, else ``ValueError`` saying why."""
    if not isinstance(uri, str) or not uri or len(uri) > MAX_LENGTH:
        raise ValueError("a redirect URI is a non-empty string of at most 2048 characters")
    if any(c.isspace() or ord(c) < 0x21 or ord(c) > 0x7E for c in uri):
        raise ValueError("a redirect URI has no spaces, control or non-ASCII characters")
    try:
        parts = urllib.parse.urlsplit(uri)
        port = parts.port
    except ValueError:
        raise ValueError(f"{uri!r} isn't a URL") from None
    if parts.fragment or "#" in uri:
        raise ValueError(f"{uri!r}: a redirect URI can't have a fragment")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError(f"{uri!r}: a redirect URI can't carry user info")
    host = _netloc_host(parts)
    if parts.scheme == "https" and host and host not in LOOPBACK_HOSTS:
        return uri
    if parts.scheme == "http" and host in LOOPBACK_HOSTS:
        if port == 0:
            raise ValueError(f"{uri!r}: port 0 isn't a port")
        return uri
    if parts.scheme == "https" and host in LOOPBACK_HOSTS:
        raise ValueError(f"{uri!r}: loopback redirect URIs use http (RFC 8252 §7.3)")
    raise ValueError(f"{uri!r}: a redirect URI must be https, or http to 127.0.0.1, [::1] or localhost")


def is_loopback_redirect(uri: str) -> bool:
    parts = urllib.parse.urlsplit(uri)
    return parts.scheme == "http" and _netloc_host(parts) in LOOPBACK_HOSTS


def _without_port(uri: str) -> tuple[str, str, str, str]:
    parts = urllib.parse.urlsplit(uri)
    return (parts.scheme, _netloc_host(parts), parts.path, parts.query)


def redirect_matches(registered: Iterable[str], requested: str) -> bool:
    """Whether ``requested`` is one of the ``registered`` redirect URIs.

    https compares the whole string; loopback compares scheme, host, path
    and query, and ignores the port. Nothing is normalised: ``/cb`` and
    ``/cb/`` are different URIs, as are ``localhost`` and ``127.0.0.1``.
    """
    try:
        check_redirect_uri(requested)
    except ValueError:
        return False
    if not is_loopback_redirect(requested):
        return requested in set(registered)
    want = _without_port(requested)
    return any(is_loopback_redirect(r) and _without_port(r) == want for r in registered)
