"""``gatehouse-issuer check-resource <url>``: does an MCP server's protected
resource metadata (RFC 9728) agree with this issuer (decision B21)?

The MCP SDK serves that document itself when the server uses
``IssuerTokenVerifier.auth_settings()``. This checks the two ends meet:

- the document is at the RFC 9728 path, and names the URL as ``resource``;
- it lists this issuer in ``authorization_servers``;
- the issuer will mint tokens for that resource (it's in ``audiences``);
- the issuer's own metadata names it and, with ``/authorize`` on, offers
  PKCE with S256, which MCP clients refuse to go without;
- every scope the server asks for has a ceiling, or a client that isn't
  first-party would get nothing for it;
- some client can sign in for it at ``/authorize``.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable

from .._http import check_fetch_url, request
from .config import IssuerConfig

__all__ = ["Finding", "check_resource", "metadata_url"]

Fetch = Callable[[str], tuple[int, bytes]]


@dataclass(frozen=True)
class Finding:
    level: str  # "ok", "warning" or "problem"
    message: str


def metadata_url(resource: str) -> str:
    """RFC 9728 §3.1: the well-known path goes between the host and the resource's path."""
    parts = urllib.parse.urlsplit(resource)
    path = "" if parts.path in ("", "/") else parts.path
    return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{path}"


def _fetch(url: str) -> tuple[int, bytes]:
    return request(check_fetch_url(url), timeout=10, max_bytes=256 * 1024, headers={"Accept": "application/json"})


def _json(fetch: Fetch, url: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        status, body = fetch(url)
    except ValueError as exc:
        return None, f"couldn't fetch {url}: {exc}"
    except OSError as exc:
        return None, f"couldn't fetch {url} ({type(exc).__name__})"
    if status != 200:
        return None, f"{url} answered HTTP {status}"
    try:
        doc = json.loads(body)
    except ValueError:
        return None, f"{url} isn't JSON"
    return (doc, None) if isinstance(doc, dict) else (None, f"{url} isn't a JSON object")


def check_resource(resource: str, config: IssuerConfig, *, fetch: Fetch = _fetch) -> list[Finding]:
    found: list[Finding] = []

    def ok(message: str) -> None:
        found.append(Finding("ok", message))

    def warn(message: str) -> None:
        found.append(Finding("warning", message))

    def problem(message: str) -> None:
        found.append(Finding("problem", message))

    directory = config.directory
    where = metadata_url(resource)
    prm, error = _json(fetch, where)
    if prm is None:
        # The server answered without metadata: it probably isn't serving any. A
        # fetch that failed (unreachable, or not https) says what to fix itself.
        reached = error is not None and not error.startswith("couldn't fetch")
        advice = " Pass auth=verifier.auth_settings() to the MCP server." if reached else ""
        problem(f"no protected resource metadata: {error}.{advice}")
    else:
        ok(f"protected resource metadata at {where}")
        if prm.get("resource") != resource:
            problem(f"its resource is {prm.get('resource')!r}, not {resource!r}: MCP clients refuse the mismatch")
        servers = prm.get("authorization_servers") or []
        if config.issuer not in servers:
            problem(f"it names {servers!r} as authorization servers, not this issuer ({config.issuer})")
        else:
            ok("it names this issuer as its authorization server")
        methods = prm.get("bearer_methods_supported")
        if methods is not None and "header" not in methods:
            problem("it doesn't accept the Authorization header (bearer_methods_supported)")
        for scope in prm.get("scopes_supported") or []:
            if scope not in directory.scope_ceilings:
                warn(f"scope {scope!r} has no ceiling under scopes:, so a client that isn't first-party gets "
                     "nothing for it")

    if resource in directory.audiences:
        ok("the issuer mints tokens for it (it's in audiences)")
    else:
        problem(f"{resource} isn't in the issuer's audiences, so no token can be minted for it")

    meta, error = _json(fetch, config.issuer + "/.well-known/oauth-authorization-server")
    if meta is None:
        problem(f"the issuer's metadata: {error}")
    else:
        if meta.get("issuer") != config.issuer:
            problem(f"the issuer's metadata names {meta.get('issuer')!r}, not {config.issuer!r}")
        if "authorization_endpoint" not in meta:
            warn("/authorize is off (no upstream.login), so MCP clients can't sign users in directly")
        elif "S256" not in (meta.get("code_challenge_methods_supported") or []):
            problem("the issuer doesn't advertise PKCE with S256; MCP clients refuse to sign in without it")
        else:
            ok("the issuer offers /authorize with PKCE (S256)")
            clients = [c for c in directory.clients.values()
                       if getattr(c, "redirect_uris", ()) and resource in c.audiences]
            if not clients and resource not in directory.client_metadata.audiences:
                warn("no client may sign in for it: give a client redirect_uris and this audience, or list it "
                     "under client_metadata.audiences")
    return found
