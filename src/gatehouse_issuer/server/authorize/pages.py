"""The few pages ``/authorize`` shows: consent, errors and the dev sign-in.

Rendered with the standard library, every value escaped, no JavaScript. The
Content-Security-Policy allows nothing but the one stylesheet (by hash) and
form posts to the issuer itself and, after consent, to the client's
redirect URI (Chrome applies ``form-action`` to the redirect a form post
gets). Pages can't be framed, so the consent button can't be clickjacked,
and nothing is cached or sent as a ``Referer``.
"""

from __future__ import annotations

import base64
import hashlib
import urllib.parse
from html import escape
from typing import Iterable, Sequence

from starlette.responses import HTMLResponse, RedirectResponse, Response

__all__ = ["consent", "dev_login", "error", "redirect"]

_CSS = (
    "body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#1b1b1b}"
    "h1{font-size:1.4rem}code{background:#f2f2f2;padding:0 .25rem;border-radius:3px}"
    ".warn{background:#fff4e5;border-left:4px solid #e08600;padding:.5rem .75rem}"
    "ul{padding-left:1.2rem}button{font:inherit;padding:.5rem 1.2rem;margin-right:.5rem;cursor:pointer}"
    ".muted{color:#555;font-size:.9rem}"
)
_CSS_HASH = base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()
_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def _origin(uri: str) -> str:
    parts = urllib.parse.urlsplit(uri)
    return f"{parts.scheme}://{parts.netloc}"


def _headers(form_targets: Iterable[str] = ()) -> dict[str, str]:
    targets = " ".join(sorted({_origin(t) for t in form_targets}))
    csp = (f"default-src 'none'; style-src 'sha256-{_CSS_HASH}'; form-action 'self'{' ' + targets if targets else ''}; "
           "frame-ancestors 'none'; base-uri 'none'")
    return {**_HEADERS, "Content-Security-Policy": csp}


def _page(title: str, body: str, *, status: int = 200, form_targets: Iterable[str] = ()) -> HTMLResponse:
    html = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer><title>{escape(title)}</title>"
            f"<style>{_CSS}</style></head><body>{body}</body></html>")
    return HTMLResponse(html, status_code=status, headers=_headers(form_targets))


def redirect(location: str, *, status: int = 303) -> Response:
    return RedirectResponse(location, status_code=status, headers=dict(_HEADERS))


#: The answer to a sign-in link that's expired, already used, or not from this browser.
EXPIRED = "This sign-in has expired or was already used. Start again from your app."


def error(message: str, *, status: int = 400) -> HTMLResponse:
    """For what can't go back to the client: an unknown client, a redirect
    URI that isn't registered, an expired request."""
    return _page("Sign-in problem", f"<h1>Can't continue</h1><p>{escape(message)}</p>", status=status)


def dev_login(action: str, handle: str, *, redirect_uri: str, problem: str | None = None) -> HTMLResponse:
    note = f"<p class=warn>{escape(problem)}</p>" if problem else ""
    body = (
        "<h1>Dev sign-in</h1><p class=warn>This issuer runs with <code>--dev</code>. Anyone can sign in as anyone "
        "here, and every token is marked dev.</p>" + note +
        f"<form method=post action='{escape(action)}'><input type=hidden name=request value='{escape(handle)}'>"
        "<p><label>Upstream subject (<code>sub_from_upstream</code>)<br>"
        "<input name=subject autofocus required maxlength=255></label></p>"
        "<button type=submit>Sign in</button></form>"
    )
    return _page("Dev sign-in", body, form_targets=[redirect_uri])


def consent(
    *,
    action: str,
    handle: str,
    client_name: str,
    client_host: str | None,
    redirect_uri: str,
    loopback_only: bool,
    member_id: str,
    resource: str,
    scopes: Sequence[str],
    perms: Sequence[str],
) -> HTMLResponse:
    redirect_host = urllib.parse.urlsplit(redirect_uri).netloc
    who = (f"<p class=muted>Identified by its metadata document at <code>{escape(client_host)}</code>.</p>"
           if client_host else "<p class=muted>Registered with this issuer.</p>")
    warning = (
        "<p class=warn>This app only returns to your own computer "
        f"(<code>{escape(redirect_host)}</code>). Anything running on your machine could claim to be it. "
        "Allow it only if you just started it.</p>" if loopback_only else ""
    )
    scope_list = "".join(f"<li><code>{escape(s)}</code></li>" for s in scopes) or "<li>none</li>"
    perm_list = "".join(f"<li><code>{escape(p)}</code></li>" for p in perms) or "<li>nothing</li>"
    body = (
        f"<h1>Allow {escape(client_name)}?</h1>{who}{warning}"
        f"<p>Signed in as <code>{escape(member_id)}</code>. <b>{escape(client_name)}</b> wants to act for you at "
        f"<code>{escape(resource)}</code>, and will return to <code>{escape(redirect_host)}</code>.</p>"
        f"<p>Scopes:</p><ul>{scope_list}</ul><p>What its tokens could do:</p><ul>{perm_list}</ul>"
        f"<p class=muted>Its tokens name it as acting for you, so a service can refuse it what only you may do.</p>"
        f"<form method=post action='{escape(action)}'><input type=hidden name=request value='{escape(handle)}'>"
        "<button type=submit name=decision value=allow>Allow</button>"
        "<button type=submit name=decision value=deny>Deny</button></form>"
    )
    return _page(f"Allow {client_name}?", body, form_targets=[redirect_uri])
