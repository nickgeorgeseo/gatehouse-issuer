"""The admin UI's pages (decision B41): escaped HTML from the standard
library, in the style of the ``/authorize`` pages. No JavaScript. The
Content-Security-Policy allows the one stylesheet (by hash) and form posts
to the issuer itself, nothing else. Pages can't be framed, aren't cached,
and send no ``Referer``.
"""

from __future__ import annotations

import base64
import hashlib
import time
from html import escape
from typing import Iterable, Sequence

from starlette.responses import HTMLResponse, RedirectResponse, Response

_CSS = (
    "body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1b1b1b}"
    "h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}code{background:#f2f2f2;padding:0 .25rem;border-radius:3px}"
    "nav{display:flex;gap:1rem;align-items:center;border-bottom:1px solid #ddd;padding-bottom:.5rem}"
    "nav form{margin-left:auto}table{border-collapse:collapse;width:100%;margin:.5rem 0}"
    "th,td{text-align:left;border-bottom:1px solid #eee;padding:.3rem .5rem;vertical-align:top}"
    ".note{background:#eef6ee;border-left:4px solid #3a7d44;padding:.5rem .75rem}"
    ".warn{background:#fff4e5;border-left:4px solid #e08600;padding:.5rem .75rem}"
    ".muted{color:#555;font-size:.9rem}button{font:inherit;padding:.3rem .9rem;cursor:pointer}"
    "form.inline{display:inline}label{display:block;margin:.4rem 0}input[type=text],textarea{width:100%;font:inherit}"
)
_CSS_HASH = base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()
HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (f"default-src 'none'; style-src 'sha256-{_CSS_HASH}'; form-action 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'"),
}


def e(value: object) -> str:
    return escape(str(value), quote=True)


def code(value: object) -> str:
    return f"<code>{e(value)}</code>"


def when(at: int | None) -> str:
    if at is None:
        return "—"
    return e(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(at)))


def table(headings: Sequence[str], rows: Iterable[Sequence[str]], *, empty: str = "None.") -> str:
    """Cells are HTML the caller has already escaped."""
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        return f"<p class=muted>{e(empty)}</p>"
    head = "".join(f"<th>{e(h)}</th>" for h in headings)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def button(action: str, label: str, fields: dict[str, str] | None = None) -> str:
    hidden = "".join(f"<input type=hidden name='{e(k)}' value='{e(v)}'>" for k, v in (fields or {}).items())
    return f"<form class=inline method=post action='{e(action)}'>{hidden}<button type=submit>{e(label)}</button></form>"


def page(title: str, body: str, *, base: str, who: str | None = None, status: int = 200,
         extra_head: str = "") -> HTMLResponse:
    nav = ""
    if who is not None:
        nav = (f"<nav><b>Admin</b><a href='{e(base)}/'>Home</a><a href='{e(base)}/members'>Members</a>"
               f"<a href='{e(base)}/policy'>Policy</a><a href='{e(base)}/keys'>Keys</a>"
               f"<span class=muted>{code(who)}</span>{button(base + '/sign-out', 'Sign out')}</nav>")
    html = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer>{extra_head}<title>{e(title)} · gatehouse-issuer</title>"
            f"<style>{_CSS}</style></head><body>{nav}{body}</body></html>")
    return HTMLResponse(html, status_code=status, headers=dict(HEADERS))


def error(message: str, *, base: str, who: str | None = None, status: int = 400) -> HTMLResponse:
    return page("Can't do that", f"<h1>Can't do that</h1><p>{e(message)}</p>", base=base, who=who, status=status)


def redirect(location: str) -> Response:
    headers = {k: v for k, v in HEADERS.items() if k != "Content-Security-Policy"}
    return RedirectResponse(location, status_code=303, headers=headers)
