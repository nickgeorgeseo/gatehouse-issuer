"""The admin UI's pages (decision B41): escaped HTML from the standard
library, in the style of the ``/authorize`` pages. No JavaScript. The
Content-Security-Policy allows the one stylesheet (by hash) and form posts
to the issuer itself, nothing else. Pages can't be framed, aren't cached,
and send no ``Referer``.

Every helper here takes text and escapes it, except where it says it takes
HTML the caller has already escaped (table cells, card bodies).
"""

from __future__ import annotations

import base64
import hashlib
import time
from html import escape
from typing import Iterable, Mapping, Sequence

from starlette.responses import HTMLResponse, RedirectResponse, Response

_CSS = (
    ":root{--bg:#f5f6f8;--panel:#fff;--text:#1b1e23;--muted:#5c6470;--line:#e2e5e9;--soft:#eef0f3;"
    "--accent:#2b59c3;--ink:#fff;--ok:#17703f;--ok-bg:#e5f4eb;--bad:#b3261e;--bad-bg:#fbe9e7;"
    "--warn:#7a5200;--warn-bg:#fff3dc;color-scheme:light dark}"
    "@media (prefers-color-scheme:dark){:root{--bg:#101215;--panel:#181b1f;--text:#e5e7ea;--muted:#9aa2ad;"
    "--line:#2a2f36;--soft:#22262c;--accent:#86a8ff;--ink:#0d1324;--ok:#6fd49b;--ok-bg:#132a1d;--bad:#ff8f86;"
    "--bad-bg:#2d1614;--warn:#f5c26b;--warn-bg:#2a2110}}"
    "*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}"
    "body{margin:0;font:14px/1.55 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);"
    "color:var(--text)}"
    "a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}"
    ".shell{display:grid;grid-template-columns:15rem minmax(0,1fr);min-height:100vh}"
    "aside{background:var(--panel);border-right:1px solid var(--line);padding:1.1rem .8rem;position:sticky;top:0;"
    "height:100vh;overflow:auto;display:flex;flex-direction:column}"
    ".brand{font-weight:700;font-size:1rem;padding:0 .55rem 1rem;letter-spacing:-.01em}"
    ".brand span{font-weight:500;color:var(--muted)}"
    "aside nav a{display:block;padding:.32rem .55rem;border-radius:6px;color:var(--text)}"
    "aside nav a:hover{background:var(--soft);text-decoration:none}aside nav a.on{background:var(--soft);font-weight:600}"
    "aside nav p{color:var(--muted);font-size:.72rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em;"
    "margin:1.1rem .55rem .3rem}"
    ".who{margin-top:auto;padding:.9rem .55rem 0;border-top:1px solid var(--line);font-size:.85rem;color:var(--muted)}"
    ".who form{margin-top:.5rem}"
    "main{padding:1.6rem 2.2rem 3rem;max-width:78rem;width:100%}"
    "@media (max-width:820px){.shell{display:block}aside{position:static;height:auto;border-right:0;"
    "border-bottom:1px solid var(--line)}aside nav{display:flex;flex-wrap:wrap;gap:.2rem}aside nav p{display:none}"
    ".who{margin-top:.6rem}main{padding:1rem}}"
    "h1{font-size:1.45rem;line-height:1.25;margin:0 0 .3rem;letter-spacing:-.01em}"
    "h2{font-size:1.05rem;margin:0 0 .7rem}h3{font-size:.92rem;margin:1.1rem 0 .45rem}"
    ".lead{color:var(--muted);margin:0 0 1.3rem}"
    ".head{display:flex;justify-content:space-between;align-items:flex-start;gap:1rem;flex-wrap:wrap;margin-bottom:1rem}"
    ".card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:1.1rem 1.25rem;"
    "margin:0 0 1.1rem}.card>h2:first-child{margin-top:0}"
    ".grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fill,minmax(13rem,1fr));margin-bottom:1.1rem}"
    ".grid .card{margin:0}.stat{font-size:1.9rem;font-weight:650;line-height:1.1}"
    ".stat+div{color:var(--muted);font-size:.85rem}"
    ".cols{display:grid;gap:1.1rem;grid-template-columns:repeat(auto-fit,minmax(22rem,1fr))}"
    "code{font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);"
    "padding:.08rem .32rem;border-radius:4px;overflow-wrap:break-word}"
    "pre{font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--soft);padding:.8rem;"
    "border-radius:8px;overflow:auto;margin:.5rem 0}"
    ".scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}"
    "th,td{text-align:left;padding:.5rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}"
    "th{font-size:.76rem;color:var(--muted);font-weight:600;text-transform:uppercase;letter-spacing:.04em}"
    "tr:last-child td{border-bottom:0}td.num{text-align:right;font-variant-numeric:tabular-nums}"
    "td select{min-width:8.5rem}td input[type=text]{min-width:9rem}"
    ".muted{color:var(--muted)}.small{font-size:.85rem}.when{white-space:nowrap}"
    ".badge{display:inline-block;padding:.02rem .5rem;border-radius:999px;font-size:.74rem;font-weight:600;"
    "background:var(--soft);color:var(--muted);white-space:nowrap}"
    ".badge.ok{background:var(--ok-bg);color:var(--ok)}.badge.bad{background:var(--bad-bg);color:var(--bad)}"
    ".badge.warn{background:var(--warn-bg);color:var(--warn)}"
    ".note,.warn,.err{border-radius:8px;padding:.65rem .9rem;margin:0 0 1rem}"
    ".note{background:var(--ok-bg);color:var(--ok)}.warn{background:var(--warn-bg);color:var(--warn)}"
    ".err{background:var(--bad-bg);color:var(--bad)}.warn code,.err code,.note code{background:transparent}"
    "button{font:inherit;font-weight:550;padding:.38rem .95rem;border-radius:7px;border:1px solid var(--line);"
    "background:var(--panel);color:var(--text);cursor:pointer}button:hover{border-color:var(--muted)}"
    "button.primary{background:var(--accent);border-color:var(--accent);color:var(--ink)}"
    "button.danger{color:var(--bad);border-color:var(--bad)}"
    "button.link{border:0;background:none;padding:0;color:var(--accent);font-weight:500}"
    "button.small{padding:.15rem .6rem;font-size:.82rem}"
    "form.inline{display:inline}form.stack>*+*{margin-top:.7rem}"
    "label{display:block;font-weight:550;font-size:.88rem}label>input,label>select,label>textarea{margin-top:.25rem}"
    "label.check{display:inline-flex;gap:.4rem;align-items:center;font-weight:400;margin:.15rem 1.1rem .15rem 0}"
    "label.check input{margin:0}"
    "input[type=text],input[type=search],select,textarea{font:inherit;width:100%;padding:.42rem .55rem;"
    "border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--text)}"
    "input:focus,select:focus,textarea:focus,button:focus{outline:2px solid var(--accent);outline-offset:1px}"
    "textarea{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    ".hint{display:block;font-weight:400;color:var(--muted);font-size:.8rem;margin-top:.2rem}"
    ".row{display:flex;gap:.7rem;flex-wrap:wrap;align-items:flex-end}.row>label{flex:1 1 9rem}"
    ".row>button{flex:0 0 auto}fieldset{border:1px solid var(--line);border-radius:8px;padding:.6rem .8rem;margin:0}"
    "legend{font-weight:550;font-size:.88rem;padding:0 .3rem}"
    ".yes{color:var(--ok);font-weight:650}.no{color:var(--muted)}"
    ".chips{display:flex;flex-wrap:wrap;gap:.3rem}.danger-zone{border-color:var(--bad)}"
    ".danger-zone h2{color:var(--bad)}details>summary{cursor:pointer;font-weight:550}"
    ".center{max-width:26rem;margin:12vh auto;padding:0 1rem}"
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

#: The navigation: (section, ((path, label), ...)), paths under the UI's base.
Nav = Sequence[tuple[str, Sequence[tuple[str, str]]]]


def e(value: object) -> str:
    return escape(str(value), quote=True)


def code(value: object) -> str:
    return f"<code>{e(value)}</code>"


def codes(values: Iterable[object], *, none: str = "—") -> str:
    """Several values as code chips, or ``none``."""
    shown = [code(v) for v in values]
    return f"<span class=chips>{''.join(shown)}</span>" if shown else f"<span class=muted>{e(none)}</span>"


def patterns(values: Iterable[str], *, none: str = "—") -> str:
    """Permission patterns as code chips, spelled as people write them."""
    from ..policy import shown

    return codes([shown(v) for v in values], none=none)


def when(at: int | None) -> str:
    if at is None:
        return "—"
    return e(time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at)))


def ago(at: int | None, now: int) -> str:
    """``at`` as "4 min ago" or "in 2 h", as HTML (the exact time on hover)."""
    if at is None:
        return "—"
    delta = now - at
    future, delta = delta < 0, abs(delta)
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if delta >= size:
            amount = f"{delta // size} {unit}"
            text = f"in {amount}" if future else f"{amount} ago"
            break
    else:
        text = "just now" if not future else "in under a minute"
    return f"<span class=when title='{when(at)}'>{e(text)}</span>"


def badge(text: str, kind: str = "") -> str:
    return f"<span class='badge {e(kind)}'>{e(text)}</span>"


def table(headings: Sequence[str], rows: Iterable[Sequence[str]], *, empty: str = "None.") -> str:
    """Cells are HTML the caller has already escaped."""
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        return f"<p class=muted>{e(empty)}</p>"
    head = "".join(f"<th>{e(h)}</th>" for h in headings)
    thead = f"<thead><tr>{head}</tr></thead>" if any(headings) else ""
    return f"<div class=scroll><table>{thead}<tbody>{body}</tbody></table></div>"


def card(body: str, title: str | None = None, *, kind: str = "") -> str:
    """``body`` is HTML the caller has already escaped."""
    heading = f"<h2>{e(title)}</h2>" if title else ""
    return f"<section class='card {e(kind)}'>{heading}{body}</section>"


def hidden(fields: Mapping[str, str] | None) -> str:
    return "".join(f"<input type=hidden name='{e(k)}' value='{e(v)}'>" for k, v in (fields or {}).items())


def button(action: str, label: str, fields: dict[str, str] | None = None, *, kind: str = "") -> str:
    style = f" class='{e(kind)}'" if kind else ""
    return (f"<form class=inline method=post action='{e(action)}'>{hidden(fields)}"
            f"<button type=submit{style}>{e(label)}</button></form>")


def confirm(action: str, label: str, warning: str, fields: dict[str, str] | None = None) -> str:
    """A destructive form: the box must be ticked (by the browser, and the
    server checks ``confirm=yes`` too)."""
    return (f"<form class=stack method=post action='{e(action)}'>{hidden(fields)}<p>{e(warning)}</p>"
            "<label class=check><input type=checkbox name=confirm value=yes required> I understand</label>"
            f"<div><button type=submit class=danger>{e(label)}</button></div></form>")


def text_input(name: str, label: str, value: str = "", *, hint: str = "", required: bool = False,
               maxlength: int = 200, placeholder: str = "") -> str:
    extra = (" required" if required else "") + (f" placeholder='{e(placeholder)}'" if placeholder else "")
    note = f"<span class=hint>{e(hint)}</span>" if hint else ""
    return (f"<label>{e(label)}<input type=text name='{e(name)}' value='{e(value)}' maxlength={maxlength}{extra}>"
            f"{note}</label>")


def select(name: str, label: str, options: Sequence[tuple[str, str]], selected: str | None = None, *,
           hint: str = "") -> str:
    """``options`` are ``(value, text)``."""
    items = "".join(f"<option value='{e(v)}'{' selected' if v == selected else ''}>{e(t)}</option>"
                    for v, t in options)
    note = f"<span class=hint>{e(hint)}</span>" if hint else ""
    return f"<label>{e(label)}<select name='{e(name)}'>{items}</select>{note}</label>"


def checkboxes(name: str, options: Sequence[tuple[str, str]], checked: Iterable[str]) -> str:
    """``options`` are ``(value, text)``; the text is shown as code."""
    on = set(checked)
    return "".join(f"<label class=check><input type=checkbox name='{e(name)}' value='{e(v)}'"
                   f"{' checked' if v in on else ''}> {code(t)}</label>" for v, t in options)


def flash(message: str | None, kind: str = "note") -> str:
    return f"<p class={e(kind)}>{e(message)}</p>" if message else ""


def _nav(base: str, nav: Nav, current: str) -> str:
    parts = []
    for section, links in nav:
        if not links:
            continue
        if section:
            parts.append(f"<p>{e(section)}</p>")
        for path, label in links:
            on = " class=on" if path == current else ""
            parts.append(f"<a href='{e(base)}/{e(path)}'{on}>{e(label)}</a>")
    return "<nav>" + "".join(parts) + "</nav>"


def page(title: str, body: str, *, base: str, who: str | None = None, nav: Nav = (), current: str = "",
         status: int = 200, extra_head: str = "") -> HTMLResponse:
    """A page. Signed in (``who``), it has the navigation beside it."""
    if who is not None:
        aside = (f"<aside><div class=brand>gatehouse-issuer <span>admin</span></div>{_nav(base, nav, current)}"
                 f"<div class=who>Signed in as {code(who)}"
                 f"{button(base + '/sign-out', 'Sign out', kind='small')}</div></aside>")
        content = f"<div class=shell>{aside}<main>{body}</main></div>"
    else:
        content = f"<div class=center>{body}</div>"
    html = (f"<!doctype html><html lang=en><head><meta charset=utf-8>"
            f"<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<meta name=referrer content=no-referrer>{extra_head}<title>{e(title)} · gatehouse-issuer</title>"
            f"<style>{_CSS}</style></head><body>{content}</body></html>")
    return HTMLResponse(html, status_code=status, headers=dict(HEADERS))


def error(message: str, *, base: str, who: str | None = None, nav: Nav = (), status: int = 400) -> HTMLResponse:
    body = f"<h1>Can't do that</h1><p class=err>{e(message)}</p><p><a href='{e(base)}/'>Back to the overview</a></p>"
    return page("Can't do that", body if who is not None else card(body), base=base, who=who, nav=nav, status=status)


def redirect(location: str) -> Response:
    headers = {k: v for k, v in HEADERS.items() if k != "Content-Security-Policy"}
    return RedirectResponse(location, status_code=303, headers=headers)
