"""The admin UI (decisions B41 to B43, B48, B49), at ``/admin/ui/`` with
``admin_ui: true``.

**Signing in** (B42). The UI is a built-in first-party client,
``gatehouse-issuer-admin``. ``/admin/ui/sign-in`` starts the authorization
code flow with PKCE at the issuer's own ``/authorize`` (so an admin signs in
the way ``upstream.login`` says), and ``/admin/ui/callback`` swaps the code
for an ``<issuer>/admin`` token and a refresh token. Both are kept in
``HttpOnly``, ``Secure``, ``SameSite=Strict`` cookies scoped to the UI's
path, and the server refreshes them. The pending sign-in (its ``state`` and
PKCE verifier) is a 10-minute ``SameSite=Lax`` cookie, since the way back from
the identity provider is a cross-site navigation, and the callback ends on
an issuer page that moves on to the UI, which carries the Strict cookies.

**What an admin may do** is exactly what the admin API lets them
(:class:`AdminService`), with the same permissions. The read-only policy
view needs ``policy.any.read`` and the keys view ``key.any.read`` (B48).

**Pages** are escaped HTML with no JavaScript; every form is a POST checked
by ``Sec-Fetch-Site`` or ``Origin`` and answered with a redirect.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import urllib.parse
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ...claims import AccessTokenClaims
from ...csrf import CsrfRefused, check_csrf
from ...keys import b64url
from ..cookies import MAX_COOKIE_TOKEN
from ..errors import OAuthError
from ..grants import TokenRequest
from ..membership import ADMIN_UI_CLIENT, Member
from . import AdminService, _Caller, _Refused, admin_audience
from .ui_pages import button, code, e, error, page, redirect, table, when

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["ACCESS", "REFRESH", "TRANSACTION", "admin_ui_routes"]

ACCESS = "__Secure-gi_admin_at"
REFRESH = "__Secure-gi_admin_rt"
TRANSACTION = "__Secure-gi_admin_tx"
TRANSACTION_SECONDS = 600
MAX_FORM = 32 * 1024
_SECRET = r"[A-Za-z0-9_-]{43}"

_DONE = {
    "saved": "Saved.",
    "deleted": "Deleted, and every session it had was revoked.",
    "revoked": "Revoked.",
    "sessions": "Every session of this member was revoked.",
    "consents": "Consent revoked.",
}


def _secret() -> str:
    return secrets.token_urlsafe(32)


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def admin_ui_routes(issuer: Issuer, *, limit: Callable[[Request], Response | None]) -> list[Route]:
    service = AdminService(issuer)
    audience = admin_audience(issuer.config.issuer)
    prefix = urllib.parse.urlsplit(issuer.config.issuer).path.rstrip("/")
    base = prefix + "/admin/ui"
    callback = issuer.config.issuer.rstrip("/") + "/admin/ui/callback"
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(issuer.config.issuer))

    # --- cookies --------------------------------------------------------------------------

    def set_tokens(response: Response, body: dict[str, Any]) -> None:
        idle, _ = issuer.lifetimes(issuer.directory.client(ADMIN_UI_CLIENT))
        response.set_cookie(ACCESS, body["access_token"], max_age=body["expires_in"], path=base, secure=True,
                            httponly=True, samesite="strict")
        if body.get("refresh_token"):
            response.set_cookie(REFRESH, body["refresh_token"], max_age=idle, path=base, secure=True, httponly=True,
                                samesite="strict")

    def clear(response: Response) -> None:
        for name in (ACCESS, REFRESH):
            response.delete_cookie(name, path=base, secure=True, httponly=True, samesite="strict")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    async def signed_in(request: Request, response_cookies: list[Callable[[Response], None]]) -> _Caller | None:
        """The admin behind this browser, refreshing their token if it has
        expired. ``None``: not signed in (any stale cookies get cleared)."""
        token = request.cookies.get(ACCESS)
        if token:
            try:
                return await service.authenticate(token)
            except _Refused as exc:
                if exc.status != 401:
                    raise
        refresh = request.cookies.get(REFRESH)
        if refresh:
            form = TokenRequest(params={"grant_type": "refresh_token", "refresh_token": refresh,
                                        "client_id": ADMIN_UI_CLIENT}, resources=(audience,), client_ip=client_ip(request))
            try:
                body = await issuer.token(form)
                caller = await service.authenticate(body["access_token"])
            except (OAuthError, _Refused):
                response_cookies.append(clear)
                return None
            response_cookies.append(lambda r: set_tokens(r, body))
            return caller
        if token:
            response_cookies.append(clear)
        return None

    Handler = Callable[[Request, _Caller], Awaitable[Response]]

    def view(fn: Handler) -> Callable[[Request], Awaitable[Response]]:
        """A page that needs a signed-in admin."""

        async def endpoint(request: Request) -> Response:
            refused = limit(request)
            if refused is not None:
                return refused
            cookies: list[Callable[[Response], None]] = []
            try:
                caller = await signed_in(request, cookies)
                if caller is None:
                    response = sign_in_page()
                else:
                    response = await fn(request, caller)
            except _Refused as exc:
                response = error(exc.description, base=base, status=exc.status)
            for apply in cookies:
                apply(response)
            return response

        return endpoint

    def action(fn: Callable[[Request, _Caller, list[tuple[str, str]]], Awaitable[Response]]):
        """A form post: same-origin only, then the same as a view."""

        async def endpoint(request: Request) -> Response:
            try:
                check_csrf("POST", {k.lower(): v for k, v in request.headers.items()}, [origin])
            except CsrfRefused as exc:
                return error(exc.reason, base=base, status=403)
            try:
                form = await read_form(request)
            except _Refused as exc:
                return error(exc.description, base=base, status=exc.status)

            async def run(request: Request, caller: _Caller) -> Response:
                return await fn(request, caller, form)

            return await view(run)(request)

        return endpoint

    async def read_form(request: Request) -> list[tuple[str, str]]:
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise _Refused(415, "invalid_request", "send the form")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > MAX_FORM:
                raise _Refused(413, "invalid_request", "the form is too large")
        try:
            return urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=bool(body),
                                          max_num_fields=200)
        except (UnicodeDecodeError, ValueError):
            raise _Refused(400, "invalid_request", "the form doesn't parse") from None

    def one(form: list[tuple[str, str]], name: str) -> str | None:
        values = [v for k, v in form if k == name]
        if len(values) > 1:
            raise _Refused(400, "invalid_request", f"{name} appears more than once")
        return values[0] if values else None

    def done(request: Request) -> str:
        message = _DONE.get(request.query_params.get("done", ""))
        return f"<p class=note>{e(message)}</p>" if message else ""

    # --- signing in and out -------------------------------------------------------------------

    def sign_in_page() -> Response:
        body = ("<h1>gatehouse-issuer admin</h1><p>Sign in to manage members, sessions and consents.</p>"
                f"<p><a href='{e(base)}/sign-in'>Sign in</a></p>")
        return page("Sign in", body, base=base, status=401)

    async def sign_in(request: Request) -> Response:
        refused = limit(request)
        if refused is not None:
            return refused
        state, verifier = _secret(), _secret()
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": ADMIN_UI_CLIENT, "redirect_uri": callback, "state": state,
            "code_challenge": _challenge(verifier), "code_challenge_method": "S256", "resource": audience,
        })
        response = redirect(f"{prefix}/authorize?{query}")
        response.set_cookie(TRANSACTION, f"{state}.{verifier}", max_age=TRANSACTION_SECONDS, path=base, secure=True,
                            httponly=True, samesite="lax")
        return response

    async def finish(request: Request) -> Response:
        refused = limit(request)
        if refused is not None:
            return refused
        import re

        pending = request.cookies.get(TRANSACTION, "")
        match = re.fullmatch(f"({_SECRET})\\.({_SECRET})", pending)
        params = request.query_params
        problem = None
        if match is None:
            problem = "This sign-in has expired, or began in another browser. Sign in again."
        elif not secrets.compare_digest(params.get("state", ""), match.group(1)):
            problem = "This sign-in doesn't match the one this browser started. Sign in again."
        elif params.get("iss") != issuer.config.issuer:
            problem = "The answer didn't come from this issuer (RFC 9207). Sign in again."
        elif params.get("error"):
            problem = "Sign-in was refused." if params.get("error") == "access_denied" else "Sign-in failed."
        elif not params.get("code"):
            problem = "No authorization code came back. Sign in again."
        body: dict[str, Any] | None = None
        if problem is None and match is not None:
            form = TokenRequest(params={
                "grant_type": "authorization_code", "code": params["code"], "redirect_uri": callback,
                "code_verifier": match.group(2), "client_id": ADMIN_UI_CLIENT,
            }, resources=(audience,), client_ip=client_ip(request))
            try:
                body = await issuer.token(form)
            except OAuthError:
                problem = "The sign-in couldn't be completed. Sign in again."
        if body is None:
            response: Response = error(problem or "Sign-in failed.", base=base)
        else:
            # Moves on from an issuer page, so the Strict cookies go with the next request.
            response = page("Signed in", f"<h1>Signed in</h1><p><a href='{e(base)}/'>Continue</a></p>", base=base,
                            extra_head=f"<meta http-equiv=refresh content='0;url={e(base)}/'>")
            set_tokens(response, body)
        response.delete_cookie(TRANSACTION, path=base, secure=True, httponly=True, samesite="lax")
        return response

    async def sign_out(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        token = request.cookies.get(REFRESH) or request.cookies.get(ACCESS)
        if token:
            await issuer.revoke(TokenRequest(params={"token": token, "client_id": ADMIN_UI_CLIENT},
                                             client_ip=client_ip(request)))
        response = page("Signed out", f"<h1>Signed out</h1><p><a href='{e(base)}/sign-in'>Sign in again</a></p>",
                        base=base)
        clear(response)
        return response

    # --- views ----------------------------------------------------------------------------

    async def home(request: Request, caller: _Caller) -> Response:
        perms = caller.token.perms.to_claim()
        body = (f"<h1>Signed in as {code(caller.sub)}</h1>"
                f"<p class=muted>Org: {code(caller.org) if caller.org else 'none'}. "
                "What this token allows here:</p><ul>" + "".join(f"<li>{code(p)}</li>" for p in perms) + "</ul>")
        return page("Admin", body, base=base, who=caller.sub)

    async def members(request: Request, caller: _Caller) -> Response:
        q = request.query_params.get("q", "")
        visible = [m for m in service.list_members(caller)
                   if not q or q.lower() in m.id.lower() or q.lower() in m.upstream_subject.lower()]
        rows = [(f"<a href='{e(base)}/members/{e(urllib.parse.quote(m.id, safe=''))}'>{code(m.id)}</a>",
                 code(m.upstream_subject), code(m.org) if m.org else "—", ", ".join(code(g) for g in m.groups) or "—")
                for m in visible]
        search = (f"<form method=get action='{e(base)}/members'><label>Find a member "
                  f"<input type=text name=q value='{e(q)}' maxlength=128></label><button>Find</button></form>")
        body = (f"<h1>Members</h1>{search}"
                + table(["ID", "Upstream subject", "Org", "Groups"], rows, empty="No members you may see.")
                + new_member_form(caller))
        return page("Members", body, base=base, who=caller.sub)

    def assignable_boxes(member: Member | None) -> str:
        directory = issuer.directory
        current = set(member.groups) if member else set()
        boxes = []
        for group in sorted(directory.groups):
            if group in directory.assignable:
                checked = " checked" if group in current else ""
                boxes.append(f"<label><input type=checkbox name=group value='{e(group)}'{checked}> {code(group)}</label>")
            elif group in current:
                boxes.append(f"<input type=hidden name=group value='{e(group)}'>"
                             f"<p class=muted>{code(group)} (set in the YAML)</p>")
        return "".join(boxes) or "<p class=muted>No groups are marked assignable.</p>"

    def member_form(action_url: str, member: Member | None, *, with_id: bool) -> str:
        id_field = "<label>Member ID <input type=text name=id required maxlength=128></label>" if with_id else ""
        metadata = json.dumps(dict(member.metadata), indent=1) if member else "{}"
        return (f"<form method=post action='{e(action_url)}'>{id_field}"
                f"<label>Upstream subject <input type=text name=sub_from_upstream required maxlength=255 "
                f"value='{e(member.upstream_subject if member else '')}'></label>"
                f"<label>Org <input type=text name=org maxlength=128 value='{e(member.org or '') if member else ''}'></label>"
                f"<p>Groups</p>{assignable_boxes(member)}"
                f"<label>Metadata (JSON) <textarea name=metadata rows=4>{e(metadata)}</textarea></label>"
                "<button type=submit>Save</button></form>")

    def new_member_form(caller: _Caller) -> str:
        if issuer.members is None:
            return "<p class=muted>Members live in the YAML (config as code); set <code>membership: store</code> to add them here.</p>"
        if not any(caller.perms.allows_action("member", s, "manage") for s in ("org", "any")):
            return ""
        return "<h2>Add a member</h2>" + member_form(f"{base}/members/new", None, with_id=True)

    async def member_page(request: Request, caller: _Caller) -> Response:
        member_id = request.path_params["member_id"]
        member = service.get_member(caller, member_id)
        scope = caller.scope_for(member, member_id)
        quoted = urllib.parse.quote(member_id, safe="")
        here = f"{base}/members/{quoted}"
        parts = [done(request), f"<h1>Member {code(member.id)}</h1>",
                 table(["", ""], [("Upstream subject", code(member.upstream_subject)),
                                  ("Org", code(member.org) if member.org else "—"),
                                  ("Groups", ", ".join(code(g) for g in member.groups) or "—"),
                                  ("Metadata", code(json.dumps(dict(member.metadata))))])]
        parts.append("<h2>Their token</h2>" + token_preview(member))
        if caller.perms.allows_action("session", scope, "read"):
            sessions = await service.sessions(caller, member_id)
            can_revoke = caller.perms.allows_action("session", scope, "revoke")
            rows = [(code(s.sid), code(s.client_id), code(s.audience), when(s.created_at), when(s.expires_at),
                     button(f"{base}/sessions/{urllib.parse.quote(s.sid, safe='')}/revoke", "Revoke",
                            {"member": member_id}) if can_revoke else "")
                    for s in sessions]
            parts.append("<h2>Sessions</h2>" + table(["Session", "Client", "Audience", "Since", "Ends", ""], rows,
                                                      empty="No live sessions."))
            if can_revoke and sessions:
                parts.append(button(f"{here}/revoke-sessions", "Revoke every session"))
        if caller.perms.allows_action("consent", scope, "read"):
            consents = await service.consents(caller, member_id)
            can_revoke = caller.perms.allows_action("consent", scope, "revoke")
            rows = [(code(c.client_id), code(c.resource), code(c.scope or "—"), when(c.expires_at),
                     button(f"{here}/consents/revoke", "Revoke", {"client_id": c.client_id}) if can_revoke else "")
                    for c in consents]
            parts.append("<h2>Consents</h2>" + table(["Client", "Resource", "Scopes", "Until", ""], rows,
                                                      empty="No consents."))
        if issuer.members is not None and caller.perms.allows_action("member", scope, "manage"):
            parts.append("<h2>Edit</h2>" + member_form(f"{here}/save", member, with_id=False))
            parts.append("<h2>Delete</h2><p class=warn>Deleting a member revokes every session they have.</p>"
                         + button(f"{here}/delete", "Delete this member"))
        return page(f"Member {member.id}", "".join(parts), base=base, who=caller.sub)

    def token_preview(member: Member) -> str:
        """The member's permissions, and how big a sign-in token for each
        audience would be, against the budget and the cookie limit (B43)."""
        directory = issuer.directory
        perms = directory.permissions_for(member.groups).simplified()
        budget = issuer.config.tokens.max_bytes
        try:
            kid = issuer.keys.signer(issuer.now()).kid
        except Exception:  # noqa: BLE001 - no signing key: sizes are still close enough
            kid = "x" * 43
        rows = []
        for aud in sorted(directory.audiences):
            inline = _size(issuer, member, aud, perms.to_claim(), None, kid)
            ref = None
            if aud in directory.reference_audiences:
                ref = _size(issuer, member, aud, ["*"], {"sets": list(directory.set_names_for(member.groups)),
                                                         "v": directory.permission_set_document[0]}, kid)
            best = inline if inline <= budget or ref is None else ref
            verdict = "fits" if inline <= budget else ("by reference" if ref is not None and ref <= budget else "too large")
            cookie = "fits" if best <= MAX_COOKIE_TOKEN else "too large"
            rows.append((code(aud), e(inline), e(ref if ref is not None else "—"), e(verdict), e(cookie)))
        perm_list = "<ul>" + "".join(f"<li>{code(p)}</li>" for p in perms.to_claim()) + "</ul>" if len(perms) else \
            "<p class=muted>Nothing: none of their groups grants anything.</p>"
        return (f"<p class=muted>What a first-party sign-in token holds for them now. The budget is {e(budget)} bytes; "
                f"a cookie holds {e(MAX_COOKIE_TOKEN)}.</p>{perm_list}"
                + table(["Audience", "Bytes inline", "By reference", "Bearer", "Cookie"], rows))

    async def policy(request: Request, caller: _Caller) -> Response:
        caller._need("policy", "any", "read")
        d = issuer.directory
        audiences = table(["Audience", "Sets by reference"],
                          [(code(a), "yes" if a in d.reference_audiences else "no") for a in sorted(d.audiences)])
        clients = table(["Client", "Type", "Audiences", "Scopes", "First-party"], [
            (code(cid), e(type(c).__name__.replace("Client", "").lower()),
             ", ".join(code(a) for a in sorted(c.audiences)), ", ".join(code(s) for s in sorted(c.scopes)) or "—",
             "yes" if getattr(c, "first_party", False) else "no")
            for cid, c in sorted(d.clients.items())])
        agents = table(["Agent", "Audience", "Resources", "Ceiling"], [
            (code(aid), code(a.audience), ", ".join(code(r) for r in sorted(a.resources)),
             ", ".join(code(p) for p in a.ceiling.to_claim()))
            for aid, a in sorted(d.agents.items())])
        groups = table(["Group", "Permission sets", "Assignable"], [
            (code(g), ", ".join(code(s) for s in sets), "yes" if g in d.assignable else "no")
            for g, sets in sorted(d.groups.items())])
        sets = table(["Permission set", "Patterns"], [
            (code(name), ", ".join(code(p) for p in ps.to_claim()) or "—") for name, ps in sorted(d.permission_sets.items())])
        scopes = table(["Scope", "Ceiling"], [
            (code(s), ", ".join(code(p) for p in c.to_claim()) or "—") for s, c in sorted(d.scope_ceilings.items())])
        cm = d.client_metadata
        metadata = ("<p>Off.</p>" if not cm.enabled else
                    f"<p>On for {', '.join(code(a) for a in sorted(cm.audiences))}.</p>")
        body = (f"<h1>Policy</h1><p class=muted>From the YAML, read-only here. Version {code(d.permission_set_document[0])}.</p>"
                f"<h2>Audiences</h2>{audiences}<h2>Clients</h2>{clients}<h2>Agents</h2>{agents}"
                f"<h2>Groups</h2>{groups}<h2>Permission sets</h2>{sets}<h2>Scopes</h2>{scopes}"
                f"<h2>Clients with a metadata document</h2>{metadata}")
        return page("Policy", body, base=base, who=caller.sub)

    async def keys(request: Request, caller: _Caller) -> Response:
        caller._need("key", "any", "read")
        statuses = await issuer.db(issuer.keys.status, issuer.now())
        rows = [(code(s.kid), e(s.state), when(s.activate_at), when(s.retire_at), when(s.unpublish_at)) for s in statuses]
        body = ("<h1>Signing keys</h1><p class=muted>Read-only: keys change through <code>gatehouse-issuer keys</code>.</p>"
                + table(["kid", "State", "Signs from", "Stops signing", "Leaves the JWKS"], rows))
        return page("Keys", body, base=base, who=caller.sub)

    # --- actions ----------------------------------------------------------------------------

    def member_body(form: list[tuple[str, str]]) -> dict[str, Any]:
        raw = one(form, "metadata") or "{}"
        try:
            metadata = json.loads(raw)
        except ValueError:
            raise _Refused(400, "invalid_request", "metadata must be a JSON object") from None
        org = (one(form, "org") or "").strip() or None
        return {"sub_from_upstream": (one(form, "sub_from_upstream") or "").strip(),
                "groups": [v for k, v in form if k == "group"], "org": org, "metadata": metadata}

    def member_url(member_id: str, done_key: str) -> str:
        return f"{base}/members/{urllib.parse.quote(member_id, safe='')}?done={done_key}"

    async def create_member(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        member_id = (one(form, "id") or "").strip()
        if issuer.directory.member(member_id) is not None:
            raise _Refused(409, "conflict", "a member with that ID already exists")
        await service.put_member(caller, member_id, member_body(form))
        return redirect(member_url(member_id, "saved"))

    async def save_member(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        member_id = request.path_params["member_id"]
        if issuer.directory.member(member_id) is None:
            raise _Refused(404, "not_found", "no such member")
        await service.put_member(caller, member_id, member_body(form))
        return redirect(member_url(member_id, "saved"))

    async def delete_member(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        await service.delete_member(caller, request.path_params["member_id"])
        return redirect(f"{base}/members?done=deleted")

    async def revoke_sessions(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        member_id = request.path_params["member_id"]
        await service.revoke_member_sessions(caller, member_id)
        return redirect(member_url(member_id, "sessions"))

    async def revoke_session(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        member_id = await service.revoke_session(caller, request.path_params["sid"])
        return redirect(member_url(member_id, "revoked"))

    async def revoke_consent(request: Request, caller: _Caller, form: list[tuple[str, str]]) -> Response:
        member_id = request.path_params["member_id"]
        await service.revoke_consents(caller, member_id, one(form, "client_id") or None)
        return redirect(member_url(member_id, "consents"))

    p = "/admin/ui"
    return [
        Route(p, view(home), methods=["GET"]),
        Route(p + "/", view(home), methods=["GET"]),
        Route(p + "/sign-in", sign_in, methods=["GET"]),
        Route(p + "/callback", finish, methods=["GET"]),
        Route(p + "/sign-out", action(sign_out), methods=["POST"]),
        Route(p + "/members", view(members), methods=["GET"]),
        Route(p + "/members/new", action(create_member), methods=["POST"]),
        Route(p + "/members/{member_id}", view(member_page), methods=["GET"]),
        Route(p + "/members/{member_id}/save", action(save_member), methods=["POST"]),
        Route(p + "/members/{member_id}/delete", action(delete_member), methods=["POST"]),
        Route(p + "/members/{member_id}/revoke-sessions", action(revoke_sessions), methods=["POST"]),
        Route(p + "/members/{member_id}/consents/revoke", action(revoke_consent), methods=["POST"]),
        Route(p + "/sessions/{sid}/revoke", action(revoke_session), methods=["POST"]),
        Route(p + "/policy", view(policy), methods=["GET"]),
        Route(p + "/keys", view(keys), methods=["GET"]),
    ]


def _size(issuer: Issuer, member: Member, aud: str, perms: list[str], perms_ref: dict[str, Any] | None, kid: str) -> int:
    """The exact length of a sign-in token for ``member``, encoded as
    ``sign_jwt`` encodes one (a signature is always 86 characters)."""
    now = issuer.now()
    claims = AccessTokenClaims(
        iss=issuer.config.issuer, sub=member.id, aud=aud, iat=now, exp=now + issuer.config.tokens.access_seconds,
        jti="j" * 22, client_id="c" * 16, sid="s_" + "s" * 24, perms=perms, org=member.org, dev=issuer.dev,
        perms_ref=perms_ref,
    )
    header = b64url(json.dumps({"typ": "at+jwt", "alg": "ES256", "kid": kid}, separators=(",", ":")).encode())
    payload = b64url(json.dumps(claims.to_payload(), separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    return len(header) + 1 + len(payload) + 1 + 86
