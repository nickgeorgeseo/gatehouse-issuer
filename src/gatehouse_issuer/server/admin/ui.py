"""The admin UI (decisions B41 to B43, B48, B49, B54 to B57), at
``/admin/ui/`` with ``admin_ui: true``.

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
(:class:`AdminService`), with the same permissions. The pages:

- people (:mod:`.ui_people`): members, their sessions, consents and what
  their tokens allow, every live session, and, with ``access_requests:
  true``, the sign-ins refused for having no member entry, to approve or
  dismiss (B58 to B64);
- policy (:mod:`.ui_policy`): the resource catalog, permission sets, groups
  and, with ``policy: store``, their history and the editor (B54), with
  schema import from the databases ``schema_sources`` names (B56);
- the issuer: clients, agents, audiences and scopes (``policy.any.read``,
  B48), and the signing keys (``key.any.read``), read-only.

**Pages** are escaped HTML with no JavaScript; every form is a POST checked
by ``Sec-Fetch-Site`` or ``Origin`` and answered with a redirect, and a
destructive one needs its confirmation box ticked.
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from ...csrf import CsrfRefused, check_csrf
from ..authorize.login import pkce_challenge
from ..errors import OAuthError
from ..grants import TokenRequest
from ..membership import ADMIN_UI_CLIENT
from . import AdminService, Caller, Refused, admin_audience
from ..policy import shown
from .ui_pages import Nav, ago, badge, card, code, codes, e, error, page, patterns, redirect, table, when

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["ACCESS", "REFRESH", "TRANSACTION", "Ui", "admin_ui_routes"]

ACCESS = "__Secure-gi_admin_at"
REFRESH = "__Secure-gi_admin_rt"
TRANSACTION = "__Secure-gi_admin_tx"
TRANSACTION_SECONDS = 600
MAX_FORM = 32 * 1024
MAX_FIELDS = 200
#: The transaction cookie: the state and the PKCE verifier, each 43 characters of base64url.
_TRANSACTION = re.compile(r"([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})")

#: What ``?done=`` says after a form: fixed text, so nothing from the URL is shown.
DONE = {
    "saved": "Saved.",
    "deleted": "Deleted, and every session it had was revoked.",
    "revoked": "Revoked. Refreshes stop now; access tokens already out expire within their lifetime.",
    "sessions": "Every session of this member was revoked.",
    "consents": "Consent revoked.",
    "removed": "Removed.",
    "imported": "Imported into the catalog.",
    "restored": "Restored, as a new revision.",
    "unchanged": "Nothing changed.",
    "approved": "Approved: they are a member now, and can sign in.",
    "dismissed": "Dismissed. They come back to this list if they sign in again.",
}

Handler = Callable[[Request, Caller], Awaitable[Response]]
Form = list[tuple[str, str]]


class Ui:
    """What the portal's pages share: the issuer, the admin service, the
    navigation, and the wrappers that sign an admin in and check a form."""

    def __init__(self, issuer: Issuer, limit: Callable[[Request], Response | None]) -> None:
        self.issuer = issuer
        self.service = AdminService(issuer)
        self.limit = limit
        self.audience = admin_audience(issuer.config.issuer)
        self.prefix = urllib.parse.urlsplit(issuer.config.issuer).path.rstrip("/")
        self.base = self.prefix + "/admin/ui"
        self.callback = issuer.config.issuer.rstrip("/") + "/admin/ui/callback"
        self.origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(issuer.config.issuer))

    # --- rendering -----------------------------------------------------------------------------

    def nav(self, caller: Caller) -> Nav:
        policy = caller.may("policy", "any", "read")
        in_store = self.issuer.policy is not None
        access = [("groups", "Groups"), ("permission-sets", "Permission sets"), ("resources", "Resources")]
        if in_store:
            access.append(("history", "History"))
        issuer_links = ([("policy", "Clients & agents")] if policy else []) + \
            ([("keys", "Signing keys")] if caller.may("key", "any", "read") else [])
        return (
            ("", [("", "Overview")]),
            ("People", [("members", "Members"), ("sessions", "Sessions")]
             + ([("access-requests", "Access requests")] if self.sees_access_requests(caller) else [])),
            ("Access policy", access if policy else []),
            ("Issuer", issuer_links),
        )

    def sees_access_requests(self, caller: Caller) -> bool:
        """Whether they're on (B64) and this admin may list them (``member.any.read``, B61)."""
        return self.issuer.access_requests is not None and caller.may("member", "any", "read")

    def render(self, caller: Caller, title: str, body: str, *, current: str = "", status: int = 200) -> HTMLResponse:
        return page(title, body, base=self.base, who=caller.sub, nav=self.nav(caller), current=current, status=status)

    def url(self, *parts: str, **query: str) -> str:
        path = "/".join(urllib.parse.quote(p, safe="") for p in parts)
        return f"{self.base}/{path}" + (f"?{urllib.parse.urlencode(query)}" if query else "")

    def done(self, request: Request) -> str:
        message = DONE.get(request.query_params.get("done", ""))
        return f"<p class=note>{e(message)}</p>" if message else ""

    # --- signing in --------------------------------------------------------------------------

    def set_tokens(self, response: Response, body: dict[str, Any]) -> None:
        idle, _ = self.issuer.lifetimes(self.issuer.directory.client(ADMIN_UI_CLIENT))
        response.set_cookie(ACCESS, body["access_token"], max_age=body["expires_in"], path=self.base, secure=True,
                            httponly=True, samesite="strict")
        if body.get("refresh_token"):
            response.set_cookie(REFRESH, body["refresh_token"], max_age=idle, path=self.base, secure=True,
                                httponly=True, samesite="strict")

    def clear(self, response: Response) -> None:
        for name in (ACCESS, REFRESH):
            response.delete_cookie(name, path=self.base, secure=True, httponly=True, samesite="strict")

    async def signed_in(self, request: Request, response_cookies: list[Callable[[Response], None]]) -> Caller | None:
        """The admin behind this browser, refreshing their token if it has
        expired. ``None``: not signed in (any stale cookies get cleared)."""
        token = request.cookies.get(ACCESS)
        if token:
            try:
                return await self.service.authenticate(token)
            except Refused as exc:
                if exc.status != 401:
                    raise
        refresh = request.cookies.get(REFRESH)
        if refresh:
            form = TokenRequest(params={"grant_type": "refresh_token", "refresh_token": refresh,
                                        "client_id": ADMIN_UI_CLIENT}, resources=(self.audience,))
            try:
                body = await self.issuer.token(form)
                caller = await self.service.authenticate(body["access_token"])
            except (OAuthError, Refused):
                response_cookies.append(self.clear)
                return None
            response_cookies.append(lambda r: self.set_tokens(r, body))
            return caller
        if token:
            response_cookies.append(self.clear)
        return None

    def sign_in_page(self) -> Response:
        body = card("<h1>gatehouse-issuer admin</h1><p class=lead>Manage members, sessions and access policy.</p>"
                    f"<form method=get action='{e(self.base)}/sign-in'><button class=primary>Sign in</button></form>")
        return page("Sign in", body, base=self.base, status=401)

    # --- the wrappers ----------------------------------------------------------------------------

    def view(self, fn: Handler) -> Callable[[Request], Awaitable[Response]]:
        """A page that needs a signed-in admin."""

        async def endpoint(request: Request) -> Response:
            refused = self.limit(request)
            if refused is not None:
                return refused
            cookies: list[Callable[[Response], None]] = []
            caller = None
            try:
                caller = await self.signed_in(request, cookies)
                response = self.sign_in_page() if caller is None else await fn(request, caller)
            except Refused as exc:
                response = error(exc.description, base=self.base, status=exc.status,
                                 who=caller.sub if caller else None, nav=self.nav(caller) if caller else ())
            for apply in cookies:
                apply(response)
            return response

        return endpoint

    def action(self, fn: Callable[[Request, Caller, Form], Awaitable[Response]], *, max_bytes: int = MAX_FORM,
               max_fields: int = MAX_FIELDS) -> Callable[[Request], Awaitable[Response]]:
        """A form post: same-origin only, then the same as a view."""

        async def endpoint(request: Request) -> Response:
            try:
                check_csrf("POST", request.headers, [self.origin])
            except CsrfRefused as exc:
                return error(exc.reason, base=self.base, status=403)
            try:
                form = await self.read_form(request, max_bytes, max_fields)
            except Refused as exc:
                return error(exc.description, base=self.base, status=exc.status)

            async def run(request: Request, caller: Caller) -> Response:
                return await fn(request, caller, form)

            return await self.view(run)(request)

        return endpoint

    async def read_form(self, request: Request, max_bytes: int, max_fields: int) -> Form:
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise Refused(415, "invalid_request", "send the form")
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > max_bytes:
                raise Refused(413, "invalid_request", "the form is too large")
        try:
            return urllib.parse.parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=bool(body),
                                          max_num_fields=max_fields)
        except (UnicodeDecodeError, ValueError):
            raise Refused(400, "invalid_request", "the form doesn't parse") from None

    @staticmethod
    def one(form: Form, name: str) -> str | None:
        values = [v for k, v in form if k == name]
        if len(values) > 1:
            raise Refused(400, "invalid_request", f"{name} appears more than once")
        return values[0] if values else None

    @staticmethod
    def many(form: Form, name: str) -> list[str]:
        return [v for k, v in form if k == name]

    @staticmethod
    def confirmed(form: Form) -> None:
        if Ui.one(form, "confirm") != "yes":
            raise Refused(400, "invalid_request", "tick the box to confirm, then try again")


def admin_ui_routes(issuer: Issuer, *, limit: Callable[[Request], Response | None]) -> list[Route]:
    from . import ui_people, ui_policy

    ui = Ui(issuer, limit)
    base = ui.base

    async def sign_in(request: Request) -> Response:
        refused = limit(request)
        if refused is not None:
            return refused
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        query = urllib.parse.urlencode({
            "response_type": "code", "client_id": ADMIN_UI_CLIENT, "redirect_uri": ui.callback, "state": state,
            "code_challenge": pkce_challenge(verifier), "code_challenge_method": "S256", "resource": ui.audience,
        })
        response = redirect(f"{ui.prefix}/authorize?{query}")
        response.set_cookie(TRANSACTION, f"{state}.{verifier}", max_age=TRANSACTION_SECONDS, path=base, secure=True,
                            httponly=True, samesite="lax")
        return response

    async def finish(request: Request) -> Response:
        refused = limit(request)
        if refused is not None:
            return refused

        pending = request.cookies.get(TRANSACTION, "")
        match = _TRANSACTION.fullmatch(pending)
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
                "grant_type": "authorization_code", "code": params["code"], "redirect_uri": ui.callback,
                "code_verifier": match.group(2), "client_id": ADMIN_UI_CLIENT,
            }, resources=(ui.audience,))
            try:
                body = await issuer.token(form)
            except OAuthError:
                problem = "The sign-in couldn't be completed. Sign in again."
        if body is None:
            response: Response = error(problem or "Sign-in failed.", base=base)
        else:
            # Moves on from an issuer page, so the Strict cookies go with the next request.
            response = page("Signed in", card(f"<h1>Signed in</h1><p><a href='{e(base)}/'>Continue</a></p>"),
                            base=base, extra_head=f"<meta http-equiv=refresh content='0;url={e(base)}/'>")
            ui.set_tokens(response, body)
        response.delete_cookie(TRANSACTION, path=base, secure=True, httponly=True, samesite="lax")
        return response

    async def sign_out(request: Request, caller: Caller, form: Form) -> Response:
        token = request.cookies.get(REFRESH) or request.cookies.get(ACCESS)
        if token:
            await issuer.revoke(TokenRequest(params={"token": token, "client_id": ADMIN_UI_CLIENT}))
        response = page("Signed out", card(f"<h1>Signed out</h1><p><a href='{e(base)}/sign-in'>Sign in again</a></p>"),
                        base=base)
        ui.clear(response)
        return response

    # --- the overview ---------------------------------------------------------------------------

    async def home(request: Request, caller: Caller) -> Response:
        service = ui.service
        now = issuer.now()
        members = service.list_members(caller)
        sessions = await service.all_sessions(caller)
        stats = [(len(members), "members you may see", "members"), (len(sessions), "live sessions", "sessions")]
        if ui.sees_access_requests(caller):
            stats.append((len(await service.access_requests(caller)), "access requests", "access-requests"))
        parts = [f"<h1>Overview</h1><p class=lead>Signed in as {code(caller.sub)}"
                 + (f" in org {code(caller.org)}" if caller.org else "") + ".</p>"]
        notes = []
        recent = ""
        if caller.may("policy", "any", "read"):
            view = service.policy.view(caller)
            policy = view.policy
            stats += [(len(policy.groups), "groups", "groups"), (len(policy.permission_sets), "permission sets",
                                                                 "permission-sets"),
                      (len(policy.catalog.resources), "resources in the catalog", "resources")]
            if view.in_store:
                if view.revision == 0:
                    notes.append("<p class=warn>The policy store is empty, so nobody may do anything yet. Seed it "
                                 "with <code>gatehouse-issuer policy import FILE</code>.</p>")
                revisions = await service.policy.revisions(caller, limit=5)
                rows = [(f"<a href='{e(ui.url('history', str(r.revision)))}'>#{e(r.revision)}</a>",
                         ago(r.saved_at, now), code(r.saved_by), e(r.summary)) for r in revisions]
                recent = card(table(["Revision", "When", "By", "What"], rows, empty="No changes yet."),
                              "Recent policy changes")
            elif not policy.catalog.enabled:
                notes.append("<p class=muted>No resource catalog yet: any permission that parses is accepted. "
                             f"<a href='{e(ui.url('resources'))}'>Add resources</a> to check patterns against "
                             "what your services really have.</p>")
            notes += [f"<p class=warn>{e(w)}</p>" for w in view.warnings]
        tiles = "".join(f"<a class=card href='{e(ui.url(path))}'><div class=stat>{e(n)}</div><div>{e(label)}</div></a>"
                        for n, label, path in stats)
        parts += notes + [f"<div class=grid>{tiles}</div>"]
        perms = caller.perms.simplified().to_claim()
        parts.append(card("<p class=muted>Your admin token's permissions, as your groups grant them now.</p>"
                          "<ul>" + "".join(f"<li>{code(shown(p))}</li>" for p in perms) + "</ul>", "What you may do here"))
        parts.append(recent)
        return ui.render(caller, "Overview", "".join(parts), current="")

    # --- the issuer, read-only --------------------------------------------------------------------

    async def setup(request: Request, caller: Caller) -> Response:
        view = ui.service.policy.view(caller)
        d = issuer.directory
        audiences = table(["Audience", "Sets by reference"],
                          [(code(a), "yes" if a in d.reference_audiences else "no") for a in sorted(d.audiences)])
        clients = table(["Client", "Type", "Audiences", "Scopes", "First-party"], [
            (code(cid), e(type(c).__name__.replace("Client", "").lower()),
             codes(sorted(c.audiences)), codes(sorted(c.scopes)), "yes" if getattr(c, "first_party", False) else "no")
            for cid, c in sorted(d.clients.items())])
        agents = table(["Agent", "Audience", "Resources", "Ceiling", "Needs the user's pin"], [
            (code(aid), code(a.audience), codes(sorted(a.resources)), patterns(a.ceiling.to_claim()),
             patterns(a.needs_user_pin.to_claim()))
            for aid, a in sorted(d.agents.items())])
        scopes = table(["Scope", "Ceiling"], [(code(s), patterns(c.to_claim())) for s, c in sorted(d.scope_ceilings.items())])
        groups = table(["Group", "Permission sets", "Assignable"], [
            (f"<a href='{e(ui.url('groups', g))}'>{code(g)}</a>", codes(sets), "yes" if g in d.assignable else "no")
            for g, sets in sorted(d.groups.items())])
        sets = table(["Permission set", "Patterns"], [
            (f"<a href='{e(ui.url('permission-sets', name))}'>{code(name)}</a>", patterns(ps.to_claim()))
            for name, ps in sorted(d.permission_sets.items())])
        cm = d.client_metadata
        metadata = ("<p>Off.</p>" if not cm.enabled else f"<p>On for {codes(sorted(cm.audiences))}.</p>")
        nm = d.new_members
        joining = ("<p>Off: a user who isn't a member is refused.</p>" if nm is None else table(["Setting", "Value"], [
            ("Groups", codes(list(nm.groups)) if nm.groups else "none"),
            ("Email domains", codes(sorted(nm.email_domains)) if nm.email_domains else "any, or no email"),
            ("Org from claim", code(nm.org_from_claim) if nm.org_from_claim else "none: no org")]))
        source = "the store (policy: store)" if view.in_store else "the YAML"
        warnings = "".join(f"<p class=warn>{e(w)}</p>" for w in view.warnings)
        body = (f"<h1>Clients &amp; agents</h1><p class=lead>From the YAML, read-only here. Groups and permission sets "
                f"come from {e(source)}; permission-set version {code(d.permission_set_document[0])}.</p>{warnings}"
                + card(audiences, "Audiences") + card(clients, "Clients") + card(agents, "Agents")
                + card(scopes, "OAuth scopes") + card(metadata, "Clients with a metadata document")
                + card(joining, "New members at sign-in")
                + card(groups, "Groups") + card(sets, "Permission sets"))
        return ui.render(caller, "Clients & agents", body, current="policy")

    async def keys(request: Request, caller: Caller) -> Response:
        caller.need("key", "any", "read")
        statuses = await issuer.db(issuer.keys.status, issuer.now())
        kinds = {"signing": "ok", "next": "warn", "retiring": "", "removed": "bad"}
        rows = [(code(s.kid), badge(s.state, kinds.get(s.state, "")), when(s.activate_at), when(s.retire_at),
                 when(s.unpublish_at)) for s in statuses]
        body = ("<h1>Signing keys</h1><p class=lead>Read-only: keys change through "
                "<code>gatehouse-issuer keys</code>.</p>"
                + card(table(["kid", "State", "Signs from", "Stops signing", "Leaves the JWKS"], rows)))
        return ui.render(caller, "Signing keys", body, current="keys")

    p = "/admin/ui"
    return [
        Route(p, ui.view(home), methods=["GET"]),
        Route(p + "/", ui.view(home), methods=["GET"]),
        Route(p + "/sign-in", sign_in, methods=["GET"]),
        Route(p + "/callback", finish, methods=["GET"]),
        Route(p + "/sign-out", ui.action(sign_out), methods=["POST"]),
        Route(p + "/policy", ui.view(setup), methods=["GET"]),
        Route(p + "/keys", ui.view(keys), methods=["GET"]),
        *ui_people.routes(ui),
        *ui_policy.routes(ui),
    ]
