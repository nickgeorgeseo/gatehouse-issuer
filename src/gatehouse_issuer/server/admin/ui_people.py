"""The admin UI's people pages: members, what each may do, their sessions
and consents, and every live session (decisions B43, B54)."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ...claims import ACCESS_TOKEN_TYP, AccessTokenClaims
from ...keys import ALGORITHM, jws_signing_input
from ...permsets import PermsRef
from ..cookies import MAX_COOKIE_TOKEN
from ..membership import Member
from ..policy import shown
from .caller import Caller, Refused
from .policy_admin import matrix
from .ui_pages import ago, badge, button, card, code, codes, confirm, e, redirect, table, text_input, when

if TYPE_CHECKING:
    from ..issuer import Issuer
    from .ui import Form, Ui

__all__ = ["routes", "what_they_may_do"]

#: Where a revoke button may send the admin back to: fixed, so it can't be an open redirect.
_RETURN_TO = {"sessions"}
_LISTED_METADATA = ("name", "email")


def what_they_may_do(ui: Ui, perms: Any) -> str:
    """A table of what ``perms`` allows on each catalog resource, or the
    patterns themselves when there's no catalog to spell them out against."""
    catalog = ui.issuer.directory.catalog
    if not catalog.enabled:
        if not len(perms):
            return "<p class=muted>Nothing: none of their groups grants anything.</p>"
        return "<ul>" + "".join(f"<li>{code(shown(p))}</li>" for p in perms.to_claim()) + "</ul>"
    rows = []
    for resource, action, scopes, hidden in matrix(perms, catalog):
        cells = [f"<a href='{e(ui.url('resources', resource.name))}'>{code(resource.name)}</a>"
                 if not resource.builtin else code(resource.name), code(action)]
        for scope in ("own", "org", "any"):
            if scope not in resource.scopes:
                cells.append("<span class=muted>n/a</span>")
            else:
                cells.append("<span class=yes>✓</span>" if scope in scopes else "<span class=no>—</span>")
        cells.append(codes(hidden, none="none"))
        rows.append(cells)
    return table(["Resource", "Action", "Own", "Org", "Any", "Fields hidden"], rows,
                 empty="Nothing in the catalog: none of their groups grants anything it lists.")


def routes(ui: Ui) -> list[Route]:
    issuer = ui.issuer
    service = ui.service
    base = ui.base

    def assignable_boxes(member: Member | None) -> str:
        directory = issuer.directory
        current = set(member.groups) if member else set()
        boxes = []
        locked = "(set in the YAML)" if issuer.policy is None else "(not assignable)"
        for group in sorted(directory.groups):
            if group in directory.assignable:
                checked = " checked" if group in current else ""
                boxes.append(f"<label class=check><input type=checkbox name=group value='{e(group)}'{checked}> "
                             f"{code(group)}</label>")
            elif group in current:
                boxes.append(f"<input type=hidden name=group value='{e(group)}'>"
                             f"<p class=muted>{code(group)} {e(locked)}</p>")
        return "".join(boxes) or "<p class=muted>No groups are marked assignable.</p>"

    def member_form(action_url: str, member: Member | None, *, with_id: bool) -> str:
        id_field = text_input("id", "Member ID", required=True, maxlength=128,
                              hint="The sub of every token they get. Letters, digits and . _ : @ -") if with_id else ""
        metadata = json.dumps(dict(member.metadata), indent=1) if member else "{}"
        return (f"<form class=stack method=post action='{e(action_url)}'>{id_field}"
                + text_input("sub_from_upstream", "Upstream subject", member.upstream_subject if member else "",
                             required=True, maxlength=255,
                             hint="Their sub at the identity provider (a Firebase UID, say).")
                + text_input("org", "Org", (member.org or "") if member else "", maxlength=128,
                             hint="The org claim in their tokens; empty for none.")
                + f"<fieldset><legend>Groups</legend>{assignable_boxes(member)}</fieldset>"
                f"<label>Metadata (JSON)<textarea name=metadata rows=4>{e(metadata)}</textarea>"
                "<span class=hint>name and email, if present, are shown in the member list.</span></label>"
                "<div><button type=submit class=primary>Save</button></div></form>")

    def new_member_form(caller: Caller) -> str:
        if issuer.members is None:
            return card("<p class=muted>Members live in the YAML (config as code); set <code>membership: store</code> "
                        "to add them here.</p>")
        if not any(caller.may("member", s, "manage") for s in ("org", "any")):
            return ""
        return card(member_form(f"{base}/members/new", None, with_id=True), "Add a member")

    # --- views ----------------------------------------------------------------------------

    async def members(request: Request, caller: Caller) -> Response:
        q = request.query_params.get("q", "")[:128]
        needle = q.lower()

        def matches(m: Member) -> bool:
            listed = [str(m.metadata.get(k, "")) for k in _LISTED_METADATA]
            return any(needle in v.lower() for v in [m.id, m.upstream_subject, m.org or "", *listed])

        visible = [m for m in service.list_members(caller) if not q or matches(m)]
        rows = []
        for m in visible:
            who = " ".join(e(m.metadata[k]) for k in _LISTED_METADATA if isinstance(m.metadata.get(k), str))
            rows.append((f"<a href='{e(ui.url('members', m.id))}'>{code(m.id)}</a>"
                         + (f"<div class='muted small'>{who}</div>" if who else ""),
                         code(m.upstream_subject), code(m.org) if m.org else "—", codes(m.groups)))
        search = (f"<form method=get action='{e(base)}/members' class=row><label>Find a member "
                  f"<input type=search name=q value='{e(q)}' maxlength=128 placeholder='ID, subject, org, name or email'>"
                  "</label><button>Find</button></form>")
        count = f"{len(visible)} member" + ("" if len(visible) == 1 else "s") + (f" matching {q!r}" if q else "")
        body = (ui.done(request) + f"<div class=head><div><h1>Members</h1><p class=lead>{e(count)}</p></div></div>"
                + card(search + table(["ID", "Upstream subject", "Org", "Groups"], rows,
                                      empty="No members you may see.")) + new_member_form(caller))
        return ui.render(caller, "Members", body, current="members")

    async def member_page(request: Request, caller: Caller) -> Response:
        member_id = request.path_params["member_id"]
        member = service.get_member(caller, member_id)
        scope = caller.scope_for(member, member_id)
        here = ui.url("members", member_id)
        now = issuer.now()
        directory = issuer.directory
        perms = directory.permissions_for(member.groups).simplified()
        org = badge(f"org {member.org}") if member.org else badge("no org")
        parts = [ui.done(request), f"<div class=head><div><h1>Member {code(member.id)} {org}</h1>"
                 f"<p class=lead>Your admin rights over them are checked at scope {code(scope)}: "
                 f"{'they are you' if scope == 'own' else 'they are in your org' if scope == 'org' else 'any member'}."
                 "</p></div></div>"]
        groups = " ".join(f"<a href='{e(ui.url('groups', g))}'>{code(g)}</a>" if caller.may("policy", "any", "read")
                          else code(g) for g in member.groups) or "—"
        parts.append(card(table(["", ""], [("Upstream subject", code(member.upstream_subject)),
                                           ("Org", code(member.org) if member.org else "—"),
                                           ("Groups", groups),
                                           ("Metadata", code(json.dumps(dict(member.metadata))))])))
        parts.append(card("<p class=muted>What a first-party sign-in token lets them do now, by the catalog.</p>"
                          + what_they_may_do(ui, perms), "What they can do"))
        parts.append(card(token_preview(issuer, member), "Their token"))
        if caller.may("session", scope, "read"):
            sessions = await service.sessions(caller, member_id)
            can_revoke = caller.may("session", scope, "revoke")
            rows = [(code(s.sid), code(s.client_id), code(s.audience), ago(s.created_at, now),
                     ago(s.expires_at, now),
                     button(f"{base}/sessions/{_q(s.sid)}/revoke", "Revoke", {"member": member_id}, kind="small")
                     if can_revoke else "")
                    for s in sessions]
            extra = button(f"{here}/revoke-sessions", "Revoke every session", kind="danger") \
                if can_revoke and sessions else ""
            parts.append(card(table(["Session", "Client", "Audience", "Since", "Ends", ""], rows,
                                    empty="No live sessions.") + extra, "Sessions"))
        if caller.may("consent", scope, "read"):
            consents = await service.consents(caller, member_id)
            can_revoke = caller.may("consent", scope, "revoke")
            rows = [(code(c.client_id), code(c.resource), code(c.scope or "—"), when(c.expires_at),
                     button(f"{here}/consents/revoke", "Revoke", {"client_id": c.client_id}, kind="small")
                     if can_revoke else "")
                    for c in consents]
            parts.append(card(table(["Client", "Resource", "Scopes", "Until", ""], rows, empty="No consents."),
                              "Consents"))
        if issuer.members is not None and caller.may("member", scope, "manage"):
            parts.append(card(member_form(f"{here}/save", member, with_id=False), "Edit"))
            parts.append(card(confirm(f"{here}/delete", "Delete this member",
                                      "Deleting a member revokes every session they have. They can't sign in again "
                                      "until someone adds them back."), "Delete", kind="danger-zone"))
        return ui.render(caller, f"Member {member.id}", "".join(parts), current="members")

    async def sessions_page(request: Request, caller: Caller) -> Response:
        now = issuer.now()
        member_q = request.query_params.get("member", "")[:128]
        client_q = request.query_params.get("client", "")[:512]
        every = await service.all_sessions(caller)
        clients = sorted({s.client_id for s in every})
        shown = [s for s in every if (not member_q or member_q.lower() in s.member_id.lower())
                 and (not client_q or s.client_id == client_q)]
        directory = issuer.directory
        rows = []
        for s in shown:
            scope = caller.scope_for(directory.member(s.member_id), s.member_id)
            revoke = button(f"{base}/sessions/{_q(s.sid)}/revoke", "Revoke", {"member": s.member_id,
                                                                              "return_to": "sessions"}, kind="small") \
                if caller.may("session", scope, "revoke") else ""
            rows.append((f"<a href='{e(ui.url('members', s.member_id))}'>{code(s.member_id)}</a>", code(s.client_id),
                         code(s.audience), ago(s.created_at, now), ago(s.expires_at, now), e(s.origin), revoke))
        options = "".join(f"<option value='{e(c)}'{' selected' if c == client_q else ''}>{e(c)}</option>" for c in clients)
        filters = (f"<form method=get action='{e(base)}/sessions' class=row>"
                   f"<label>Member <input type=search name=member value='{e(member_q)}' maxlength=128></label>"
                   f"<label>Client <select name=client><option value=''>Any client</option>{options}</select></label>"
                   "<button>Filter</button></form>")
        lifetime = issuer.config.tokens.access_seconds
        body = (ui.done(request) + f"<div class=head><div><h1>Sessions</h1><p class=lead>{len(shown)} live "
                f"session{'s' if len(shown) != 1 else ''} you may see. Revoking one stops its refreshes at once; "
                f"access tokens already out last up to {lifetime // 60} min, or none at all for validators in "
                "strict mode.</p></div></div>"
                + card(filters + table(["Member", "Client", "Audience", "Since", "Ends", "How", ""], rows,
                                       empty="No live sessions.")))
        return ui.render(caller, "Sessions", body, current="sessions")

    # --- actions ----------------------------------------------------------------------------

    def member_body(form: Form) -> dict[str, Any]:
        raw = ui.one(form, "metadata") or "{}"
        try:
            metadata = json.loads(raw)
        except ValueError:
            raise Refused(400, "invalid_request", "metadata must be a JSON object") from None
        org = (ui.one(form, "org") or "").strip() or None
        return {"sub_from_upstream": (ui.one(form, "sub_from_upstream") or "").strip(),
                "groups": ui.many(form, "group"), "org": org, "metadata": metadata}

    def member_url(member_id: str, done_key: str) -> str:
        return ui.url("members", member_id, done=done_key)

    async def create_member(request: Request, caller: Caller, form: Form) -> Response:
        member_id = (ui.one(form, "id") or "").strip()
        if issuer.directory.member(member_id) is not None:
            raise Refused(409, "conflict", "a member with that ID already exists")
        await service.put_member(caller, member_id, member_body(form))
        return redirect(member_url(member_id, "saved"))

    async def save_member(request: Request, caller: Caller, form: Form) -> Response:
        member_id = request.path_params["member_id"]
        if issuer.directory.member(member_id) is None:
            raise Refused(404, "not_found", "no such member")
        await service.put_member(caller, member_id, member_body(form))
        return redirect(member_url(member_id, "saved"))

    async def delete_member(request: Request, caller: Caller, form: Form) -> Response:
        ui.confirmed(form)
        await service.delete_member(caller, request.path_params["member_id"])
        return redirect(f"{base}/members?done=deleted")

    async def revoke_sessions(request: Request, caller: Caller, form: Form) -> Response:
        member_id = request.path_params["member_id"]
        await service.revoke_member_sessions(caller, member_id)
        return redirect(member_url(member_id, "sessions"))

    async def revoke_session(request: Request, caller: Caller, form: Form) -> Response:
        member_id = await service.revoke_session(caller, request.path_params["sid"])
        if ui.one(form, "return_to") in _RETURN_TO:
            return redirect(f"{base}/sessions?done=revoked")
        return redirect(member_url(member_id, "revoked"))

    async def revoke_consent(request: Request, caller: Caller, form: Form) -> Response:
        member_id = request.path_params["member_id"]
        await service.revoke_consents(caller, member_id, ui.one(form, "client_id") or None)
        return redirect(member_url(member_id, "consents"))

    p = "/admin/ui"
    return [
        Route(p + "/members", ui.view(members), methods=["GET"]),
        Route(p + "/members/new", ui.action(create_member), methods=["POST"]),
        Route(p + "/members/{member_id}", ui.view(member_page), methods=["GET"]),
        Route(p + "/members/{member_id}/save", ui.action(save_member), methods=["POST"]),
        Route(p + "/members/{member_id}/delete", ui.action(delete_member), methods=["POST"]),
        Route(p + "/members/{member_id}/revoke-sessions", ui.action(revoke_sessions), methods=["POST"]),
        Route(p + "/members/{member_id}/consents/revoke", ui.action(revoke_consent), methods=["POST"]),
        Route(p + "/sessions", ui.view(sessions_page), methods=["GET"]),
        Route(p + "/sessions/{sid}/revoke", ui.action(revoke_session), methods=["POST"]),
    ]


def _q(value: str) -> str:
    import urllib.parse

    return urllib.parse.quote(value, safe="")


def token_preview(issuer: Issuer, member: Member) -> str:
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
            by_reference = PermsRef(directory.set_names_for(member.groups), directory.permission_set_document[0])
            ref = _size(issuer, member, aud, ["*"], by_reference, kid)
        best = inline if inline <= budget or ref is None else ref
        verdict = "fits" if inline <= budget else ("by reference" if ref is not None and ref <= budget else "too large")
        cookie = "fits" if best <= MAX_COOKIE_TOKEN else "too large"
        kinds = {"fits": "ok", "by reference": "warn", "too large": "bad"}
        rows.append((code(aud), f"{e(inline)}", e(ref if ref is not None else "—"), badge(verdict, kinds[verdict]),
                     badge(cookie, kinds[cookie])))
    perm_list = "<ul>" + "".join(f"<li>{code(shown(p))}</li>" for p in perms.to_claim()) + "</ul>" if len(perms) else \
        "<p class=muted>Nothing: none of their groups grants anything.</p>"
    return (f"<p class=muted>The patterns a first-party sign-in token holds for them now, and its size. The budget is "
            f"{e(budget)} bytes; a cookie holds {e(MAX_COOKIE_TOKEN)}.</p>{perm_list}"
            + table(["Audience", "Bytes inline", "By reference", "Bearer", "Cookie"], rows))


def _size(issuer: Issuer, member: Member, aud: str, perms: list[str], perms_ref: PermsRef | None, kid: str) -> int:
    """The exact length of a sign-in token for ``member``, encoded as
    ``sign_jwt`` encodes one (a signature is always 86 characters)."""
    now = issuer.now()
    claims = AccessTokenClaims(
        iss=issuer.config.issuer, sub=member.id, aud=aud, iat=now, exp=now + issuer.config.tokens.access_seconds,
        jti="j" * 22, client_id="c" * 16, sid="s_" + "s" * 24, perms=perms, org=member.org, dev=issuer.dev,
        perms_ref=perms_ref,
    )
    signing_input = jws_signing_input({"typ": ACCESS_TOKEN_TYP, "alg": ALGORITHM, "kid": kid}, claims.to_payload())
    return len(signing_input) + 1 + 86
