"""The admin UI's policy pages (decisions B54 to B57): the resource catalog,
permission sets, groups, the history of changes, and importing resources
from a database's schema.

Everyone with ``policy.any.read`` sees them. With ``policy: store`` and
``policy.any.manage``, every page has its editor: each form makes one change
to the newest revision (:class:`~.policy_admin.PolicyAdmin`). With ``policy:
yaml``, they are read-only, and a schema import prints the YAML to paste.
"""

from __future__ import annotations

import dataclasses
import re
from typing import TYPE_CHECKING

import yaml
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from ...permissions import SCOPES, MalformedPermission, Pattern, PermissionSet, is_name
from ..policy import MAX_DESCRIPTION, Named, Policy, Resource, describe_changes, parse_policy, shown
from ..schema_import import Proposal, SchemaReadError, merged, propose, read_tables, unimported
from ..values import ConfigError
from .caller import Caller, Refused
from .ui_pages import (ago, badge, button, card, checkboxes, code, codes, confirm, e, redirect, select, table,
                       text_input)
from .ui_people import what_they_may_do

if TYPE_CHECKING:
    from .ui import Form, Ui

__all__ = ["describe_pattern", "routes"]

_SCOPE_WORDS = {"own": "their own", "org": "their org's", "any": "any", "*": "any"}
#: An import form can carry a few fields for each of up to 500 tables.
IMPORT_FORM_BYTES = 512 * 1024
IMPORT_FORM_FIELDS = 6000


def describe_pattern(p: Pattern) -> str:
    """``-order.own.read.cost`` → "Denies read of the cost field on their own order"."""
    verb = "Denies" if p.deny else "Allows"
    action = "every action" if p.action == "*" else p.action
    resource = "every resource" if p.resource == "*" else p.resource
    scope = _SCOPE_WORDS[p.scope]
    field = "" if p.field == "*" else f" of the {p.field} field"
    target = f"{scope} {resource}" if p.resource != "*" else f"{resource} ({scope})"
    return f"{verb} {action}{field} on {target}"


def split_names(text: str | None) -> list[str]:
    """Names typed into a box, one per line or separated by commas or spaces."""
    return [n for n in re.split(r"[\s,]+", text or "") if n]


def routes(ui: Ui) -> list[Route]:
    issuer = ui.issuer
    admin = ui.service.policy
    base = ui.base

    def editing(caller: Caller) -> bool:
        return admin.may_manage(caller)

    def read_only_note(view_in_store: bool, what: str) -> str:
        if view_in_store:
            return ""
        return (f"<p class=muted>Read-only: {e(what)} live in the YAML (config as code). Set "
                "<code>policy: store</code> (with <code>membership: store</code>) to edit them here.</p>")

    def linked(kind: str, name: str) -> str:
        return f"<a href='{e(ui.url(kind, name))}'>{code(name)}</a>"

    def made_from(revision: int) -> str:
        """The revision a whole-object form shows, so saving it can't undo a
        change saved after the page was opened."""
        return f"<input type=hidden name=revision value='{e(revision)}'>"

    def revision_of(form: Form) -> int:
        value = ui.one(form, "revision") or ""
        if not value.isdigit() or len(value) > 18:
            raise Refused(400, "invalid_request", "the form doesn't say which revision it was made from; reload it")
        return int(value)

    # --- the catalog ----------------------------------------------------------------------------

    def resource_form(action_url: str, resource: Resource | None, revision: int = 0) -> str:
        r = resource
        scope_boxes = checkboxes("scope", [(s, s) for s in SCOPES], r.scopes if r else SCOPES)
        fields = list(r.fields) if r else []
        choices = [("", "none")] + [(f, f) for f in fields]
        owner = select("owner_field", "Field that decides own", choices, r.owner_field if r else "",
                       hint="What permits(owner=...) reads") if r else ""
        org = select("org_field", "Field that decides org", choices, r.org_field if r else "",
                     hint="What permits(org=...) reads") if r else ""
        name = "" if r else text_input("name", "Name", required=True, maxlength=63,
                                       hint="Lower-case letters, digits and _: the first part of a permission.")
        return (f"<form class=stack method=post action='{e(action_url)}'>{name}{made_from(revision) if r else ''}"
                + text_input("description", "Description", r.description if r else "", maxlength=MAX_DESCRIPTION)
                + f"<fieldset><legend>Scopes that apply</legend>{scope_boxes}"
                "<span class=hint>own ⊆ org ⊆ any. A record nobody owns has no own.</span></fieldset>"
                f"<label>Actions<textarea name=actions rows=2>{e(' '.join(r.actions) if r else 'read create update delete')}"
                "</textarea><span class=hint>Separated by spaces, commas or new lines.</span></label>"
                f"<label>Fields<textarea name=fields rows=3>{e(' '.join(fields))}</textarea>"
                "<span class=hint>The fields a field-level rule may name, such as cost in "
                "-order.own.read.cost.</span></label>"
                + (f"<div class=row>{owner}{org}</div>" if r else "")
                + "<div><button type=submit class=primary>Save</button></div></form>")

    async def resources(request: Request, caller: Caller) -> Response:
        view = admin.view(caller)
        policy = view.policy
        rows = []
        for name, r in sorted(policy.catalog.resources.items()):
            fields = codes(r.fields[:6], none="none") + (f" <span class=muted>+{len(r.fields) - 6}</span>"
                                                          if len(r.fields) > 6 else "")
            rows.append((linked("resources", name) + (f"<div class='muted small'>{e(r.description)}</div>"
                                                       if r.description else ""),
                         codes(r.scopes), codes(r.actions, none="none"), fields,
                         codes(policy.uses(name), none="none")))
        builtin = table(["Resource", "Scopes", "Actions", "What it is"], [
            (code(r.name), codes(r.scopes), codes(r.actions), e(r.description))
            for r in policy.catalog.every.values() if r.builtin])
        intro = ("Patterns must name what the catalog has: a typo such as <code>-ordr.own.read.cost</code> is "
                 "refused rather than denying nothing." if policy.catalog.enabled else
                 "No catalog yet, so any pattern that parses is accepted. Add the resources your services have "
                 "(or import them from a database) and patterns are checked against them from then on.")
        actions = f"<a href='{e(ui.url('import'))}'>Import from a database</a>"
        parts = [ui.done(request), f"<div class=head><div><h1>Resources</h1><p class=lead>{intro}</p></div>"
                 f"<div>{actions}</div></div>", read_only_note(view.in_store, "the catalog and the rest of the policy")]
        parts.append(card(table(["Resource", "Scopes", "Actions", "Fields", "Used by"], rows,
                                empty="No resources yet.")))
        if editing(caller):
            parts.append(card(resource_form(f"{base}/resources/new", None), "Add a resource"))
        parts.append(card(f"<details><summary>The issuer's own resources (always there)</summary>{builtin}</details>"))
        return ui.render(caller, "Resources", "".join(parts), current="resources")

    async def resource_page(request: Request, caller: Caller) -> Response:
        name = request.path_params["name"]
        view = admin.view(caller)
        resource = view.policy.catalog.every.get(name)
        if resource is None:
            raise Refused(404, "not_found", "no such resource")
        rows = [("Scopes", codes(resource.scopes)), ("Actions", codes(resource.actions, none="none")),
                ("Fields", codes(resource.fields, none="none")),
                ("Decides own", code(resource.owner_field) if resource.owner_field else "—"),
                ("Decides org", code(resource.org_field) if resource.org_field else "—")]
        snippet = "\n".join(f"can_{a} = {resource.permits_call(a)}" for a in resource.actions)
        users = view.policy.uses(name)
        parts = [ui.done(request), f"<h1>Resource {code(name)}"
                 + (f" {badge('built in')}" if resource.builtin else "") + "</h1>"
                 + (f"<p class=lead>{e(resource.description)}</p>" if resource.description else ""),
                 card(table(["", ""], rows))]
        if resource.actions:
            parts.append(card("<p class=muted>In an mcp-gatehouse server, these policies check each action against "
                              "the loaded record:</p>"
                              f"<pre>from gatehouse_issuer.gatehouse import permits\n\n{e(snippet)}</pre>",
                              "Use it in code"))
        parts.append(card(" ".join(linked("permission-sets", s) for s in users) or
                          "<p class=muted>No permission set names it yet.</p>", "Used by"))
        if editing(caller) and not resource.builtin:
            parts.append(card(resource_form(f"{base}/resources/{_q(name)}/save", resource, view.revision), "Edit"))
            parts.append(card(confirm(f"{base}/resources/{_q(name)}/delete", "Remove this resource",
                                      "It can only go once no permission set names it."), "Remove",
                              kind="danger-zone"))
        return ui.render(caller, f"Resource {name}", "".join(parts), current="resources")

    def resource_from(form: Form, name: str) -> Resource:
        scopes = tuple(s for s in SCOPES if s in ui.many(form, "scope"))
        resource = {"description": (ui.one(form, "description") or "").strip(), "scopes": list(scopes),
                    "actions": split_names(ui.one(form, "actions")), "fields": split_names(ui.one(form, "fields"))}
        for key in ("owner_field", "org_field"):
            value = (ui.one(form, key) or "").strip()
            if value:
                resource[key] = value
        try:
            return parse_policy({"resources": {name: resource}}).catalog.resources[name]
        except ConfigError as exc:
            raise Refused(400, "invalid_request", str(exc)) from None

    async def create_resource(request: Request, caller: Caller, form: Form) -> Response:
        name = (ui.one(form, "name") or "").strip()
        await admin.put_resource(caller, resource_from(form, name), create=True)
        return redirect(ui.url("resources", name, done="saved"))

    async def save_resource(request: Request, caller: Caller, form: Form) -> Response:
        name = request.path_params["name"]
        await admin.put_resource(caller, resource_from(form, name), create=False, expected=revision_of(form))
        return redirect(ui.url("resources", name, done="saved"))

    async def delete_resource(request: Request, caller: Caller, form: Form) -> Response:
        ui.confirmed(form)
        await admin.delete_resource(caller, request.path_params["name"])
        return redirect(ui.url("resources", done="removed"))

    # --- importing from a database -------------------------------------------------------------------

    async def import_page(request: Request, caller: Caller) -> Response:
        view = admin.view(caller)
        sources = issuer.config.schema_sources
        chosen = request.query_params.get("source")
        parts = ["<h1>Import from a database</h1><p class=lead>Read a database's tables and columns (never its rows) "
                 "and add them to the catalog: each table a resource, its columns its fields.</p>"]
        if not sources:
            example = ("schema_sources:\n  app:\n    postgres: postgresql://catalog_reader@db.internal/app"
                       "   # no password here\n    schema: public\n  local:\n    sqlite: ./app.db")
            parts.append(card("<p>No databases are named yet. Add them to the issuer's YAML, then restart it. The "
                              "password comes from <code>PGPASSWORD</code> or <code>~/.pgpass</code>, never the "
                              "file, and a role that can only read the schema is enough.</p>"
                              f"<pre>{e(example)}</pre>", "Name a database"))
            return ui.render(caller, "Import", "".join(parts), current="resources")
        if chosen not in sources:
            rows = [(code(n), e(s.describe()),
                     f"<a href='{e(ui.url('import', source=n))}'>Read its schema</a>")
                    for n, s in sorted(sources.items())]
            parts.append(card(table(["Source", "Where", ""], rows), "Choose a database"))
            return ui.render(caller, "Import", "".join(parts), current="resources")
        source = sources[chosen]
        try:
            tables = await issuer.db(read_tables, source)
        except SchemaReadError as exc:
            raise Refused(502, "schema_unreadable", str(exc)) from None
        proposals = propose(tables, view.policy.catalog)
        left_out = unimported(tables, view.policy.catalog)
        parts.append(f"<p>From {code(chosen)}: {e(source.describe())}. {len(proposals)} table"
                     f"{'s' if len(proposals) != 1 else ''}. Untick what you don't want; names, actions and the "
                     "fields that decide own and org can be changed here, the rest afterwards.</p>")
        if left_out:
            parts.append(card("<p>Not imported: add these by hand under Resources if you need them.</p>"
                              + table(["Table", "Why"], [(code(t), e(why)) for t, why in left_out]),
                              "Tables left out"))
        if not proposals:
            if not left_out:
                parts.append(card("<p class=muted>No tables or views this role can see.</p>"))
            return ui.render(caller, "Import", "".join(parts), current="resources")
        used = view.policy.named(c for _, c in issuer.base_directory.ceilings())
        rows = [proposal_row(i, p, used) for i, p in enumerate(proposals)]
        submit = ("<button type=submit class=primary>Add to the catalog</button>" if editing(caller) else
                  "<button type=submit>Show as YAML</button><span class=hint>The catalog is in the YAML: this "
                  "prints a resources: section to paste into it.</span>")
        if view.in_store and not editing(caller):
            submit = "<p class=muted>Adding them needs policy.any.manage.</p>"
        parts.append(f"<form method=post action='{e(base)}/import'>"
                     f"<input type=hidden name=source value='{e(chosen)}'>"
                     + card(table(["", "Table", "Resource", "Actions", "Own", "Org", "Fields"], rows))
                     + f"<div>{submit}</div></form>")
        return ui.render(caller, "Import", "".join(parts), current="resources")

    def proposal_row(i: int, p: Proposal, used: dict[str, Named]) -> tuple[str, ...]:
        key = str(i)
        kept = used.get(p.name)
        extra = sorted((kept.actions - set(p.actions)) | (kept.fields - set(p.fields))) if kept else []
        if p.existing is not None:
            status = badge(f"adds {len(p.new_fields)} field(s)", "warn") if p.new_fields or p.new_actions \
                else badge("up to date")
        else:
            status = badge("new", "ok")
        checked = " checked" if p.existing is None or p.new_fields or p.new_actions else ""
        choices = [("", "none")] + [(f, f) for f in p.fields]
        actions = checkboxes(f"actions.{key}", [(a, a) for a in ("read", "create", "update", "delete")], p.actions)
        fields = codes(p.fields, none="none")
        if p.skipped:
            fields += f"<div class='muted small'>Skipped (not a usable name): {e(', '.join(p.skipped))}</div>"
        if extra:
            fields += (f"<div class='muted small'>Also keeps {e(', '.join(extra))}: permission sets or the YAML's "
                       "ceilings already use them on this name.</div>")
        return (f"<input type=checkbox name=t value='{e(key)}'{checked}>"
                f"<input type=hidden name='table.{e(key)}' value='{e(p.table)}'>",
                f"{code(p.table)}<div>{badge('view') if p.view else ''} {status}</div>",
                f"<input type=text name='name.{e(key)}' value='{e(p.name)}' maxlength=63>",
                actions, _bare_select(f"owner.{key}", choices, p.owner_field or ""),
                _bare_select(f"org.{key}", choices, p.org_field or ""), fields)

    async def run_import(request: Request, caller: Caller, form: Form) -> Response:
        view = admin.view(caller)
        chosen = ui.one(form, "source") or ""
        source = issuer.config.schema_sources.get(chosen)
        if source is None:
            raise Refused(400, "invalid_request", "no such schema source")
        try:
            tables = await issuer.db(read_tables, source)
        except SchemaReadError as exc:
            raise Refused(502, "schema_unreadable", str(exc)) from None
        by_table = {p.table: p for p in propose(tables, view.policy.catalog)}
        used = view.policy.named(c for _, c in issuer.base_directory.ceilings())
        picked: list[Resource] = []
        names: set[str] = set()
        for key in ui.many(form, "t"):
            table_name = ui.one(form, f"table.{key}") or ""
            proposal = by_table.get(table_name)
            if proposal is None:
                raise Refused(409, "conflict", f"{table_name!r} isn't in the schema any more; read it again")
            name = (ui.one(form, f"name.{key}") or "").strip()
            if not is_name(name):
                raise Refused(400, "invalid_request", f"{table_name}: {name!r} must be lower-case letters, digits "
                                                      "and _")
            if name in names:
                raise Refused(400, "invalid_request", f"two tables would both be the resource {name!r}")
            names.add(name)
            existing = view.policy.catalog.every.get(name)
            if existing is not None and existing.builtin:
                raise Refused(400, "invalid_request", f"{name!r} is one of the issuer's own resources")
            actions = tuple(a for a in ui.many(form, f"actions.{key}") if is_name(a))
            owner = (ui.one(form, f"owner.{key}") or "") or None
            org = (ui.one(form, f"org.{key}") or "") or None
            for value in (owner, org):
                if value is not None and value not in proposal.fields:
                    raise Refused(400, "invalid_request", f"{table_name}: {value!r} isn't one of its columns")
            proposal = dataclasses.replace(proposal, existing=view.policy.catalog.resources.get(name))
            picked.append(merged(proposal, name=name, actions=actions, owner_field=owner, org_field=org,
                                 used=used.get(name)))
        if not picked:
            raise Refused(400, "invalid_request", "tick at least one table")
        if not view.in_store:
            document = {"resources": {r.name: r.to_document() for r in picked}}
            text = yaml.safe_dump(document, sort_keys=False, default_flow_style=None, width=100)
            body = ("<h1>Resources as YAML</h1><p class=lead>Paste this into the issuer's YAML, under "
                    "<code>resources:</code>, merging with what's there. It reloads when the file changes.</p>"
                    + card(f"<pre>{e(text)}</pre>"))
            return ui.render(caller, "Import", body, current="resources")
        await admin.import_resources(caller, picked, source=chosen, expected=view.revision)
        return redirect(ui.url("resources", done="imported"))

    # --- permission sets -----------------------------------------------------------------------------

    async def permission_sets(request: Request, caller: Caller) -> Response:
        view = admin.view(caller)
        policy = view.policy
        rows = [(linked("permission-sets", name), e(len(ps.grants)), e(len(ps.denials)),
                 codes(policy.groups_with(name), none="no group"))
                for name, ps in sorted(policy.permission_sets.items())]
        parts = [ui.done(request), "<h1>Permission sets</h1><p class=lead>Named lists of grants and denials. Groups "
                 "hold sets, and members hold groups. A denial always wins.</p>",
                 read_only_note(view.in_store, "permission sets"),
                 card(table(["Permission set", "Grants", "Denials", "In groups"], rows, empty="No permission sets."))]
        if editing(caller):
            parts.append(card(
                f"<form class=stack method=post action='{e(base)}/permission-sets/new'>"
                + text_input("name", "Name", required=True, maxlength=128, hint="Letters, digits and . _ : @ -")
                + "<label>Patterns (optional)<textarea name=patterns rows=3></textarea>"
                "<span class=hint>One per line, such as order.own.read or -order.own.read.cost. You can add them "
                "one by one afterwards.</span></label><div><button type=submit class=primary>Create</button></div>"
                "</form>", "Add a permission set"))
        return ui.render(caller, "Permission sets", "".join(parts), current="permission-sets")

    def builder(name: str, policy: Policy, picked: str | None) -> str:
        """Add one pattern: pick a resource (a GET, so no JavaScript is
        needed), then its scope, action and field."""
        here = ui.url("permission-sets", name)
        action = f"{base}/permission-sets/{_q(name)}/add"
        catalog = policy.catalog
        if not catalog.enabled:
            return (f"<form method=post action='{e(action)}' class=row>"
                    + text_input("pattern", "Pattern", required=True, maxlength=300, placeholder="order.own.read",
                                 hint="[-]resource.scope.action[.field]; with a catalog, the portal builds these.")
                    + "<button type=submit class=primary>Add</button></form>")
        resources = [(r, r) for r in sorted(catalog.resources)] + \
            [(r, f"{r} (the issuer's)") for r, res in catalog.every.items() if res.builtin] + [("*", "* (every resource)")]
        step1 = (f"<form method=get action='{e(here)}' class=row>"
                 + select("resource", "1. Resource", resources, picked) + "<button>Choose</button></form>")
        if picked is None or (picked != "*" and picked not in catalog.every):
            return step1
        if picked == "*":
            scopes, actions, fields = list(SCOPES), sorted({a for r in catalog.every.values() for a in r.actions}), \
                sorted({f for r in catalog.every.values() for f in r.fields})
        else:
            r = catalog.every[picked]
            scopes, actions, fields = list(r.scopes), list(r.actions), list(r.fields)
        step2 = (f"<form method=post action='{e(action)}' class=row><input type=hidden name=resource value='{e(picked)}'>"
                 + select("effect", "2. Grant or deny", [("grant", "Grant"), ("deny", "Deny")])
                 + select("scope", "Scope", [(s, s) for s in scopes] + [("*", "* (any)")], scopes[0] if scopes else "*",
                          hint="own ⊆ org ⊆ any: the narrowest that will do")
                 + select("action", "Action", [("*", "* (every action)")] + [(a, a) for a in actions],
                          actions[0] if actions else "*")
                 + select("field", "Field", [("*", "every field")] + [(f, f) for f in fields], "*")
                 + "<button type=submit class=primary>Add</button></form>")
        return step1 + step2

    async def set_page(request: Request, caller: Caller) -> Response:
        name = request.path_params["name"]
        view = admin.view(caller)
        policy = view.policy
        ps = policy.permission_sets.get(name)
        if ps is None:
            raise Refused(404, "not_found", "no such permission set")
        can_edit = editing(caller)
        rows = []
        every = [Pattern.parse(t) for t in ps.to_claim()]
        for i, p in enumerate(every):
            text = str(p)
            remove = button(f"{base}/permission-sets/{_q(name)}/remove", "Remove", {"pattern": text}, kind="small") \
                if can_edit else ""
            # Another of the same polarity covers it (of two that cover each other, the first is kept).
            covered = next((q for j, q in enumerate(every) if j != i and q.deny == p.deny and q.subsumes(p)
                            and (not p.subsumes(q) or j < i)), None)
            meaning = e(describe_pattern(p)) + (f"<div class='muted small'>Redundant: {code(shown(str(q)))} already "
                                                "covers it.</div>" if (q := covered) is not None else "")
            rows.append((badge("deny", "bad") if p.deny else badge("grant", "ok"), code(shown(text)), meaning, remove))
        groups = policy.groups_with(name)
        parts = [ui.done(request), f"<h1>Permission set {code(name)}</h1><p class=lead>In "
                 + (" ".join(linked("groups", g) for g in groups) if groups else "no group yet") + ".</p>",
                 read_only_note(view.in_store, "permission sets"),
                 card(table(["", "Pattern", "Meaning", ""], rows, empty="No patterns: it grants nothing."), "Patterns")]
        if can_edit:
            parts.append(card(builder(name, policy, request.query_params.get("resource")), "Add a pattern"))
        parts.append(card(what_they_may_do(ui, ps.simplified()), "What it allows"))
        if can_edit:
            text = "\n".join(shown(t) for t in ps.to_claim())
            parts.append(card(f"<details><summary>Change every pattern at once</summary>"
                              f"<form class=stack method=post action='{e(base)}/permission-sets/{_q(name)}/save'>"
                              f"{made_from(view.revision)}"
                              f"<label>Patterns, one per line<textarea name=patterns rows=8>{e(text)}</textarea></label>"
                              "<div><button type=submit class=primary>Save</button></div></form></details>"))
            parts.append(card(confirm(f"{base}/permission-sets/{_q(name)}/delete", "Delete this permission set",
                                      "It can only go once no group holds it."), "Delete", kind="danger-zone"))
        return ui.render(caller, f"Permission set {name}", "".join(parts), current="permission-sets")

    def patterns_from(text: str | None) -> list[str]:
        lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
        try:
            return PermissionSet.from_claim(lines).to_claim()
        except MalformedPermission as exc:
            raise Refused(400, "invalid_request", str(exc)) from None

    async def create_set(request: Request, caller: Caller, form: Form) -> Response:
        name = (ui.one(form, "name") or "").strip()
        await admin.put_set(caller, name, patterns_from(ui.one(form, "patterns")), create=True)
        return redirect(ui.url("permission-sets", name, done="saved"))

    async def save_set(request: Request, caller: Caller, form: Form) -> Response:
        name = request.path_params["name"]
        await admin.put_set(caller, name, patterns_from(ui.one(form, "patterns")), create=False,
                            expected=revision_of(form))
        return redirect(ui.url("permission-sets", name, done="saved"))

    async def add_pattern(request: Request, caller: Caller, form: Form) -> Response:
        name = request.path_params["name"]
        typed = ui.one(form, "pattern")
        if typed is not None:
            pattern = typed.strip()
        else:
            parts = [ui.one(form, k) or "" for k in ("resource", "scope", "action", "field")]
            pattern = ("-" if ui.one(form, "effect") == "deny" else "") + ".".join(parts)
        await admin.add_pattern(caller, name, pattern)
        resource = ui.one(form, "resource")
        query = {"done": "saved", **({"resource": resource} if resource else {})}
        return redirect(ui.url("permission-sets", name, **query))

    async def remove_pattern(request: Request, caller: Caller, form: Form) -> Response:
        name = request.path_params["name"]
        await admin.remove_pattern(caller, name, ui.one(form, "pattern") or "")
        return redirect(ui.url("permission-sets", name, done="removed"))

    async def delete_set(request: Request, caller: Caller, form: Form) -> Response:
        ui.confirmed(form)
        await admin.delete_set(caller, request.path_params["name"])
        return redirect(ui.url("permission-sets", done="removed"))

    # --- groups ----------------------------------------------------------------------------------

    def group_members(caller: Caller, group: str) -> list[str]:
        """The members of ``group`` the caller may see (``member.<scope>.read``)."""
        return sorted(m.id for m in ui.service.list_members(caller) if group in m.groups)

    def group_form(action_url: str, policy: Policy, name: str | None, revision: int = 0) -> str:
        sets = policy.groups.get(name, ()) if name else ()
        boxes = checkboxes("set", [(s, s) for s in sorted(policy.permission_sets)], sets) or \
            "<p class=muted>No permission sets yet.</p>"
        flag = " checked" if name and name in policy.assignable else ""
        name_field = made_from(revision) if name else text_input("name", "Name", required=True, maxlength=128)
        return (f"<form class=stack method=post action='{e(action_url)}'>{name_field}"
                f"<fieldset><legend>Permission sets</legend>{boxes}</fieldset>"
                f"<label class=check><input type=checkbox name=assignable value=yes{flag}> Assignable: admins who "
                "manage members may put people in it</label>"
                "<div><button type=submit class=primary>Save</button></div></form>")

    async def groups(request: Request, caller: Caller) -> Response:
        view = admin.view(caller)
        policy = view.policy
        rows = [(linked("groups", g), codes(sets, none="no sets"),
                 badge("assignable", "ok") if g in policy.assignable else badge("not assignable"),
                 f"<span class=num>{len(group_members(caller, g))}</span>")
                for g, sets in sorted(policy.groups.items())]
        parts = [ui.done(request), "<h1>Groups</h1><p class=lead>What members hold. A member's permissions are the "
                 "union of their groups' sets, with every denial winning.</p>",
                 read_only_note(view.in_store, "groups"),
                 card(table(["Group", "Permission sets", "", "Members you see"], rows, empty="No groups."))]
        if editing(caller):
            parts.append(card(group_form(f"{base}/groups/new", policy, None), "Add a group"))
        return ui.render(caller, "Groups", "".join(parts), current="groups")

    async def group_page(request: Request, caller: Caller) -> Response:
        name = request.path_params["name"]
        view = admin.view(caller)
        policy = view.policy
        if name not in policy.groups:
            raise Refused(404, "not_found", "no such group")
        in_group = group_members(caller, name)
        shown = " ".join(linked("members", m) for m in in_group[:100]) + \
            (f" <span class=muted>and {len(in_group) - 100} more</span>" if len(in_group) > 100 else "")
        parts = [ui.done(request), f"<h1>Group {code(name)} "
                 + (badge("assignable", "ok") if name in policy.assignable else badge("not assignable")) + "</h1>",
                 read_only_note(view.in_store, "groups"),
                 card(" ".join(linked("permission-sets", s) for s in policy.groups[name]) or
                      "<p class=muted>No sets: it grants nothing.</p>", "Permission sets"),
                 card(what_they_may_do(ui, policy.permissions_for([name])), "What it allows"),
                 card(shown or "<p class=muted>Nobody you may see is in it.</p>",
                      f"Members you may see ({len(in_group)})")]
        if editing(caller):
            parts.append(card(group_form(f"{base}/groups/{_q(name)}/save", policy, name, view.revision), "Edit"))
            parts.append(card(confirm(f"{base}/groups/{_q(name)}/delete", "Delete this group",
                                      "It can only go once nobody is in it."), "Delete", kind="danger-zone"))
        return ui.render(caller, f"Group {name}", "".join(parts), current="groups")

    async def create_group(request: Request, caller: Caller, form: Form) -> Response:
        name = (ui.one(form, "name") or "").strip()
        await admin.put_group(caller, name, ui.many(form, "set"), assignable=ui.one(form, "assignable") == "yes",
                              create=True)
        return redirect(ui.url("groups", name, done="saved"))

    async def save_group(request: Request, caller: Caller, form: Form) -> Response:
        name = request.path_params["name"]
        await admin.put_group(caller, name, ui.many(form, "set"), assignable=ui.one(form, "assignable") == "yes",
                              create=False, expected=revision_of(form))
        return redirect(ui.url("groups", name, done="saved"))

    async def delete_group(request: Request, caller: Caller, form: Form) -> Response:
        ui.confirmed(form)
        await admin.delete_group(caller, request.path_params["name"])
        return redirect(ui.url("groups", done="removed"))

    # --- history -------------------------------------------------------------------------------

    async def history(request: Request, caller: Caller) -> Response:
        revisions = await admin.revisions(caller, limit=200)
        now = issuer.now()
        rows = [(f"<a href='{e(ui.url('history', str(r.revision)))}'>#{e(r.revision)}</a>", ago(r.saved_at, now),
                 code(r.saved_by), e(r.summary)) for r in revisions]
        body = (ui.done(request) + "<h1>History</h1><p class=lead>Every change to the policy, newest first. Any "
                "revision can be restored, as a new one.</p>"
                + card(table(["Revision", "When", "By", "What changed"], rows, empty="No changes yet.")))
        return ui.render(caller, "History", body, current="history")

    async def revision_page(request: Request, caller: Caller) -> Response:
        try:
            number = int(request.path_params["revision"])
        except ValueError:
            raise Refused(404, "not_found", "no such revision") from None
        found, before = await admin.revision(caller, number)
        newest = admin.editable().current()[0]
        if before is not None:
            lines = describe_changes(before.body, found.body)
        elif number == 1:
            lines = describe_changes({}, found.body)
        else:
            lines = ["(the revision before it is no longer kept)"]
        text = yaml.safe_dump(dict(found.body), sort_keys=False, default_flow_style=None, width=100)
        parts = [f"<h1>Revision #{e(number)}" + (f" {badge('current', 'ok')}" if number == newest else "") + "</h1>"
                 f"<p class=lead>By {code(found.saved_by)}, {ago(found.saved_at, issuer.now())}: "
                 f"{e(found.summary)}</p>",
                 card("<ul>" + "".join(f"<li>{e(line)}</li>" for line in lines) + "</ul>", "What changed"),
                 card(f"<details><summary>The whole policy at this revision</summary><pre>{e(text)}</pre></details>")]
        if editing(caller) and number != newest:
            parts.append(card(confirm(f"{base}/history/{number}/restore", "Restore this revision",
                                      "This saves revision " + str(number) + " again as a new revision, undoing "
                                      "everything since. Members' tokens follow at their next refresh."),
                              "Restore", kind="danger-zone"))
        return ui.render(caller, f"Revision {number}", "".join(parts), current="history")

    async def restore(request: Request, caller: Caller, form: Form) -> Response:
        ui.confirmed(form)
        try:
            number = int(request.path_params["revision"])
        except ValueError:
            raise Refused(404, "not_found", "no such revision") from None
        await admin.restore(caller, number)
        return redirect(ui.url("history", done="restored"))

    p = "/admin/ui"
    return [
        Route(p + "/resources", ui.view(resources), methods=["GET"]),
        Route(p + "/resources/new", ui.action(create_resource), methods=["POST"]),
        Route(p + "/import", ui.view(import_page), methods=["GET"]),
        Route(p + "/import", ui.action(run_import, max_bytes=IMPORT_FORM_BYTES, max_fields=IMPORT_FORM_FIELDS),
              methods=["POST"]),
        Route(p + "/resources/{name}", ui.view(resource_page), methods=["GET"]),
        Route(p + "/resources/{name}/save", ui.action(save_resource), methods=["POST"]),
        Route(p + "/resources/{name}/delete", ui.action(delete_resource), methods=["POST"]),
        Route(p + "/permission-sets", ui.view(permission_sets), methods=["GET"]),
        Route(p + "/permission-sets/new", ui.action(create_set), methods=["POST"]),
        Route(p + "/permission-sets/{name}", ui.view(set_page), methods=["GET"]),
        Route(p + "/permission-sets/{name}/add", ui.action(add_pattern), methods=["POST"]),
        Route(p + "/permission-sets/{name}/remove", ui.action(remove_pattern), methods=["POST"]),
        Route(p + "/permission-sets/{name}/save", ui.action(save_set), methods=["POST"]),
        Route(p + "/permission-sets/{name}/delete", ui.action(delete_set), methods=["POST"]),
        Route(p + "/groups", ui.view(groups), methods=["GET"]),
        Route(p + "/groups/new", ui.action(create_group), methods=["POST"]),
        Route(p + "/groups/{name}", ui.view(group_page), methods=["GET"]),
        Route(p + "/groups/{name}/save", ui.action(save_group), methods=["POST"]),
        Route(p + "/groups/{name}/delete", ui.action(delete_group), methods=["POST"]),
        Route(p + "/history", ui.view(history), methods=["GET"]),
        Route(p + "/history/{revision}", ui.view(revision_page), methods=["GET"]),
        Route(p + "/history/{revision}/restore", ui.action(restore), methods=["POST"]),
    ]


def _q(value: str) -> str:
    import urllib.parse

    return urllib.parse.quote(value, safe="")


def _bare_select(name: str, options: list[tuple[str, str]], selected: str) -> str:
    items = "".join(f"<option value='{e(v)}'{' selected' if v == selected else ''}>{e(t)}</option>" for v, t in options)
    return f"<select name='{e(name)}'>{items}</select>"
