"""The admin API (decision B19): members, sessions and consents, over JSON.

Who may call it: anyone holding one of this issuer's own access tokens for
the audience ``<issuer>/admin``, which must be listed in ``audiences``. A
person signs in to an admin front end like any other front end; automation
uses ``client_credentials``. Each request also checks the token's session
is still live, so revoking an admin takes effect at once.

What a caller may do is a permission in the same language as everything
else, with the scope taken from the member the request is about: ``own``
for yourself, ``org`` for a member of your token's ``org``, ``any`` for the
rest:

======================================== ===================================
``GET    /admin/members``                 ``member.<scope>.read`` (filtered)
``GET    /admin/members/{id}``            ``member.<scope>.read``
``PUT    /admin/members/{id}``            ``member.<scope>.manage``
``DELETE /admin/members/{id}``            ``member.<scope>.manage``; ends its sessions
``GET    /admin/sessions?member=ID``      ``session.<scope>.read``
``DELETE /admin/sessions/{sid}``          ``session.<scope>.revoke``
``POST   /admin/members/{id}/revoke``     ``session.<scope>.revoke``: every session
``GET    /admin/consents?member=ID``      ``consent.<scope>.read``
``DELETE /admin/consents/{id}``           ``consent.<scope>.revoke`` (``?client_id=`` for one)
``GET    /admin/policy``                  ``policy.any.read``: catalog, sets, groups
``PUT    /admin/policy``                  ``policy.any.manage``: all three, and ``revision``
``GET    /admin/policy/revisions``        ``policy.any.read``: who changed what
``GET    /admin/access-requests``         ``member.any.read``: refused sign-ins
``POST   /admin/access-requests/{id}/approve`` as ``PUT /admin/members/{id}``
``DELETE /admin/access-requests/{id}``    ``member.any.manage``: dismiss
======================================== ===================================

Members can be written only with ``membership: store``; with members in
the YAML, the API reads them and refuses writes (config as code). The
policy (the catalog, groups and permission sets, B54) can be written only
with ``policy: store``, a whole document at a time, naming the revision it
replaces (409 if another save got in first). Clients, agents, audiences and
OAuth scopes are never written here, a member can only be put in groups
marked ``assignable``, and keys stay CLI-only. Every write is audited with
``by`` naming the admin.

With ``access_requests: true`` (decisions B58 to B64), the sign-ins refused
for having no member entry are listed for an admin to approve, which creates
the member with the request's upstream subject and the ID, groups, org and
metadata the body names (checked exactly as ``PUT /admin/members/{id}``,
judged by the org chosen), or dismiss.
"""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Mapping

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ...validator import InvalidToken
from ..membership import Member, ServiceClient
from ..store import AccessRequest, AccessRequestStore
from ..values import ID
from .caller import Caller, Refused
from .policy_admin import PolicyAdmin

if TYPE_CHECKING:
    from ..issuer import Issuer

__all__ = ["ADMIN_PATH", "AdminService", "Caller", "Refused", "admin_audience", "admin_enabled", "admin_routes"]

ADMIN_PATH = "/admin"
MAX_BODY = 32 * 1024
#: A whole policy (B54) can be larger: up to 500 resources, each with its fields.
MAX_POLICY_BODY = 1024 * 1024
_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def admin_audience(issuer_url: str) -> str:
    return issuer_url.rstrip("/") + ADMIN_PATH


def _json(body: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers=_HEADERS)


def _member_json(m: Member) -> dict[str, Any]:
    return {"id": m.id, "sub_from_upstream": m.upstream_subject, "groups": list(m.groups), "org": m.org,
            "metadata": dict(m.metadata)}


def _access_request_json(r: AccessRequest) -> dict[str, Any]:
    return {"id": r.id, "upstream_issuer": r.upstream_issuer, "sub_from_upstream": r.upstream_subject,
            "email": r.email, "email_verified": r.email_verified, "name": r.name, "client_id": r.client_id,
            "first_seen": r.first_seen, "last_seen": r.last_seen, "attempts": r.attempts}


#: How approving a request is said in the audit trail (B63).
APPROVED = "approved from an access request"


class AdminService:
    """What the admin API does, apart from HTTP: the JSON routes and the
    admin UI (B41) both call it, so they make the same checks. Every method
    raises :class:`Refused` with the HTTP status the API answers."""

    def __init__(self, issuer: Issuer) -> None:
        self.issuer = issuer
        self.audience = admin_audience(issuer.config.issuer)
        self.policy = PolicyAdmin(issuer)
        """The catalog, permission sets, groups and their history (B54)."""

    async def authenticate(self, token: str) -> Caller:
        issuer = self.issuer
        try:
            verified = await issuer.own_validator(self.audience).averify(token)
        except InvalidToken as exc:
            raise Refused(401, "invalid_token", exc.reason) from None
        if verified.act is not None:
            raise Refused(403, "insufficient_scope", "an agent or a third-party client can't use the admin API")
        session = await issuer.db(issuer.sessions.session, verified.claims["sid"])
        directory = issuer.directory
        if session is not None:
            member = directory.member(verified.subject)
            if not session.live(issuer.now()) or member is None:
                raise Refused(401, "invalid_token", "the session behind this token has ended")
            groups = member.groups
        else:
            client = directory.client(verified.subject)
            if not isinstance(client, ServiceClient):
                raise Refused(401, "invalid_token", "the session behind this token has ended")
            groups = client.groups
        # What the token says, cut to what the caller's groups grant now: an
        # admin who loses a permission loses it here at once, not when the
        # token expires (a demoted admin could otherwise re-grant themselves).
        return Caller(verified, directory.permissions_for(groups))

    def writable(self) -> Any:
        if self.issuer.members is None:
            raise Refused(409, "invalid_request",
                           "members live in the YAML (config as code); set membership: store to manage them here")
        return self.issuer.members

    # --- members -----------------------------------------------------------------------

    def list_members(self, caller: Caller) -> list[Member]:
        everyone = list(self.issuer.directory.members.values())
        visible = [m for m in everyone if caller.perms.allows_action("member", caller.scope_for(m, m.id), "read")]
        return sorted(visible, key=lambda m: m.id)

    def get_member(self, caller: Caller, member_id: str) -> Member:
        member = self.issuer.directory.member(member_id)
        caller.require("member", "read", member, member_id)
        if member is None:
            raise Refused(404, "not_found", "no such member")
        return member

    async def put_member(self, caller: Caller, member_id: str, body: Mapping[str, Any], *,
                         reason: str | None = None, create_only: bool = False) -> tuple[Member, bool]:
        """Create or replace a member; with ``create_only``, refuse (409) if
        the ID is taken, checked in the write itself when the store can."""
        issuer = self.issuer
        store = self.writable()
        new = self.check_member(caller, member_id, body)
        taken = Refused(409, "conflict", "a member with that ID already exists; approving only adds a new one")
        if create_only and issuer.directory.member(member_id) is not None:
            raise taken
        write = getattr(store, "create_member", None) if create_only else None
        try:
            created = await issuer.db(write or store.put_member, new, now=issuer.now())
        except ValueError as exc:
            raise Refused(409, "conflict", str(exc)) from None
        if write is not None and not created:
            raise taken
        if issuer.access_requests is not None:
            # They're a member now, however they were added (B64's defaults).
            await issuer.db(issuer.access_requests.delete_access_requests_for, new.upstream_subject)
        issuer.record("member_saved", outcome="ok", by=caller.by, sub=member_id,
                      reason=reason or ("created" if created else "replaced"))
        return new, created

    def check_member(self, caller: Caller, member_id: str, body: Mapping[str, Any]) -> Member:
        """The member ``body`` describes, after every check saving it makes
        (the fields, the caller's rights over it, assignable groups), but
        written nowhere."""
        issuer = self.issuer
        if not ID.fullmatch(member_id):
            raise Refused(400, "invalid_request", "a member ID is letters, digits and . _ : @ -, up to 128")
        extra = set(body) - {"sub_from_upstream", "groups", "org", "metadata"}
        if extra:
            raise Refused(400, "invalid_request", f"unknown field {sorted(extra)[0]!r}")
        upstream = body.get("sub_from_upstream")
        if not isinstance(upstream, str) or not upstream or len(upstream) > 255:
            raise Refused(400, "invalid_request", "sub_from_upstream must be the member's subject at the upstream")
        groups = body.get("groups", [])
        if not isinstance(groups, list) or not all(isinstance(g, str) for g in groups) or len(set(groups)) != len(groups):
            raise Refused(400, "invalid_request", "groups must be a list of group names, each once")
        org = body.get("org")
        if org is not None and (not isinstance(org, str) or not org or len(org) > 128):
            raise Refused(400, "invalid_request", "org must be a non-empty string")
        metadata = body.get("metadata", {})
        if not isinstance(metadata, dict) or len(json.dumps(metadata)) > 4096:
            raise Refused(400, "invalid_request", "metadata must be a JSON object of at most 4 KB")

        directory = issuer.directory
        existing = directory.member(member_id)
        new = Member(member_id, upstream, tuple(groups), org, MappingProxyType(metadata))
        if existing is None:
            caller.require_destination(new)
        else:
            caller.require("member", "manage", existing, member_id)
            if new.org != existing.org:
                caller.require_destination(new)
        for group in groups:
            if group not in directory.groups:
                raise Refused(400, "invalid_request", f"no group named {group!r}")
            had = existing is not None and group in existing.groups
            if group not in directory.assignable and not had:
                raise Refused(403, "insufficient_scope", self._not_assignable(group))
        if existing is not None:
            for group in set(existing.groups) - set(groups):
                if group not in directory.assignable:
                    raise Refused(403, "insufficient_scope", self._not_assignable(group))
        if member_id in directory.service_client_ids():
            # Its tokens would carry the client's sub (B74), whether saved or
            # approved. The same words as a taken member ID, so the refusal
            # doesn't name a client.
            raise Refused(409, "conflict", "that member ID is taken")
        return new

    async def delete_member(self, caller: Caller, member_id: str) -> int:
        issuer = self.issuer
        store = self.writable()
        member = issuer.directory.member(member_id)
        caller.require("member", "manage", member, member_id)
        if member is None:
            raise Refused(404, "not_found", "no such member")
        for group in member.groups:
            if group not in issuer.directory.assignable:
                raise Refused(403, "insufficient_scope", f"this member is in {group!r}: " + self._not_assignable(group))
        await issuer.db(store.delete_member, member_id)
        sids = await issuer.db(issuer.sessions.revoke_member, member_id, "member deleted by an administrator",
                               now=issuer.now())
        issuer.record("member_deleted", outcome="ok", by=caller.by, sub=member_id, count=len(sids))
        return len(sids)

    def _not_assignable(self, group: str) -> str:
        if self.issuer.policy is not None:
            return f"group {group!r} isn't assignable; a policy admin can mark it assignable"
        return f"group {group!r} isn't assignable here; it's set in the YAML"

    # --- sessions ----------------------------------------------------------------------

    async def all_sessions(self, caller: Caller) -> list[Any]:
        """Every live session the caller may see (``session.<scope>.read``
        for its member), newest first."""
        issuer = self.issuer
        directory = issuer.directory
        found = await issuer.db(issuer.sessions.sessions, now=issuer.now())
        visible = [s for s in found
                   if caller.may("session", caller.scope_for(directory.member(s.member_id), s.member_id), "read")]
        return sorted(visible, key=lambda s: (-s.created_at, s.sid))

    async def sessions(self, caller: Caller, member_id: str) -> list[Any]:
        caller.require("session", "read", self.issuer.directory.member(member_id), member_id)
        return await self.issuer.db(self.issuer.sessions.sessions, member_id=member_id, now=self.issuer.now())

    async def revoke_session(self, caller: Caller, sid: str) -> str:
        """Revoke one session; returns its member's ID."""
        issuer = self.issuer
        session = await issuer.db(issuer.sessions.session, sid)
        member_id = session.member_id if session is not None else ""
        caller.require("session", "revoke", self.issuer.directory.member(member_id) if session else None, member_id)
        if session is None or not await issuer.end_session(sid, "revoked by an administrator", by=caller.by,
                                                           sub=member_id, client_id=session.client_id):
            raise Refused(404, "not_found", "no live session with that ID")
        return member_id

    async def revoke_member_sessions(self, caller: Caller, member_id: str) -> int:
        issuer = self.issuer
        caller.require("session", "revoke", self.issuer.directory.member(member_id), member_id)
        sids = await issuer.db(issuer.sessions.revoke_member, member_id, "revoked by an administrator",
                               now=issuer.now())
        issuer.record("session_revoked", outcome="ok", reason="every session of a member, by an administrator",
                      by=caller.by, sub=member_id, count=len(sids))
        return len(sids)

    # --- access requests (B58 to B64) ----------------------------------------------------

    def access_request_store(self) -> AccessRequestStore:
        store = self.issuer.access_requests
        if store is None:
            raise Refused(404, "not_found", "access requests are off; set access_requests: true to keep them")
        return store

    async def access_requests(self, caller: Caller) -> list[AccessRequest]:
        """Every live request, the most recently seen first. A request
        belongs to no org, so seeing them is ``member.any.read`` (B61)."""
        store = self.access_request_store()
        caller.need("member", "any", "read")
        found = await self.issuer.db(store.access_requests, now=self.issuer.now())
        directory = self.issuer.directory
        return [r for r in found if directory.member_by_upstream(r.upstream_subject) is None]

    async def access_request(self, caller: Caller, request_id: str) -> AccessRequest:
        self.access_request_store()
        caller.need("member", "any", "read")
        return await self._live_request(request_id)

    async def _live_request(self, request_id: str) -> AccessRequest:
        """The request, unless it has expired, gone, or become a member."""
        store = self.access_request_store()
        found = await self.issuer.db(store.access_request, request_id, now=self.issuer.now())
        if found is None or self.issuer.directory.member_by_upstream(found.upstream_subject) is not None:
            raise Refused(404, "not_found", "no such access request: it may have expired, or been approved or "
                                            "dismissed")
        return found

    @staticmethod
    def _approval(request: AccessRequest, body: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        """The new member's ID, and the body of ``PUT /admin/members/{id}``
        with the request's upstream subject."""
        member_id = body.get("id")
        if not isinstance(member_id, str) or not member_id:
            raise Refused(400, "invalid_request", "id must be the new member's ID")
        rest = {k: v for k, v in body.items() if k != "id"}
        sent = rest.get("sub_from_upstream")
        if sent is not None and sent != request.upstream_subject:
            raise Refused(400, "invalid_request", "sub_from_upstream comes from the access request; leave it out")
        rest["sub_from_upstream"] = request.upstream_subject
        return member_id, rest

    async def approve_access_request(self, caller: Caller, request_id: str, body: Mapping[str, Any]) -> Member:
        """Create the member the request asks to be: the checks are exactly
        those of creating one (B61), and the request goes with it."""
        self.access_request_store()
        self.writable()
        request = await self._live_request(request_id)
        member_id, member_body = self._approval(request, body)
        member, _ = await self.put_member(caller, member_id, member_body, reason=APPROVED, create_only=True)
        return member

    async def approval_entry(self, caller: Caller, request_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """With ``membership: yaml``: the ``members:`` entry approving would
        add, after the same checks, for the admin to paste (B64)."""
        self.access_request_store()
        request = await self._live_request(request_id)
        member_id, member_body = self._approval(request, body)
        if self.issuer.directory.member(member_id) is not None:
            raise Refused(409, "conflict", "a member with that ID already exists; approving only adds a new one")
        member = self.check_member(caller, member_id, member_body)
        entry: dict[str, Any] = {"id": member.id, "sub_from_upstream": member.upstream_subject}
        if member.groups:
            entry["groups"] = list(member.groups)
        if member.org is not None:
            entry["org"] = member.org
        if member.metadata:
            entry["metadata"] = dict(member.metadata)
        return entry

    async def dismiss_access_request(self, caller: Caller, request_id: str) -> None:
        """Forget a request (``member.any.manage``, B61). They can sign in
        again to make a new one."""
        store = self.access_request_store()
        caller.need("member", "any", "manage")
        request = await self._live_request(request_id)
        if not await self.issuer.db(store.delete_access_request, request.id):
            raise Refused(404, "not_found", "no such access request")
        self.issuer.record("access_request_dismissed", outcome="ok", by=caller.by)

    # --- consents ----------------------------------------------------------------------

    async def consents(self, caller: Caller, member_id: str) -> list[Any]:
        caller.require("consent", "read", self.issuer.directory.member(member_id), member_id)
        return await self.issuer.db(self.issuer.authorizations.consents, member_id=member_id, now=self.issuer.now())

    async def revoke_consents(self, caller: Caller, member_id: str, client_id: str | None) -> int:
        issuer = self.issuer
        caller.require("consent", "revoke", self.issuer.directory.member(member_id), member_id)
        count = await issuer.db(issuer.authorizations.revoke_consents, member_id, client_id)
        issuer.record("consent_revoked", outcome="ok", by=caller.by, sub=member_id, client_id=client_id, count=count)
        return count


def admin_routes(issuer: Issuer) -> list[Route]:
    service = AdminService(issuer)

    def handler(fn):
        async def endpoint(request: Request) -> Response:
            try:
                header = request.headers.get("authorization", "")
                if not header.startswith("Bearer "):
                    raise Refused(401, "invalid_token", "send an access token for the admin API as a Bearer header")
                caller = await service.authenticate(header[7:])
                return await fn(request, caller)
            except Refused as exc:
                headers = dict(_HEADERS)
                if exc.status == 401:
                    headers["WWW-Authenticate"] = f'Bearer error="{exc.error}"'
                return JSONResponse({"error": exc.error, "error_description": exc.description},
                                    status_code=exc.status, headers=headers)

        return endpoint

    async def body_of(request: Request, limit: int = MAX_BODY) -> dict[str, Any]:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise Refused(415, "invalid_request", "send application/json")
        raw = bytearray()
        async for chunk in request.stream():
            raw.extend(chunk)
            if len(raw) > limit:
                raise Refused(413, "invalid_request", "body too large")
        try:
            body = json.loads(raw)
        except ValueError:
            raise Refused(400, "invalid_request", "the body isn't JSON") from None
        if not isinstance(body, dict):
            raise Refused(400, "invalid_request", "the body must be a JSON object")
        return body

    def session_json(s: Any) -> dict[str, Any]:
        return {"sid": s.sid, "member": s.member_id, "client_id": s.client_id, "audience": s.audience,
                "created_at": s.created_at, "expires_at": s.expires_at, "origin": s.origin}

    def member_query(request: Request) -> str:
        member_id = request.query_params.get("member")
        if not member_id:
            raise Refused(400, "invalid_request", "name the member: ?member=ID")
        return member_id

    async def list_members(request: Request, caller: Caller) -> Response:
        return _json({"members": [_member_json(m) for m in service.list_members(caller)]})

    async def get_member(request: Request, caller: Caller) -> Response:
        return _json(_member_json(service.get_member(caller, request.path_params["member_id"])))

    async def put_member(request: Request, caller: Caller) -> Response:
        service.writable()
        member_id = request.path_params["member_id"]
        if not ID.fullmatch(member_id):
            raise Refused(400, "invalid_request", "a member ID is letters, digits and . _ : @ -, up to 128")
        member, created = await service.put_member(caller, member_id, await body_of(request))
        return _json(_member_json(member), 201 if created else 200)

    async def delete_member(request: Request, caller: Caller) -> Response:
        await service.delete_member(caller, request.path_params["member_id"])
        return Response(status_code=204, headers=_HEADERS)

    async def list_sessions(request: Request, caller: Caller) -> Response:
        sessions = await service.sessions(caller, member_query(request))
        return _json({"sessions": [session_json(s) for s in sessions]})

    async def revoke_session(request: Request, caller: Caller) -> Response:
        await service.revoke_session(caller, request.path_params["sid"])
        return Response(status_code=204, headers=_HEADERS)

    async def revoke_member_sessions(request: Request, caller: Caller) -> Response:
        return _json({"revoked": await service.revoke_member_sessions(caller, request.path_params["member_id"])})

    async def list_consents(request: Request, caller: Caller) -> Response:
        consents = await service.consents(caller, member_query(request))
        return _json({"consents": [{"client_id": c.client_id, "resource": c.resource, "scope": c.scope,
                                    "granted_at": c.granted_at, "expires_at": c.expires_at} for c in consents]})

    async def revoke_consents(request: Request, caller: Caller) -> Response:
        count = await service.revoke_consents(caller, request.path_params["member_id"],
                                              request.query_params.get("client_id"))
        return _json({"revoked": count})

    def policy_json(view: Any) -> dict[str, Any]:
        return {"revision": view.revision, "source": "store" if view.in_store else "yaml",
                **view.policy.to_document(), "warnings": list(view.warnings)}

    async def get_policy(request: Request, caller: Caller) -> Response:
        return _json(policy_json(service.policy.view(caller)))

    async def put_policy(request: Request, caller: Caller) -> Response:
        caller.need("policy", "any", "manage")
        service.policy.editable()
        body = await body_of(request, MAX_POLICY_BODY)
        expected = body.pop("revision", None)
        if type(expected) is not int or expected < 0:
            raise Refused(400, "invalid_request", "name the revision this replaces: \"revision\": N "
                                                  "(from GET /admin/policy)")
        await service.policy.replace(caller, body, expected=expected)
        return _json(policy_json(service.policy.view(caller)))

    async def policy_revisions(request: Request, caller: Caller) -> Response:
        revisions = await service.policy.revisions(caller)
        return _json({"revisions": [{"revision": r.revision, "saved_at": r.saved_at, "saved_by": r.saved_by,
                                     "summary": r.summary} for r in revisions]})

    async def list_access_requests(request: Request, caller: Caller) -> Response:
        found = await service.access_requests(caller)
        return _json({"access_requests": [_access_request_json(r) for r in found]})

    async def approve_access_request(request: Request, caller: Caller) -> Response:
        member = await service.approve_access_request(caller, request.path_params["request_id"],
                                                      await body_of(request))
        return _json(_member_json(member), 201)

    async def dismiss_access_request(request: Request, caller: Caller) -> Response:
        await service.dismiss_access_request(caller, request.path_params["request_id"])
        return Response(status_code=204, headers=_HEADERS)

    p = ADMIN_PATH
    return [
        Route(p + "/members", handler(list_members), methods=["GET"]),
        Route(p + "/members/{member_id}", handler(get_member), methods=["GET"]),
        Route(p + "/members/{member_id}", handler(put_member), methods=["PUT"]),
        Route(p + "/members/{member_id}", handler(delete_member), methods=["DELETE"]),
        Route(p + "/members/{member_id}/revoke", handler(revoke_member_sessions), methods=["POST"]),
        Route(p + "/sessions", handler(list_sessions), methods=["GET"]),
        Route(p + "/sessions/{sid}", handler(revoke_session), methods=["DELETE"]),
        Route(p + "/consents", handler(list_consents), methods=["GET"]),
        Route(p + "/consents/{member_id}", handler(revoke_consents), methods=["DELETE"]),
        Route(p + "/policy", handler(get_policy), methods=["GET"]),
        Route(p + "/policy", handler(put_policy), methods=["PUT"]),
        Route(p + "/policy/revisions", handler(policy_revisions), methods=["GET"]),
        Route(p + "/access-requests", handler(list_access_requests), methods=["GET"]),
        Route(p + "/access-requests/{request_id}/approve", handler(approve_access_request), methods=["POST"]),
        Route(p + "/access-requests/{request_id}", handler(dismiss_access_request), methods=["DELETE"]),
    ]


def admin_enabled(issuer: Issuer) -> bool:
    """The admin API is on when ``<issuer>/admin`` is one of the audiences."""
    return admin_audience(issuer.config.issuer) in issuer.config.directory.audiences
