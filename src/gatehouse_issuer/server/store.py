"""The issuer's store: what it keeps, the protocols a store implements, and
the SQLite store (the default). :mod:`.postgres` is the same store in
Postgres; both run the SQL in :class:`SqlStore`.

**Sessions and refresh tokens** (design G4):

- A refresh token is an opaque random string. Only its SHA-256 is stored.
- Refresh tokens belong to a session (``sid``). Rotating one retires it and
  issues its successor in the same transaction.
- A retired token presented again within the grace window (decision B8)
  gets a sibling: a new refresh token in the same session. Concurrent
  requests that raced on one rotation all succeed.
- A retired token presented after the window is treated as stolen, and the
  whole session is revoked (OAuth 2.1 security BCP, refresh token reuse
  detection).
- Revoking a session kills every refresh token in it at once. Access
  tokens already issued die within their lifetime (5 minutes).

**Sign-ins at** ``/authorize``: pending requests (ten minutes, bound to the
browser that started them), authorization codes (single use, 60 seconds,
stored hashed; a second use revokes the session the first one started) and
remembered consents.

**Access requests** (decisions B58 to B64): with ``access_requests: true``,
the people the upstream signed in but no member entry matched (B3), one
entry per upstream subject, for 7 days after they last tried and at most
200 at a time.

**Writing your own store.** Pass it to :class:`~gatehouse_issuer.server.Issuer`
as ``sessions=``. It needs :class:`SessionStore` and :class:`AuthorizationStore`;
the rest only for the features that use them:

=========================================== ==========================================
:class:`PermissionSetStore`                 an audience with ``perms_by_reference``
:class:`RevocationStore`                    ``revocations: {enabled: true}``, and
                                            revoking sessions of removed clients
:class:`~gatehouse_issuer.keys.gcpkms.KeyRecordStore`  ``keys.gcp_kms``
``member_store`` (a                         ``membership: store``
:class:`~.membership.WritableMembershipStore`)
``policy_store`` (a :class:`PolicyStore`)   ``policy: store``
:class:`AccessRequestStore`                 ``access_requests: true``
=========================================== ==========================================

``tests/test_store_contract.py`` is the contract; both stores here pass it.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, ContextManager, Iterator, Literal, Mapping, Protocol, runtime_checkable

from .membership import Member

__all__ = [
    "AccessRequest",
    "AccessRequestStore",
    "AuthorizationStore",
    "CodeRedemption",
    "Consent",
    "PendingAuthorization",
    "PermissionSetStore",
    "PolicyConflict",
    "PolicyRevision",
    "PolicyStore",
    "RevocationStore",
    "RotateResult",
    "Session",
    "SessionStore",
    "SqlStore",
    "SqliteStore",
    "hash_secret",
]

REFRESH_PREFIX = "gir_"
CODE_PREFIX = "gic_"
PENDING_PREFIX = "gip_"
ACCESS_REQUEST_PREFIX = "gia_"
SCHEMA_VERSION = "5"
#: How many policy revisions the store keeps (decision B54's defaults).
POLICY_REVISIONS_KEPT = 200
#: How many access requests the store keeps, and for how long after each was last seen (B59).
ACCESS_REQUESTS_KEPT = 200
ACCESS_REQUEST_SECONDS = 7 * 86400

RotateStatus = Literal["rotated", "sibling", "reused", "expired", "unknown", "revoked", "wrong_client"]


@dataclass(frozen=True)
class Session:
    sid: str
    member_id: str
    client_id: str
    audience: str
    scope: str
    upstream_claims: Mapping[str, Any]
    created_at: int
    expires_at: int
    revoked_at: int | None
    revoked_reason: str | None
    origin: str = "id_token"
    """How it began: ``id_token`` (the sign-in exchange) or
    ``authorization_code`` (``/authorize``). Refresh treats them differently
    for clients that aren't first-party (decision B15)."""

    def live(self, now: int) -> bool:
        return self.revoked_at is None and now < self.expires_at


@dataclass(frozen=True)
class RotateResult:
    status: RotateStatus
    session: Session | None = None
    refresh_token: str | None = None
    """The new refresh token, for ``rotated`` and ``sibling``."""


@dataclass(frozen=True)
class PendingAuthorization:
    handle: str
    binding_hash: str
    request: Mapping[str, Any]
    """What the client asked for, checked: client_id, redirect_uri,
    code_challenge, resource, scope, state."""
    upstream: Mapping[str, Any]
    """What the sign-in needs: the upstream PKCE verifier and nonce hash."""
    identity: Mapping[str, Any] | None
    """Once signed in: the member and the upstream claims kept for hooks."""
    created_at: int
    expires_at: int
    used_at: int | None

    def live(self, now: int) -> bool:
        return self.used_at is None and now < self.expires_at


@dataclass(frozen=True)
class CodeRedemption:
    status: Literal["ok", "unknown", "expired", "reused"]
    grant: Mapping[str, Any] | None = None
    """For ``ok``: client_id, redirect_uri, code_challenge, resource, scope,
    member_id, upstream_claims."""
    sid: str | None = None
    """For ``reused``: the session the first use started, to revoke."""


@dataclass(frozen=True)
class Consent:
    member_id: str
    client_id: str
    resource: str
    scope: str
    granted_at: int
    expires_at: int


# --- the protocols ---------------------------------------------------------------------------


@runtime_checkable
class SessionStore(Protocol):
    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int, origin: str = "id_token",
    ) -> Session: ...

    def issue_refresh(self, sid: str, client_id: str, *, now: int, idle_seconds: int) -> str:
        """A new refresh token in a live session; ``ValueError`` if it isn't live."""

    def rotate_refresh(
        self, token: str, client_id: str, *, now: int, idle_seconds: int, grace_seconds: int
    ) -> RotateResult: ...

    def session(self, sid: str) -> Session | None: ...

    def session_for_refresh(self, token: str) -> tuple[Session, str] | None:
        """The session a refresh token belongs to, and the client it was issued to."""

    def revoke_session(self, sid: str, reason: str, *, now: int) -> bool: ...

    def revoke_member(self, member_id: str, reason: str, *, now: int) -> list[str]:
        """Revoke every live session of a member; the sessions revoked."""

    def sessions(self, *, member_id: str | None = None, now: int, include_dead: bool = False) -> list[Session]: ...

    def spend_assertion(self, client_id: str, jti: str, *, expires_at: int, now: int) -> bool:
        """True the first time a client's assertion ``jti`` is seen, False on a replay."""

    def ping(self) -> None: ...


@runtime_checkable
class AuthorizationStore(Protocol):
    def create_pending(
        self, *, binding: str, request: Mapping[str, Any], upstream: Mapping[str, Any], state: str | None,
        now: int, expires_at: int,
    ) -> str: ...

    def pending(self, handle: str) -> PendingAuthorization | None: ...

    def pending_by_state(self, state: str) -> PendingAuthorization | None: ...

    def attach_identity(self, handle: str, identity: Mapping[str, Any], *, now: int) -> bool:
        """Record who signed in, once, on a live request."""

    def finish_pending(self, handle: str, *, now: int) -> bool:
        """Use a request up, once: True for the one caller that gets to."""

    def issue_code(self, grant: Mapping[str, Any], *, now: int, expires_at: int) -> str: ...

    def redeem_code(self, code: str, *, now: int) -> CodeRedemption: ...

    def bind_code_session(self, code: str, sid: str) -> bool:
        """Note the session a code started. False if someone tried the code
        again meanwhile: the caller then revokes that session."""

    def remember_consent(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int,
                         expires_at: int) -> None: ...

    def consented(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int) -> bool:
        """Whether a live consent covers every scope asked for."""

    def consents(self, *, member_id: str | None = None, now: int) -> list[Consent]: ...

    def revoke_consents(self, member_id: str, client_id: str | None = None) -> int: ...


@runtime_checkable
class PermissionSetStore(Protocol):
    """Permission-set documents by version (decision B37), so every replica
    can serve a version another one minted tokens for."""

    def put_permission_sets(self, version: str, body: bytes, *, now: int, prune_before: int) -> None:
        """Keep ``body`` under ``version``, marked used at ``now``, and drop
        versions last used before ``prune_before``."""

    def permission_sets(self, version: str) -> bytes | None: ...


@dataclass(frozen=True)
class PolicyRevision:
    """One saved policy (``policy: store``, decision B54)."""

    revision: int
    body: Mapping[str, Any]
    """The policy document: ``resources``, ``permission_sets``, ``groups``."""
    saved_at: int
    saved_by: str
    """``admin:<sub>`` from the portal or the admin API, ``cli`` from the CLI."""
    summary: str


class PolicyConflict(Exception):
    """Another save got in first: the store's newest revision isn't the one
    this save started from."""

    def __init__(self, current: int) -> None:
        super().__init__(f"the policy is at revision {current} now")
        self.current = current


@runtime_checkable
class PolicyStore(Protocol):
    """Where ``policy: store`` keeps the policy: every save a revision."""

    def policy_revision(self) -> int:
        """The newest revision; 0 when nothing has been saved."""

    def policy(self, revision: int) -> PolicyRevision | None: ...

    def policy_revisions(self, *, limit: int = 50) -> list[PolicyRevision]:
        """The newest revisions, newest first."""

    def save_policy(self, body: Mapping[str, Any], *, expected: int, now: int, by: str, summary: str) -> int:
        """Save ``body`` as the revision after ``expected``, and return it;
        :class:`PolicyConflict` if ``expected`` isn't the newest any more."""


@dataclass(frozen=True)
class AccessRequest:
    """Someone the upstream signed in whom no member entry matches (B3), so
    an admin can approve them (decisions B58 to B64). Only what B58 lists."""

    id: str
    """Random (``gia_...``): URLs name a request by this, never by the upstream subject."""
    upstream_issuer: str
    upstream_subject: str
    email: str | None
    email_verified: bool
    name: str | None
    client_id: str | None
    """The client they last tried to sign in to."""
    first_seen: int
    last_seen: int
    attempts: int


@runtime_checkable
class AccessRequestStore(Protocol):
    """Where ``access_requests: true`` keeps them (B59): one per upstream
    subject, for :data:`ACCESS_REQUEST_SECONDS` after it was last seen, and at
    most :data:`ACCESS_REQUESTS_KEPT`."""

    def record_access_request(self, *, upstream_issuer: str, upstream_subject: str, email: str | None,
                              email_verified: bool, name: str | None, client_id: str | None, now: int) -> int:
        """Add a request, or update the subject's one (last seen, one more
        attempt, the latest email, name and client). Drops expired requests,
        and the ones seen least recently past the cap, never this one; returns
        how many the cap dropped."""

    def access_requests(self, *, now: int) -> list[AccessRequest]:
        """Every unexpired request, the most recently seen first."""

    def access_request(self, request_id: str, *, now: int) -> AccessRequest | None: ...

    def delete_access_request(self, request_id: str) -> bool: ...

    def delete_access_requests_for(self, upstream_subject: str) -> int:
        """Delete the request for this upstream subject (it has become a member)."""


@runtime_checkable
class RevocationStore(Protocol):
    """What the revocation list is built from (decisions B32 to B34)."""

    def revoked_since(self, since: int) -> list[str]:
        """Every session revoked at or after ``since``."""

    def reconcile_principals(self, present: Mapping[str, str], *, now: int, prune_before: int) -> None:
        """Record which clients and agents (ID → ``client`` or ``agent``)
        the config names now: one it named before and doesn't now is marked
        removed at ``now``. Removals older than ``prune_before`` are dropped."""

    def removed_principals(self, since: int) -> dict[str, int]:
        """Clients and agents removed at or after ``since``, and when."""


def hash_secret(secret: str) -> str:
    """How refresh tokens, codes, browser bindings and upstream ``state`` are
    stored. A 256-bit random secret needs no slow hash: there's nothing to guess."""
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _shaped(value: Any, prefix: str, max_length: int) -> bool:
    """Whether ``value`` could be one of ours, before it's hashed and looked up."""
    return isinstance(value, str) and value.startswith(prefix) and len(value) <= max_length


def _scope_key(scope: str) -> str:
    return " ".join(sorted(set(scope.split())))


def new_session_id() -> str:
    return "s_" + secrets.token_urlsafe(18)


# --- rows to records ---------------------------------------------------------------------------


def _session(row: Mapping[str, Any] | None) -> Session | None:
    if row is None:
        return None
    return Session(
        sid=row["sid"], member_id=row["member_id"], client_id=row["client_id"], audience=row["audience"],
        scope=row["scope"], upstream_claims=json.loads(row["upstream_claims"]), created_at=row["created_at"],
        expires_at=row["expires_at"], revoked_at=row["revoked_at"], revoked_reason=row["revoked_reason"],
        origin=row["origin"],
    )


def _pending(row: Mapping[str, Any] | None) -> PendingAuthorization | None:
    if row is None:
        return None
    return PendingAuthorization(
        handle=row["handle"], binding_hash=row["binding_hash"], request=json.loads(row["request"]),
        upstream=json.loads(row["upstream"]),
        identity=json.loads(row["identity"]) if row["identity"] is not None else None,
        created_at=row["created_at"], expires_at=row["expires_at"], used_at=row["used_at"],
    )


def _policy_revision(row: Mapping[str, Any] | None) -> PolicyRevision | None:
    if row is None:
        return None
    return PolicyRevision(row["revision"], MappingProxyType(json.loads(row["body"])), row["saved_at"],
                          row["saved_by"], row["summary"])


def _access_request(row: Mapping[str, Any] | None) -> AccessRequest | None:
    if row is None:
        return None
    return AccessRequest(
        id=row["id"], upstream_issuer=row["upstream_issuer"], upstream_subject=row["upstream_subject"],
        email=row["email"], email_verified=bool(row["email_verified"]), name=row["name"], client_id=row["client_id"],
        first_seen=row["first_seen"], last_seen=row["last_seen"], attempts=row["attempts"],
    )


def _member(row: Mapping[str, Any] | None) -> Member | None:
    if row is None:
        return None
    return Member(row["id"], row["upstream_subject"], tuple(json.loads(row["groups"])), row["org"],
                  MappingProxyType(json.loads(row["metadata"])))


# --- the store, in SQL -------------------------------------------------------------------------


class SqlStore:
    """Every protocol above, plus members and signing-key records, in SQL that
    SQLite and Postgres both run, with ``?`` placeholders. A backend supplies
    the connections and the few words where the two differ."""

    #: Lock the rows a SELECT reads until the transaction ends. SQLite's
    #: ``BEGIN IMMEDIATE`` already holds the database's write lock.
    _FOR_UPDATE = ""
    #: The larger of two values.
    _GREATEST = "MAX"

    def __init__(self) -> None:
        self._writes = 0
        self._writes_lock = threading.Lock()

    def _write(self) -> ContextManager[Any]:
        """A connection in a transaction that may write: committed when the
        block ends, rolled back if it raises. Its ``execute(sql, args)``
        returns a cursor whose rows read by column name."""
        raise NotImplementedError

    def _read(self) -> ContextManager[Any]:
        """A connection for reading, like :meth:`_write`'s."""
        raise NotImplementedError

    def _lock_members(self, db: Any) -> None:
        """Keep other writers off the members table until the transaction ends."""

    def _lock_policy(self, db: Any) -> None:
        """Keep other writers off the policy revisions until the transaction ends."""

    def _one(self, query: str, args: tuple[Any, ...] = ()) -> Any:
        with self._read() as db:
            return db.execute(query, args).fetchone()

    def _session_row(self, db: Any, sid: str, *, lock: bool = False) -> Session | None:
        query = "SELECT * FROM sessions WHERE sid = ?" + (self._FOR_UPDATE if lock else "")
        return _session(db.execute(query, (sid,)).fetchone())

    def _insert_refresh(self, db: Any, sid: str, client_id: str, now: int, expires_at: int) -> str:
        token = REFRESH_PREFIX + secrets.token_urlsafe(32)
        db.execute("INSERT INTO refresh_tokens (token_hash, sid, client_id, created_at, expires_at)"
                   " VALUES (?, ?, ?, ?, ?)", (hash_secret(token), sid, client_id, now, expires_at))
        return token

    def _maybe_purge(self, db: Any, now: int) -> None:
        """Drop rows nothing can use any more, every few hundred writes."""
        with self._writes_lock:
            self._writes += 1
            if self._writes % 500:
                return
        day = 86400
        db.execute("DELETE FROM spent_assertions WHERE expires_at < ?", (now - 600,))
        db.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (now - day,))
        db.execute("DELETE FROM sessions WHERE expires_at < ? AND sid NOT IN (SELECT sid FROM refresh_tokens)",
                   (now - 7 * day,))
        db.execute("DELETE FROM pending_authorizations WHERE expires_at < ?", (now - day,))
        db.execute("DELETE FROM authorization_codes WHERE expires_at < ?", (now - day,))
        db.execute("DELETE FROM consents WHERE expires_at < ?", (now,))

    # --- SessionStore ------------------------------------------------------------------------

    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int, origin: str = "id_token",
    ) -> Session:
        sid = new_session_id()
        with self._write() as db:
            db.execute("INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at,"
                       " expires_at, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (sid, member_id, client_id, audience, scope, json.dumps(dict(upstream_claims)), now,
                        expires_at, origin))
            self._maybe_purge(db, now)
            return self._session_row(db, sid)  # type: ignore[return-value]

    def issue_refresh(self, sid: str, client_id: str, *, now: int, idle_seconds: int) -> str:
        with self._write() as db:
            session = self._session_row(db, sid, lock=True)
            if session is None or not session.live(now):
                raise ValueError("no live session")
            return self._insert_refresh(db, sid, client_id, now, min(now + idle_seconds, session.expires_at))

    def rotate_refresh(
        self, token: str, client_id: str, *, now: int, idle_seconds: int, grace_seconds: int
    ) -> RotateResult:
        if not _shaped(token, REFRESH_PREFIX, 128):
            return RotateResult("unknown")
        with self._write() as db:
            row = db.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?" + self._FOR_UPDATE,
                             (hash_secret(token),)).fetchone()
            if row is None:
                return RotateResult("unknown")
            session = self._session_row(db, row["sid"], lock=True)
            assert session is not None
            if row["client_id"] != client_id:
                return RotateResult("wrong_client", session)
            if session.revoked_at is not None:
                return RotateResult("revoked", session)
            if now >= session.expires_at:
                return RotateResult("expired", session)
            idle_expiry = min(now + idle_seconds, session.expires_at)
            if row["retired_at"] is not None:
                # A window of 0 means no siblings at all (SECURITY.md), not "within the same second".
                if grace_seconds > 0 and now - row["retired_at"] <= grace_seconds:
                    sibling = self._insert_refresh(db, session.sid, client_id, now, idle_expiry)
                    return RotateResult("sibling", session, sibling)
                db.execute("UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE sid = ?",
                           (now, "refresh token reuse", session.sid))
                return RotateResult("reused", self._session_row(db, session.sid))
            if now >= row["expires_at"]:
                return RotateResult("expired", session)
            db.execute("UPDATE refresh_tokens SET retired_at = ? WHERE token_hash = ?", (now, row["token_hash"]))
            successor = self._insert_refresh(db, session.sid, client_id, now, idle_expiry)
            self._maybe_purge(db, now)
            return RotateResult("rotated", session, successor)

    def session(self, sid: str) -> Session | None:
        with self._read() as db:
            return self._session_row(db, sid)

    def session_for_refresh(self, token: str) -> tuple[Session, str] | None:
        if not _shaped(token, REFRESH_PREFIX, 128):
            return None
        row = self._one("SELECT s.*, r.client_id AS owner FROM refresh_tokens r JOIN sessions s ON s.sid = r.sid"
                        " WHERE r.token_hash = ?", (hash_secret(token),))
        return None if row is None else (_session(row), row["owner"])  # type: ignore[return-value]

    def revoke_session(self, sid: str, reason: str, *, now: int) -> bool:
        with self._write() as db:
            return db.execute("UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE sid = ?"
                              " AND revoked_at IS NULL", (now, reason, sid)).rowcount > 0

    def revoke_member(self, member_id: str, reason: str, *, now: int) -> list[str]:
        with self._write() as db:
            sids = [r["sid"] for r in db.execute(
                "SELECT sid FROM sessions WHERE member_id = ? AND revoked_at IS NULL" + self._FOR_UPDATE,
                (member_id,)).fetchall()]
            for sid in sids:
                db.execute("UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE sid = ?", (now, reason, sid))
            return sids

    def sessions(self, *, member_id: str | None = None, now: int, include_dead: bool = False) -> list[Session]:
        query, args = "SELECT * FROM sessions", ()
        if member_id is not None:
            query, args = query + " WHERE member_id = ?", (member_id,)
        with self._read() as db:
            rows = db.execute(query + " ORDER BY created_at, sid", args).fetchall()
        found = [_session(r) for r in rows]
        return [s for s in found if s is not None and (include_dead or s.live(now))]

    def spend_assertion(self, client_id: str, jti: str, *, expires_at: int, now: int) -> bool:
        with self._write() as db:
            spent = db.execute("INSERT INTO spent_assertions (client_id, jti, expires_at) VALUES (?, ?, ?)"
                               " ON CONFLICT DO NOTHING", (client_id, jti, expires_at)).rowcount == 1
            self._maybe_purge(db, now)
            return spent

    def ping(self) -> None:
        self._one("SELECT 1 AS ok")

    # --- PermissionSetStore and RevocationStore ----------------------------------------------

    def put_permission_sets(self, version: str, body: bytes, *, now: int, prune_before: int) -> None:
        with self._write() as db:
            db.execute("INSERT INTO permission_set_documents (version, body, last_used_at) VALUES (?, ?, ?)"
                       " ON CONFLICT (version) DO UPDATE SET last_used_at ="
                       f" {self._GREATEST}(permission_set_documents.last_used_at, excluded.last_used_at)",
                       (version, body, now))
            db.execute("DELETE FROM permission_set_documents WHERE last_used_at < ?", (prune_before,))

    def permission_sets(self, version: str) -> bytes | None:
        row = self._one("SELECT body FROM permission_set_documents WHERE version = ?", (version,))
        return None if row is None else bytes(row["body"])

    def revoked_since(self, since: int) -> list[str]:
        with self._read() as db:
            rows = db.execute("SELECT sid FROM sessions WHERE revoked_at >= ? ORDER BY sid", (since,)).fetchall()
        return [r["sid"] for r in rows]

    def reconcile_principals(self, present: Mapping[str, str], *, now: int, prune_before: int) -> None:
        with self._write() as db:
            for pid, kind in present.items():
                db.execute("INSERT INTO principals (id, kind, present_at) VALUES (?, ?, ?)"
                           " ON CONFLICT (id) DO UPDATE SET kind = excluded.kind,"
                           f" present_at = {self._GREATEST}(principals.present_at, excluded.present_at)",
                           (pid, kind, now))
            known = [r["id"] for r in db.execute(
                "SELECT id FROM principals WHERE removed_at IS NULL OR removed_at <= present_at").fetchall()]
            for pid in known:
                if pid not in present:
                    db.execute("UPDATE principals SET removed_at = ? WHERE id = ?", (now, pid))
            db.execute("DELETE FROM principals WHERE removed_at IS NOT NULL AND removed_at >= present_at"
                       " AND removed_at < ?", (prune_before,))

    def removed_principals(self, since: int) -> dict[str, int]:
        with self._read() as db:
            rows = db.execute("SELECT id, removed_at FROM principals WHERE removed_at >= ?", (since,)).fetchall()
        return {r["id"]: r["removed_at"] for r in rows}

    # --- AuthorizationStore -------------------------------------------------------------------

    def create_pending(
        self, *, binding: str, request: Mapping[str, Any], upstream: Mapping[str, Any], state: str | None,
        now: int, expires_at: int,
    ) -> str:
        handle = PENDING_PREFIX + secrets.token_urlsafe(24)
        with self._write() as db:
            db.execute("INSERT INTO pending_authorizations (handle, binding_hash, state_hash, request, upstream,"
                       " created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (handle, hash_secret(binding), hash_secret(state) if state else None,
                        json.dumps(dict(request)), json.dumps(dict(upstream)), now, expires_at))
            self._maybe_purge(db, now)
        return handle

    def pending(self, handle: str) -> PendingAuthorization | None:
        if not _shaped(handle, PENDING_PREFIX, 64):
            return None
        return _pending(self._one("SELECT * FROM pending_authorizations WHERE handle = ?", (handle,)))

    def pending_by_state(self, state: str) -> PendingAuthorization | None:
        if not isinstance(state, str) or not state or len(state) > 128:
            return None
        return _pending(self._one("SELECT * FROM pending_authorizations WHERE state_hash = ?", (hash_secret(state),)))

    def attach_identity(self, handle: str, identity: Mapping[str, Any], *, now: int) -> bool:
        with self._write() as db:
            return db.execute("UPDATE pending_authorizations SET identity = ? WHERE handle = ? AND identity IS NULL"
                              " AND used_at IS NULL AND expires_at > ?",
                              (json.dumps(dict(identity)), handle, now)).rowcount == 1

    def finish_pending(self, handle: str, *, now: int) -> bool:
        with self._write() as db:
            return db.execute("UPDATE pending_authorizations SET used_at = ? WHERE handle = ? AND used_at IS NULL"
                              " AND expires_at > ?", (now, handle, now)).rowcount == 1

    def issue_code(self, grant: Mapping[str, Any], *, now: int, expires_at: int) -> str:
        code = CODE_PREFIX + secrets.token_urlsafe(32)
        with self._write() as db:
            db.execute("INSERT INTO authorization_codes (code_hash, grant_data, created_at, expires_at)"
                       " VALUES (?, ?, ?, ?)", (hash_secret(code), json.dumps(dict(grant)), now, expires_at))
        return code

    def redeem_code(self, code: str, *, now: int) -> CodeRedemption:
        if not _shaped(code, CODE_PREFIX, 128):
            return CodeRedemption("unknown")
        with self._write() as db:
            row = db.execute("SELECT * FROM authorization_codes WHERE code_hash = ?" + self._FOR_UPDATE,
                             (hash_secret(code),)).fetchone()
            if row is None:
                return CodeRedemption("unknown")
            if row["used_at"] is not None:
                db.execute("UPDATE authorization_codes SET reuse_attempted = ? WHERE code_hash = ?",
                           (True, row["code_hash"]))
                return CodeRedemption("reused", sid=row["sid"])
            if now >= row["expires_at"]:
                return CodeRedemption("expired")
            db.execute("UPDATE authorization_codes SET used_at = ? WHERE code_hash = ?", (now, row["code_hash"]))
            return CodeRedemption("ok", grant=json.loads(row["grant_data"]))

    def bind_code_session(self, code: str, sid: str) -> bool:
        with self._write() as db:
            db.execute("UPDATE authorization_codes SET sid = ? WHERE code_hash = ?", (sid, hash_secret(code)))
            row = db.execute("SELECT reuse_attempted FROM authorization_codes WHERE code_hash = ?",
                             (hash_secret(code),)).fetchone()
            return row is not None and not row["reuse_attempted"]

    def remember_consent(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int,
                         expires_at: int) -> None:
        with self._write() as db:
            db.execute("INSERT INTO consents (member_id, client_id, resource, scope, granted_at, expires_at)"
                       " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (member_id, client_id, resource, scope)"
                       " DO UPDATE SET granted_at = excluded.granted_at, expires_at = excluded.expires_at",
                       (member_id, client_id, resource, _scope_key(scope), now, expires_at))

    def consented(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int) -> bool:
        wanted = set(scope.split())
        with self._read() as db:
            rows = db.execute("SELECT scope FROM consents WHERE member_id = ? AND client_id = ? AND resource = ?"
                              " AND expires_at > ?", (member_id, client_id, resource, now)).fetchall()
        return any(wanted <= set(r["scope"].split()) for r in rows)

    def consents(self, *, member_id: str | None = None, now: int) -> list[Consent]:
        query, args = "SELECT * FROM consents WHERE expires_at > ?", (now,)
        if member_id is not None:
            query, args = query + " AND member_id = ?", (now, member_id)
        with self._read() as db:
            rows = db.execute(query + " ORDER BY granted_at", args).fetchall()
        return [Consent(r["member_id"], r["client_id"], r["resource"], r["scope"], r["granted_at"], r["expires_at"])
                for r in rows]

    def revoke_consents(self, member_id: str, client_id: str | None = None) -> int:
        with self._write() as db:
            if client_id is None:
                return db.execute("DELETE FROM consents WHERE member_id = ?", (member_id,)).rowcount
            return db.execute("DELETE FROM consents WHERE member_id = ? AND client_id = ?",
                              (member_id, client_id)).rowcount

    # --- members, for membership: store (decision B19) ------------------------------------------

    @property
    def member_store(self) -> SqlStore:
        """Members live in this store too: only who is who, never policy."""
        return self

    def member(self, member_id: str) -> Member | None:
        return _member(self._one("SELECT * FROM members WHERE id = ?", (member_id,)))

    def member_by_upstream(self, upstream_subject: str) -> Member | None:
        return _member(self._one("SELECT * FROM members WHERE upstream_subject = ?", (upstream_subject,)))

    def members(self, *, org: str | None = None) -> list[Member]:
        query, args = "SELECT * FROM members", ()
        if org is not None:
            query, args = query + " WHERE org = ?", (org,)
        with self._read() as db:
            rows = db.execute(query + " ORDER BY id", args).fetchall()
        return [_member(r) for r in rows]  # type: ignore[misc]

    def put_member(self, member: Member, *, now: int) -> bool:
        """Create or replace. True if it was created. ``ValueError`` if its
        upstream subject already belongs to another member."""
        with self._write() as db:
            self._lock_members(db)
            clash = db.execute("SELECT id FROM members WHERE upstream_subject = ? AND id != ?",
                               (member.upstream_subject, member.id)).fetchone()
            if clash is not None:
                raise ValueError("that upstream subject already belongs to another member")
            existed = db.execute("SELECT 1 AS ok FROM members WHERE id = ?", (member.id,)).fetchone() is not None
            db.execute("INSERT INTO members (id, upstream_subject, groups, org, metadata, updated_at)"
                       " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET"
                       " upstream_subject = excluded.upstream_subject, groups = excluded.groups, org = excluded.org,"
                       " metadata = excluded.metadata, updated_at = excluded.updated_at",
                       (member.id, member.upstream_subject, json.dumps(list(member.groups)), member.org,
                        json.dumps(dict(member.metadata)), now))
            return not existed

    def create_member(self, member: Member, *, now: int) -> bool:
        """Add a member only if nobody has the ID: False if someone does, in
        the same transaction as the write, so approving an access request
        can never replace a member (B64's defaults). ``ValueError`` as
        :meth:`put_member`."""
        with self._write() as db:
            self._lock_members(db)
            if db.execute("SELECT 1 AS ok FROM members WHERE id = ?", (member.id,)).fetchone() is not None:
                return False
            if db.execute("SELECT 1 AS ok FROM members WHERE upstream_subject = ?",
                          (member.upstream_subject,)).fetchone() is not None:
                raise ValueError("that upstream subject already belongs to another member")
            db.execute("INSERT INTO members (id, upstream_subject, groups, org, metadata, updated_at)"
                       " VALUES (?, ?, ?, ?, ?, ?)",
                       (member.id, member.upstream_subject, json.dumps(list(member.groups)), member.org,
                        json.dumps(dict(member.metadata)), now))
            return True

    def join_member(self, member: Member, *, now: int) -> Member:
        """Create ``member`` unless a member already has its upstream
        subject, and return whichever has it: two first sign-ins at once
        make one member (B69). ``ValueError`` if its ID is taken."""
        with self._write() as db:
            self._lock_members(db)
            row = db.execute("SELECT * FROM members WHERE upstream_subject = ?",
                             (member.upstream_subject,)).fetchone()
            if row is not None:
                return _member(row)  # type: ignore[return-value]
            if db.execute("SELECT 1 AS ok FROM members WHERE id = ?", (member.id,)).fetchone() is not None:
                raise ValueError("that member ID is taken")
            db.execute("INSERT INTO members (id, upstream_subject, groups, org, metadata, updated_at)"
                       " VALUES (?, ?, ?, ?, ?, ?)",
                       (member.id, member.upstream_subject, json.dumps(list(member.groups)), member.org,
                        json.dumps(dict(member.metadata)), now))
            return member

    def delete_member(self, member_id: str) -> bool:
        with self._write() as db:
            return db.execute("DELETE FROM members WHERE id = ?", (member_id,)).rowcount == 1

    # --- policy, for policy: store (decision B54) -------------------------------------------------

    @property
    def policy_store(self) -> SqlStore:
        """The policy lives in this store too, a revision per save."""
        return self

    def policy_revision(self) -> int:
        row = self._one("SELECT MAX(revision) AS newest FROM policy_revisions")
        return int(row["newest"] or 0) if row is not None else 0

    def policy(self, revision: int) -> PolicyRevision | None:
        return _policy_revision(self._one("SELECT * FROM policy_revisions WHERE revision = ?", (revision,)))

    def policy_revisions(self, *, limit: int = 50) -> list[PolicyRevision]:
        with self._read() as db:
            rows = db.execute("SELECT * FROM policy_revisions ORDER BY revision DESC LIMIT ?", (limit,)).fetchall()
        return [_policy_revision(r) for r in rows]  # type: ignore[misc]

    def save_policy(self, body: Mapping[str, Any], *, expected: int, now: int, by: str, summary: str) -> int:
        with self._write() as db:
            self._lock_policy(db)
            row = db.execute("SELECT MAX(revision) AS newest FROM policy_revisions").fetchone()
            current = int(row["newest"] or 0)
            if current != expected:
                raise PolicyConflict(current)
            revision = current + 1
            db.execute("INSERT INTO policy_revisions (revision, body, saved_at, saved_by, summary)"
                       " VALUES (?, ?, ?, ?, ?)",
                       (revision, json.dumps(body, sort_keys=True, separators=(",", ":")), now, by, summary))
            db.execute("DELETE FROM policy_revisions WHERE revision <= ?", (revision - POLICY_REVISIONS_KEPT,))
            return revision

    # --- access requests, for access_requests: true (decisions B58 to B64) ---------------------------

    def record_access_request(self, *, upstream_issuer: str, upstream_subject: str, email: str | None,
                              email_verified: bool, name: str | None, client_id: str | None, now: int) -> int:
        with self._write() as db:
            db.execute("DELETE FROM access_requests WHERE last_seen <= ?", (now - ACCESS_REQUEST_SECONDS,))
            db.execute("INSERT INTO access_requests (id, upstream_issuer, upstream_subject, email, email_verified,"
                       " name, client_id, first_seen, last_seen, attempts) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)"
                       " ON CONFLICT (upstream_subject) DO UPDATE SET upstream_issuer = excluded.upstream_issuer,"
                       " email = excluded.email, email_verified = excluded.email_verified, name = excluded.name,"
                       " client_id = excluded.client_id,"
                       f" last_seen = {self._GREATEST}(access_requests.last_seen, excluded.last_seen),"
                       " attempts = access_requests.attempts + 1",
                       (ACCESS_REQUEST_PREFIX + secrets.token_urlsafe(16), upstream_issuer, upstream_subject, email,
                        bool(email_verified), name, client_id, now, now))
            # The cap is kept per write, so replicas writing at once can overshoot
            # it by a few; the next write trims them (B59's defaults).
            row = db.execute("SELECT COUNT(*) AS n FROM access_requests").fetchone()
            excess = int(row["n"]) - ACCESS_REQUESTS_KEPT
            if excess <= 0:
                return 0
            return db.execute("DELETE FROM access_requests WHERE id IN (SELECT id FROM access_requests"
                              " WHERE upstream_subject != ? ORDER BY last_seen, id LIMIT ?)",
                              (upstream_subject, excess)).rowcount

    def access_requests(self, *, now: int) -> list[AccessRequest]:
        with self._read() as db:
            rows = db.execute("SELECT * FROM access_requests WHERE last_seen > ? ORDER BY last_seen DESC, id",
                              (now - ACCESS_REQUEST_SECONDS,)).fetchall()
        return [_access_request(r) for r in rows]  # type: ignore[misc]

    def access_request(self, request_id: str, *, now: int) -> AccessRequest | None:
        if not _shaped(request_id, ACCESS_REQUEST_PREFIX, 64):
            return None
        return _access_request(self._one("SELECT * FROM access_requests WHERE id = ? AND last_seen > ?",
                                         (request_id, now - ACCESS_REQUEST_SECONDS)))

    def delete_access_request(self, request_id: str) -> bool:
        with self._write() as db:
            return db.execute("DELETE FROM access_requests WHERE id = ?", (request_id,)).rowcount == 1

    def delete_access_requests_for(self, upstream_subject: str) -> int:
        with self._write() as db:
            return db.execute("DELETE FROM access_requests WHERE upstream_subject = ?", (upstream_subject,)).rowcount

    # --- signing-key records, for a KMS key backend (decision B20) --------------------------------

    def key_records(self) -> list[dict[str, Any]]:
        with self._read() as db:
            rows = db.execute("SELECT record FROM signing_keys ORDER BY created_at, kid").fetchall()
        return [json.loads(r["record"]) for r in rows]

    def put_key_record(self, kid: str, record: Mapping[str, Any], *, created_at: int) -> None:
        with self._write() as db:
            db.execute("INSERT INTO signing_keys (kid, record, created_at) VALUES (?, ?, ?)"
                       " ON CONFLICT (kid) DO UPDATE SET record = excluded.record",
                       (kid, json.dumps(dict(record)), created_at))

    def delete_key_record(self, kid: str) -> None:
        with self._write() as db:
            db.execute("DELETE FROM signing_keys WHERE kid = ?", (kid,))


# --- SQLite ------------------------------------------------------------------------------------

#: Schema 1. Kept as it was, so a test can build a schema 1 database.
_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    member_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    audience TEXT NOT NULL,
    scope TEXT NOT NULL,
    upstream_claims TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS sessions_member ON sessions (member_id);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    sid TEXT NOT NULL REFERENCES sessions (sid),
    client_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    retired_at INTEGER
);
CREATE INDEX IF NOT EXISTS refresh_tokens_sid ON refresh_tokens (sid);
CREATE TABLE IF NOT EXISTS spent_assertions (
    client_id TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (client_id, jti)
);
"""

#: What schema 2 added: /authorize, members and KMS key records. Applied to a new database, and to a schema 1 one.
_SCHEMA_2 = """
CREATE TABLE IF NOT EXISTS pending_authorizations (
    handle TEXT PRIMARY KEY,
    binding_hash TEXT NOT NULL,
    state_hash TEXT UNIQUE,
    request TEXT NOT NULL,
    upstream TEXT NOT NULL,
    identity TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash TEXT PRIMARY KEY,
    grant_data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    sid TEXT,
    reuse_attempted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY,
    upstream_subject TEXT NOT NULL UNIQUE,
    groups TEXT NOT NULL,
    org TEXT,
    metadata TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS members_org ON members (org);
CREATE TABLE IF NOT EXISTS signing_keys (
    kid TEXT PRIMARY KEY,
    record TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS consents (
    member_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (member_id, client_id, resource, scope)
);
"""

#: What schema 3 added: permission sets by reference and the revocation list. Applied to any earlier schema.
_SCHEMA_3 = """
CREATE TABLE IF NOT EXISTS permission_set_documents (
    version TEXT PRIMARY KEY,
    body BLOB NOT NULL,
    last_used_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_revoked ON sessions (revoked_at);
CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    present_at INTEGER NOT NULL,
    removed_at INTEGER
);
"""

#: What schema 4 added: the policy, for policy: store (B54). Applied to any earlier schema.
_SCHEMA_4 = """
CREATE TABLE IF NOT EXISTS policy_revisions (
    revision INTEGER PRIMARY KEY,
    body TEXT NOT NULL,
    saved_at INTEGER NOT NULL,
    saved_by TEXT NOT NULL,
    summary TEXT NOT NULL
);
"""

#: What schema 5 added: access requests, for access_requests: true (B58 to B64). Applied to any earlier schema.
_SCHEMA_5 = """
CREATE TABLE IF NOT EXISTS access_requests (
    id TEXT PRIMARY KEY,
    upstream_issuer TEXT NOT NULL,
    upstream_subject TEXT NOT NULL UNIQUE,
    email TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0,
    name TEXT,
    client_id TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS access_requests_seen ON access_requests (last_seen);
"""


class SqliteStore(SqlStore):
    """The store in one SQLite file, the default. Writes are serialised in
    process and use ``BEGIN IMMEDIATE``, so two replicas on one host (sharing
    the file) can't both rotate the same refresh token."""

    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            # Owner-only, like the key file: the store holds refresh-token
            # hashes and the upstream claims kept for admission hooks. SQLite
            # gives its -wal and -shm files the database file's mode.
            if not os.path.exists(self.path):
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            if self.path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._migrate()

    def _migrate(self) -> None:
        row = None
        if self._db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
            row = self._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
        if row is not None and row["value"] not in ("1", "2", "3", "4", SCHEMA_VERSION):
            raise RuntimeError(f"{self.path} has schema {row['value']}, this version needs {SCHEMA_VERSION}")
        self._db.executescript("BEGIN;" + _SCHEMA + _SCHEMA_2 + _SCHEMA_3 + _SCHEMA_4 + _SCHEMA_5 + "COMMIT;")
        if "origin" not in {r["name"] for r in self._db.execute("PRAGMA table_info(sessions)")}:
            self._db.execute("ALTER TABLE sessions ADD COLUMN origin TEXT NOT NULL DEFAULT 'id_token'")
        if row is None:
            self._db.execute("INSERT INTO meta (key, value) VALUES ('schema', ?)", (SCHEMA_VERSION,))
        elif row["value"] != SCHEMA_VERSION:
            self._db.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (SCHEMA_VERSION,))

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    @contextmanager
    def _read(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            yield self._db
