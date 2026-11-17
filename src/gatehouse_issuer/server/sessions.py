"""Sessions and refresh tokens (design G4), in SQLite by default.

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

:class:`SessionStore` is the protocol a Redis or Postgres store implements.

Phase 2 adds :class:`AuthorizationStore` for ``/authorize``: pending
authorization requests (ten minutes, bound to the browser that started
them), authorization codes (single use, 60 seconds, stored hashed; a second
use revokes the session the first one started) and remembered consents.
:class:`SqliteSessionStore` implements both, in the same file.
"""

from __future__ import annotations

import hashlib
import os
import json
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, Protocol, runtime_checkable

__all__ = [
    "AuthorizationStore",
    "CodeRedemption",
    "Consent",
    "PendingAuthorization",
    "RotateResult",
    "Session",
    "SessionStore",
    "SqliteMemberStore",
    "SqliteSessionStore",
    "hash_refresh_token",
    "hash_secret",
]

REFRESH_PREFIX = "gir_"
CODE_PREFIX = "gic_"
_SCHEMA_VERSION = "3"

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


@runtime_checkable
class AuthorizationStore(Protocol):
    def create_pending(
        self, *, binding: str, request: Mapping[str, Any], upstream: Mapping[str, Any], state: str | None,
        now: int, expires_at: int,
    ) -> str: ...

    def pending(self, handle: str) -> PendingAuthorization | None: ...

    def pending_by_state(self, state: str) -> PendingAuthorization | None: ...

    def attach_identity(self, handle: str, identity: Mapping[str, Any], *, now: int) -> bool: ...

    def finish_pending(self, handle: str, *, now: int) -> bool: ...

    def issue_code(self, grant: Mapping[str, Any], *, now: int, expires_at: int) -> str: ...

    def redeem_code(self, code: str, *, now: int) -> CodeRedemption: ...

    def bind_code_session(self, code: str, sid: str) -> bool: ...

    def remember_consent(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int,
                         expires_at: int) -> None: ...

    def consented(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int) -> bool: ...

    def consents(self, *, member_id: str | None = None, now: int) -> list[Consent]: ...

    def revoke_consents(self, member_id: str, client_id: str | None = None) -> int: ...


@runtime_checkable
class SessionStore(Protocol):
    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int, origin: str = "id_token",
    ) -> Session: ...

    def issue_refresh(self, sid: str, client_id: str, *, now: int, idle_seconds: int) -> str: ...

    def rotate_refresh(
        self, token: str, client_id: str, *, now: int, idle_seconds: int, grace_seconds: int
    ) -> RotateResult: ...

    def session(self, sid: str) -> Session | None: ...

    def session_for_refresh(self, token: str) -> tuple[Session, str] | None: ...

    def revoke_session(self, sid: str, reason: str, *, now: int) -> bool: ...

    def revoke_member(self, member_id: str, reason: str, *, now: int) -> list[str]: ...

    def sessions(self, *, member_id: str | None = None, now: int, include_dead: bool = False) -> list[Session]: ...

    def spend_assertion(self, client_id: str, jti: str, *, expires_at: int, now: int) -> bool: ...

    def ping(self) -> None: ...


@runtime_checkable
class PermissionSetStore(Protocol):
    """Permission-set documents by version (decision B37), so every replica
    can serve a version another one minted tokens for."""

    def put_permission_sets(self, version: str, body: bytes, *, now: int, prune_before: int) -> None:
        """Keep ``body`` under ``version``, marked used at ``now``, and drop
        versions last used before ``prune_before``."""

    def permission_sets(self, version: str) -> bytes | None: ...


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


def hash_refresh_token(token: str) -> str:
    # A 256-bit random secret needs no slow hash: there's nothing to guess.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


hash_secret = hash_refresh_token
"""The same hash, for codes, browser bindings and upstream ``state``."""


def _new_refresh_token() -> str:
    return REFRESH_PREFIX + secrets.token_urlsafe(32)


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

# Phase 2 (schema 2). Applied to a new database, and to a schema 1 one.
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

# Phase 3 (schema 3). Applied to a new database, and to a schema 1 or 2 one.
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


class SqliteSessionStore:
    """One SQLite file. Writes are serialised in-process and use
    ``BEGIN IMMEDIATE``, so two replicas on one host (sharing the file)
    can't both rotate the same refresh token."""

    def __init__(self, path: str | Path) -> None:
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
            row = None
            if self._db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
                row = self._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
            if row is not None and row["value"] not in ("1", "2", _SCHEMA_VERSION):
                raise RuntimeError(f"{self.path} has schema {row['value']}, this version needs {_SCHEMA_VERSION}")
            self._db.executescript("BEGIN;" + _SCHEMA + _SCHEMA_2 + _SCHEMA_3 + "COMMIT;")
            columns = {r["name"] for r in self._db.execute("PRAGMA table_info(sessions)")}
            if "origin" not in columns:
                self._db.execute("ALTER TABLE sessions ADD COLUMN origin TEXT NOT NULL DEFAULT 'id_token'")
            if row is None:
                self._db.execute("INSERT INTO meta (key, value) VALUES ('schema', ?)", (_SCHEMA_VERSION,))
            elif row["value"] != _SCHEMA_VERSION:
                self._db.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (_SCHEMA_VERSION,))
        self._writes = 0

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # --- helpers ------------------------------------------------------------------

    def _tx(self):
        store = self

        class _Tx:
            def __enter__(self_inner):
                store._lock.acquire()
                store._db.execute("BEGIN IMMEDIATE")
                return store._db

            def __exit__(self_inner, exc_type, exc, tb):
                try:
                    store._db.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    store._lock.release()
                return False

        return _Tx()

    @staticmethod
    def _session(row: sqlite3.Row | None) -> Session | None:
        if row is None:
            return None
        return Session(
            sid=row["sid"], member_id=row["member_id"], client_id=row["client_id"], audience=row["audience"],
            scope=row["scope"], upstream_claims=json.loads(row["upstream_claims"]), created_at=row["created_at"],
            expires_at=row["expires_at"], revoked_at=row["revoked_at"], revoked_reason=row["revoked_reason"],
            origin=row["origin"],
        )

    def _insert_refresh(self, db: sqlite3.Connection, sid: str, client_id: str, now: int, expires_at: int) -> str:
        token = _new_refresh_token()
        db.execute(
            "INSERT INTO refresh_tokens (token_hash, sid, client_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (hash_refresh_token(token), sid, client_id, now, expires_at),
        )
        return token

    def _maybe_purge(self, db: sqlite3.Connection, now: int) -> None:
        """Drop rows nothing can use any more, every few hundred writes."""
        self._writes += 1
        if self._writes % 500:
            return
        day = 86400
        db.execute("DELETE FROM spent_assertions WHERE expires_at < ?", (now - 600,))
        db.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (now - day,))
        db.execute(
            "DELETE FROM sessions WHERE expires_at < ? AND sid NOT IN (SELECT sid FROM refresh_tokens)",
            (now - 7 * day,),
        )
        db.execute("DELETE FROM pending_authorizations WHERE expires_at < ?", (now - day,))
        db.execute("DELETE FROM authorization_codes WHERE expires_at < ?", (now - day,))
        db.execute("DELETE FROM consents WHERE expires_at < ?", (now,))

    # --- SessionStore ----------------------------------------------------------------

    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int, origin: str = "id_token",
    ) -> Session:
        sid = "s_" + secrets.token_urlsafe(18)
        with self._tx() as db:
            db.execute(
                "INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at,"
                " expires_at, origin) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, member_id, client_id, audience, scope, json.dumps(dict(upstream_claims)), now, expires_at,
                 origin),
            )
            self._maybe_purge(db, now)
            return self._session(db.execute("SELECT * FROM sessions WHERE sid = ?", (sid,)).fetchone())  # type: ignore[return-value]

    def issue_refresh(self, sid: str, client_id: str, *, now: int, idle_seconds: int) -> str:
        with self._tx() as db:
            session = self._session(db.execute("SELECT * FROM sessions WHERE sid = ?", (sid,)).fetchone())
            if session is None or not session.live(now):
                raise ValueError("no live session")
            return self._insert_refresh(db, sid, client_id, now, min(now + idle_seconds, session.expires_at))

    def rotate_refresh(
        self, token: str, client_id: str, *, now: int, idle_seconds: int, grace_seconds: int
    ) -> RotateResult:
        if not isinstance(token, str) or not token.startswith(REFRESH_PREFIX) or len(token) > 128:
            return RotateResult("unknown")
        with self._tx() as db:
            row = db.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (hash_refresh_token(token),)).fetchone()
            if row is None:
                return RotateResult("unknown")
            session = self._session(db.execute("SELECT * FROM sessions WHERE sid = ?", (row["sid"],)).fetchone())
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
                    fresh = self._insert_refresh(db, session.sid, client_id, now, idle_expiry)
                    return RotateResult("sibling", session, fresh)
                db.execute(
                    "UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE sid = ?",
                    (now, "refresh token reuse", session.sid),
                )
                return RotateResult("reused", self._session(db.execute("SELECT * FROM sessions WHERE sid = ?", (session.sid,)).fetchone()))
            if now >= row["expires_at"]:
                return RotateResult("expired", session)
            db.execute("UPDATE refresh_tokens SET retired_at = ? WHERE token_hash = ?", (now, row["token_hash"]))
            fresh = self._insert_refresh(db, session.sid, client_id, now, idle_expiry)
            self._maybe_purge(db, now)
            return RotateResult("rotated", session, fresh)

    def session(self, sid: str) -> Session | None:
        with self._lock:
            return self._session(self._db.execute("SELECT * FROM sessions WHERE sid = ?", (sid,)).fetchone())

    def session_for_refresh(self, token: str) -> tuple[Session, str] | None:
        if not isinstance(token, str) or not token.startswith(REFRESH_PREFIX) or len(token) > 128:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT sid, client_id FROM refresh_tokens WHERE token_hash = ?", (hash_refresh_token(token),)
            ).fetchone()
            if row is None:
                return None
            session = self._session(self._db.execute("SELECT * FROM sessions WHERE sid = ?", (row["sid"],)).fetchone())
        return (session, row["client_id"]) if session else None

    def revoke_session(self, sid: str, reason: str, *, now: int) -> bool:
        with self._tx() as db:
            cursor = db.execute(
                "UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE sid = ? AND revoked_at IS NULL",
                (now, reason, sid),
            )
            return cursor.rowcount > 0

    def revoke_member(self, member_id: str, reason: str, *, now: int) -> list[str]:
        with self._tx() as db:
            sids = [r["sid"] for r in db.execute(
                "SELECT sid FROM sessions WHERE member_id = ? AND revoked_at IS NULL", (member_id,)
            )]
            db.execute(
                "UPDATE sessions SET revoked_at = ?, revoked_reason = ? WHERE member_id = ? AND revoked_at IS NULL",
                (now, reason, member_id),
            )
            return sids

    def sessions(self, *, member_id: str | None = None, now: int, include_dead: bool = False) -> list[Session]:
        query, args = "SELECT * FROM sessions", []
        if member_id is not None:
            query += " WHERE member_id = ?"
            args.append(member_id)
        query += " ORDER BY created_at"
        with self._lock:
            rows = [self._session(r) for r in self._db.execute(query, args)]
        return [s for s in rows if s is not None and (include_dead or s.live(now))]

    def spend_assertion(self, client_id: str, jti: str, *, expires_at: int, now: int) -> bool:
        """True the first time a client's assertion ``jti`` is seen, False on a replay."""
        with self._tx() as db:
            try:
                db.execute(
                    "INSERT INTO spent_assertions (client_id, jti, expires_at) VALUES (?, ?, ?)",
                    (client_id, jti, expires_at),
                )
            except sqlite3.IntegrityError:
                return False
            self._maybe_purge(db, now)
            return True

    def put_permission_sets(self, version: str, body: bytes, *, now: int, prune_before: int) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT INTO permission_set_documents (version, body, last_used_at) VALUES (?, ?, ?) "
                "ON CONFLICT (version) DO UPDATE SET last_used_at = MAX(last_used_at, excluded.last_used_at)",
                (version, body, now),
            )
            db.execute("DELETE FROM permission_set_documents WHERE last_used_at < ?", (prune_before,))

    def permission_sets(self, version: str) -> bytes | None:
        with self._lock:
            row = self._db.execute("SELECT body FROM permission_set_documents WHERE version = ?", (version,)).fetchone()
        return None if row is None else bytes(row["body"])

    def revoked_since(self, since: int) -> list[str]:
        with self._lock:
            rows = self._db.execute("SELECT sid FROM sessions WHERE revoked_at >= ? ORDER BY sid", (since,)).fetchall()
        return [r["sid"] for r in rows]

    def reconcile_principals(self, present: Mapping[str, str], *, now: int, prune_before: int) -> None:
        with self._tx() as db:
            for pid, kind in present.items():
                db.execute(
                    "INSERT INTO principals (id, kind, present_at) VALUES (?, ?, ?) "
                    "ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, "
                    "present_at = MAX(present_at, excluded.present_at)",
                    (pid, kind, now),
                )
            known = [r["id"] for r in db.execute(
                "SELECT id FROM principals WHERE removed_at IS NULL OR removed_at <= present_at")]
            for pid in known:
                if pid not in present:
                    db.execute("UPDATE principals SET removed_at = ? WHERE id = ?", (now, pid))
            db.execute("DELETE FROM principals WHERE removed_at IS NOT NULL AND removed_at >= present_at "
                       "AND removed_at < ?", (prune_before,))

    def removed_principals(self, since: int) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute("SELECT id, removed_at FROM principals WHERE removed_at >= ?", (since,)).fetchall()
        return {r["id"]: r["removed_at"] for r in rows}

    def ping(self) -> None:
        with self._lock:
            self._db.execute("SELECT 1").fetchone()

    @property
    def member_store(self) -> SqliteMemberStore:
        """Members in this file, for ``membership: store`` (B19)."""
        return SqliteMemberStore(self)

    # --- signing-key records, for a KMS key backend (B20) -------------------------------

    def key_records(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute("SELECT record FROM signing_keys ORDER BY created_at, kid").fetchall()
        return [json.loads(r["record"]) for r in rows]

    def put_key_record(self, kid: str, record: Mapping[str, Any], *, created_at: int) -> None:
        with self._tx() as db:
            db.execute("INSERT INTO signing_keys (kid, record, created_at) VALUES (?, ?, ?)"
                       " ON CONFLICT (kid) DO UPDATE SET record = excluded.record",
                       (kid, json.dumps(dict(record)), created_at))

    def delete_key_record(self, kid: str) -> None:
        with self._tx() as db:
            db.execute("DELETE FROM signing_keys WHERE kid = ?", (kid,))

    # --- AuthorizationStore ------------------------------------------------------------

    @staticmethod
    def _pending(row: sqlite3.Row | None) -> PendingAuthorization | None:
        if row is None:
            return None
        return PendingAuthorization(
            handle=row["handle"], binding_hash=row["binding_hash"], request=json.loads(row["request"]),
            upstream=json.loads(row["upstream"]),
            identity=json.loads(row["identity"]) if row["identity"] is not None else None,
            created_at=row["created_at"], expires_at=row["expires_at"], used_at=row["used_at"],
        )

    def create_pending(
        self, *, binding: str, request: Mapping[str, Any], upstream: Mapping[str, Any], state: str | None,
        now: int, expires_at: int,
    ) -> str:
        handle = "gip_" + secrets.token_urlsafe(24)
        with self._tx() as db:
            db.execute(
                "INSERT INTO pending_authorizations (handle, binding_hash, state_hash, request, upstream, created_at,"
                " expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (handle, hash_secret(binding), hash_secret(state) if state else None, json.dumps(dict(request)),
                 json.dumps(dict(upstream)), now, expires_at),
            )
            self._maybe_purge(db, now)
        return handle

    def pending(self, handle: str) -> PendingAuthorization | None:
        if not isinstance(handle, str) or not handle.startswith("gip_") or len(handle) > 64:
            return None
        with self._lock:
            return self._pending(
                self._db.execute("SELECT * FROM pending_authorizations WHERE handle = ?", (handle,)).fetchone()
            )

    def pending_by_state(self, state: str) -> PendingAuthorization | None:
        if not isinstance(state, str) or not state or len(state) > 128:
            return None
        with self._lock:
            return self._pending(self._db.execute(
                "SELECT * FROM pending_authorizations WHERE state_hash = ?", (hash_secret(state),)
            ).fetchone())

    def attach_identity(self, handle: str, identity: Mapping[str, Any], *, now: int) -> bool:
        """Record who signed in, once, on a live request."""
        with self._tx() as db:
            cursor = db.execute(
                "UPDATE pending_authorizations SET identity = ? WHERE handle = ? AND identity IS NULL"
                " AND used_at IS NULL AND expires_at > ?",
                (json.dumps(dict(identity)), handle, now),
            )
            return cursor.rowcount == 1

    def finish_pending(self, handle: str, *, now: int) -> bool:
        """Use a request up, once: True for the one caller that gets to."""
        with self._tx() as db:
            cursor = db.execute(
                "UPDATE pending_authorizations SET used_at = ? WHERE handle = ? AND used_at IS NULL AND expires_at > ?",
                (now, handle, now),
            )
            return cursor.rowcount == 1

    def issue_code(self, grant: Mapping[str, Any], *, now: int, expires_at: int) -> str:
        code = CODE_PREFIX + secrets.token_urlsafe(32)
        with self._tx() as db:
            db.execute(
                "INSERT INTO authorization_codes (code_hash, grant_data, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (hash_secret(code), json.dumps(dict(grant)), now, expires_at),
            )
        return code

    def redeem_code(self, code: str, *, now: int) -> CodeRedemption:
        if not isinstance(code, str) or not code.startswith(CODE_PREFIX) or len(code) > 128:
            return CodeRedemption("unknown")
        with self._tx() as db:
            row = db.execute("SELECT * FROM authorization_codes WHERE code_hash = ?", (hash_secret(code),)).fetchone()
            if row is None:
                return CodeRedemption("unknown")
            if row["used_at"] is not None:
                db.execute("UPDATE authorization_codes SET reuse_attempted = 1 WHERE code_hash = ?", (row["code_hash"],))
                return CodeRedemption("reused", sid=row["sid"])
            if now >= row["expires_at"]:
                return CodeRedemption("expired")
            db.execute("UPDATE authorization_codes SET used_at = ? WHERE code_hash = ?", (now, row["code_hash"]))
            return CodeRedemption("ok", grant=json.loads(row["grant_data"]))

    def bind_code_session(self, code: str, sid: str) -> bool:
        """Note the session a code started. False if someone tried the code
        again meanwhile: the caller then revokes that session."""
        with self._tx() as db:
            db.execute("UPDATE authorization_codes SET sid = ? WHERE code_hash = ?", (sid, hash_secret(code)))
            row = db.execute(
                "SELECT reuse_attempted FROM authorization_codes WHERE code_hash = ?", (hash_secret(code),)
            ).fetchone()
            return row is not None and not row["reuse_attempted"]

    def remember_consent(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int,
                         expires_at: int) -> None:
        with self._tx() as db:
            db.execute(
                "INSERT OR REPLACE INTO consents (member_id, client_id, resource, scope, granted_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (member_id, client_id, resource, _scope_key(scope), now, expires_at),
            )

    def consented(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int) -> bool:
        """Whether a live consent covers every scope asked for."""
        wanted = set(scope.split())
        with self._lock:
            rows = self._db.execute(
                "SELECT scope FROM consents WHERE member_id = ? AND client_id = ? AND resource = ? AND expires_at > ?",
                (member_id, client_id, resource, now),
            ).fetchall()
        return any(wanted <= set(r["scope"].split()) for r in rows)

    def consents(self, *, member_id: str | None = None, now: int) -> list[Consent]:
        query, args = "SELECT * FROM consents WHERE expires_at > ?", [now]
        if member_id is not None:
            query += " AND member_id = ?"
            args.append(member_id)
        with self._lock:
            rows = self._db.execute(query + " ORDER BY granted_at", args).fetchall()
        return [Consent(r["member_id"], r["client_id"], r["resource"], r["scope"], r["granted_at"], r["expires_at"])
                for r in rows]

    def revoke_consents(self, member_id: str, client_id: str | None = None) -> int:
        with self._tx() as db:
            if client_id is None:
                cursor = db.execute("DELETE FROM consents WHERE member_id = ?", (member_id,))
            else:
                cursor = db.execute("DELETE FROM consents WHERE member_id = ? AND client_id = ?", (member_id, client_id))
            return cursor.rowcount


class SqliteMemberStore:
    """Members in the store (``membership: store``, decision B19), in the
    session store's SQLite file. Policy (groups, permission sets, clients)
    stays in the YAML; only who is who lives here."""

    def __init__(self, sessions: SqliteSessionStore) -> None:
        self._s = sessions

    @staticmethod
    def _member(row: sqlite3.Row | None) -> Any:
        from types import MappingProxyType

        from .membership import Member

        if row is None:
            return None
        return Member(row["id"], row["upstream_subject"], tuple(json.loads(row["groups"])), row["org"],
                      MappingProxyType(json.loads(row["metadata"])))

    def member(self, member_id: str) -> Any:
        with self._s._lock:
            return self._member(self._s._db.execute("SELECT * FROM members WHERE id = ?", (member_id,)).fetchone())

    def member_by_upstream(self, upstream_subject: str) -> Any:
        with self._s._lock:
            return self._member(self._s._db.execute(
                "SELECT * FROM members WHERE upstream_subject = ?", (upstream_subject,)).fetchone())

    def members(self, *, org: str | None = None) -> list[Any]:
        query, args = "SELECT * FROM members", []
        if org is not None:
            query, args = query + " WHERE org = ?", [org]
        with self._s._lock:
            return [self._member(r) for r in self._s._db.execute(query + " ORDER BY id", args)]

    def count(self) -> int:
        with self._s._lock:
            return self._s._db.execute("SELECT COUNT(*) AS n FROM members").fetchone()["n"]

    def put_member(self, member: Any, *, now: int) -> bool:
        """Create or replace. True if it was created. ``ValueError`` if its
        upstream subject already belongs to another member."""
        with self._s._tx() as db:
            clash = db.execute("SELECT id FROM members WHERE upstream_subject = ? AND id != ?",
                               (member.upstream_subject, member.id)).fetchone()
            if clash is not None:
                raise ValueError("that upstream subject already belongs to another member")
            existed = db.execute("SELECT 1 FROM members WHERE id = ?", (member.id,)).fetchone() is not None
            db.execute(
                "INSERT OR REPLACE INTO members (id, upstream_subject, groups, org, metadata, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (member.id, member.upstream_subject, json.dumps(list(member.groups)), member.org,
                 json.dumps(dict(member.metadata)), now),
            )
            return not existed

    def delete_member(self, member_id: str) -> bool:
        with self._s._tx() as db:
            return db.execute("DELETE FROM members WHERE id = ?", (member_id,)).rowcount == 1


def _scope_key(scope: str) -> str:
    return " ".join(sorted(set(scope.split())))
