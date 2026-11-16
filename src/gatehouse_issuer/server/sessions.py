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

__all__ = ["RotateResult", "Session", "SessionStore", "SqliteSessionStore", "hash_refresh_token"]

REFRESH_PREFIX = "gir_"
_SCHEMA_VERSION = "1"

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

    def live(self, now: int) -> bool:
        return self.revoked_at is None and now < self.expires_at


@dataclass(frozen=True)
class RotateResult:
    status: RotateStatus
    session: Session | None = None
    refresh_token: str | None = None
    """The new refresh token, for ``rotated`` and ``sibling``."""


@runtime_checkable
class SessionStore(Protocol):
    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int,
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


def hash_refresh_token(token: str) -> str:
    # A 256-bit random secret needs no slow hash: there's nothing to guess.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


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
            self._db.executescript(_SCHEMA)
            row = self._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
            if row is None:
                self._db.execute("INSERT INTO meta (key, value) VALUES ('schema', ?)", (_SCHEMA_VERSION,))
            elif row["value"] != _SCHEMA_VERSION:
                raise RuntimeError(f"{self.path} has schema {row['value']}, this version needs {_SCHEMA_VERSION}")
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

    # --- SessionStore ----------------------------------------------------------------

    def create_session(
        self, *, member_id: str, client_id: str, audience: str, scope: str,
        upstream_claims: Mapping[str, Any], now: int, expires_at: int,
    ) -> Session:
        sid = "s_" + secrets.token_urlsafe(18)
        with self._tx() as db:
            db.execute(
                "INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, member_id, client_id, audience, scope, json.dumps(dict(upstream_claims)), now, expires_at),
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
                if now - row["retired_at"] <= grace_seconds:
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

    def ping(self) -> None:
        with self._lock:
            self._db.execute("SELECT 1").fetchone()
