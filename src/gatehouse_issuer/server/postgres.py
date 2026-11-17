"""The store in Postgres (decision B20): ``pip install gatehouse-issuer[postgres]``.

::

    store:
      postgres: postgresql://issuer@db.internal/issuer   # no password here
      schema: issuer                                     # optional

One class implements everything the SQLite file holds: sessions and refresh
tokens, spent assertions, pending authorizations, codes, consents, members
(``membership: store``) and the signing-key records a KMS backend keeps.
It's psycopg 3 with its connection pool, synchronous, run in worker threads
like the SQLite store, so every replica shares one store:

- rotating a refresh token and redeeming a code lock their row
  (``SELECT ... FOR UPDATE``), so two replicas can't both rotate one token
  or both redeem one code;
- spending an assertion is ``INSERT ... ON CONFLICT DO NOTHING``;
- the schema is created under an advisory lock, so replicas starting
  together don't race.

The DSN may not carry a password: the config is meant for version
control. libpq's own sources supply it (``PGPASSWORD``, ``~/.pgpass``,
``PGPASSFILE``, or IAM authentication).
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from types import MappingProxyType
from typing import Any, Mapping

from .sessions import (
    CODE_PREFIX,
    REFRESH_PREFIX,
    CodeRedemption,
    Consent,
    PendingAuthorization,
    RotateResult,
    Session,
    _new_refresh_token,
    _scope_key,
    hash_refresh_token,
    hash_secret,
)

__all__ = ["PostgresStore"]

_SCHEMA_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
_SCHEMA_VERSION = "3"
_DDL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY, member_id TEXT NOT NULL, client_id TEXT NOT NULL, audience TEXT NOT NULL,
    scope TEXT NOT NULL, upstream_claims TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
    revoked_at BIGINT, revoked_reason TEXT, origin TEXT NOT NULL DEFAULT 'id_token'
);
CREATE INDEX IF NOT EXISTS sessions_member ON sessions (member_id);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY, sid TEXT NOT NULL REFERENCES sessions (sid) ON DELETE CASCADE,
    client_id TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, retired_at BIGINT
);
CREATE INDEX IF NOT EXISTS refresh_tokens_sid ON refresh_tokens (sid);
CREATE TABLE IF NOT EXISTS spent_assertions (
    client_id TEXT NOT NULL, jti TEXT NOT NULL, expires_at BIGINT NOT NULL, PRIMARY KEY (client_id, jti)
);
CREATE TABLE IF NOT EXISTS pending_authorizations (
    handle TEXT PRIMARY KEY, binding_hash TEXT NOT NULL, state_hash TEXT UNIQUE, request TEXT NOT NULL,
    upstream TEXT NOT NULL, identity TEXT, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT
);
CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash TEXT PRIMARY KEY, grant_data TEXT NOT NULL, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
    used_at BIGINT, sid TEXT, reuse_attempted BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE TABLE IF NOT EXISTS consents (
    member_id TEXT NOT NULL, client_id TEXT NOT NULL, resource TEXT NOT NULL, scope TEXT NOT NULL,
    granted_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, PRIMARY KEY (member_id, client_id, resource, scope)
);
CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY, upstream_subject TEXT NOT NULL UNIQUE, groups TEXT NOT NULL, org TEXT,
    metadata TEXT NOT NULL, updated_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS members_org ON members (org);
CREATE TABLE IF NOT EXISTS signing_keys (
    kid TEXT PRIMARY KEY, record TEXT NOT NULL, created_at BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS permission_set_documents (
    version TEXT PRIMARY KEY, body BYTEA NOT NULL, last_used_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_revoked ON sessions (revoked_at);
CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, present_at BIGINT NOT NULL, removed_at BIGINT
);
"""
#: Earlier schemas this one is a superset of: its tables are all created IF NOT EXISTS.
_UPGRADES_FROM = ("2",)


def dsn_has_password(dsn: str) -> bool:
    if dsn.startswith(("postgresql://", "postgres://")):
        import urllib.parse

        parts = urllib.parse.urlsplit(dsn)
        return parts.password is not None or "password=" in parts.query.lower()
    return re.search(r"(?:^|\s)password\s*=", dsn, re.I) is not None


class PostgresStore:
    def __init__(self, dsn: str, *, schema: str | None = None, min_size: int = 1, max_size: int = 10) -> None:
        try:
            import psycopg  # noqa: F401
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError:  # pragma: no cover - the extra is the documented way in
            raise RuntimeError("the Postgres store needs pip install 'gatehouse-issuer[postgres]'") from None
        if dsn_has_password(dsn):
            raise ValueError("keep the Postgres password out of the DSN: use PGPASSWORD, ~/.pgpass or IAM")
        if schema is not None and not _SCHEMA_NAME.fullmatch(schema):
            raise ValueError("store.schema must be a lower-case SQL identifier")
        self.schema = schema

        def configure(conn: Any) -> None:
            if schema is not None:
                conn.execute(f'SET search_path TO "{schema}"')
                conn.commit()

        self._pool = ConnectionPool(dsn, min_size=min_size, max_size=max_size, open=True, configure=configure,
                                    kwargs={"row_factory": dict_row, "autocommit": False},
                                    check=ConnectionPool.check_connection)
        self._writes = 0
        self._writes_lock = threading.Lock()
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('gatehouse-issuer-schema'))")
            if schema is not None:
                conn.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
                conn.execute(f'SET LOCAL search_path TO "{schema}"')
            for statement in filter(None, (s.strip() for s in _DDL.split(";"))):
                conn.execute(statement)
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is None:
                conn.execute("INSERT INTO meta (key, value) VALUES ('schema', %s)", (_SCHEMA_VERSION,))
            elif row["value"] in _UPGRADES_FROM:
                conn.execute("UPDATE meta SET value = %s WHERE key = 'schema'", (_SCHEMA_VERSION,))
            elif row["value"] != _SCHEMA_VERSION:
                raise RuntimeError(f"the Postgres store has schema {row['value']}, this version needs {_SCHEMA_VERSION}")

    def close(self) -> None:
        self._pool.close()

    @property
    def member_store(self) -> PostgresStore:
        return self

    # --- helpers --------------------------------------------------------------------

    def _tx(self):
        store = self

        class _Tx:
            def __enter__(self_inner):
                self_inner.cm = store._pool.connection()
                conn = self_inner.cm.__enter__()
                self_inner.tx = conn.transaction()
                self_inner.tx.__enter__()
                return conn

            def __exit__(self_inner, *exc):
                try:
                    self_inner.tx.__exit__(*exc)
                finally:
                    self_inner.cm.__exit__(*exc)
                return False

        return _Tx()

    def _one(self, query: str, args: tuple = ()) -> dict[str, Any] | None:
        with self._tx() as conn:
            return conn.execute(query, args).fetchone()

    @staticmethod
    def _session(row: Mapping[str, Any] | None) -> Session | None:
        if row is None:
            return None
        return Session(
            sid=row["sid"], member_id=row["member_id"], client_id=row["client_id"], audience=row["audience"],
            scope=row["scope"], upstream_claims=json.loads(row["upstream_claims"]), created_at=row["created_at"],
            expires_at=row["expires_at"], revoked_at=row["revoked_at"], revoked_reason=row["revoked_reason"],
            origin=row["origin"],
        )

    def _insert_refresh(self, conn: Any, sid: str, client_id: str, now: int, expires_at: int) -> str:
        token = _new_refresh_token()
        conn.execute("INSERT INTO refresh_tokens (token_hash, sid, client_id, created_at, expires_at)"
                     " VALUES (%s, %s, %s, %s, %s)", (hash_refresh_token(token), sid, client_id, now, expires_at))
        return token

    def _maybe_purge(self, conn: Any, now: int) -> None:
        with self._writes_lock:
            self._writes += 1
            if self._writes % 500:
                return
        day = 86400
        conn.execute("DELETE FROM spent_assertions WHERE expires_at < %s", (now - 600,))
        conn.execute("DELETE FROM refresh_tokens WHERE expires_at < %s", (now - day,))
        conn.execute("DELETE FROM sessions WHERE expires_at < %s AND sid NOT IN (SELECT sid FROM refresh_tokens)",
                     (now - 7 * day,))
        conn.execute("DELETE FROM pending_authorizations WHERE expires_at < %s", (now - day,))
        conn.execute("DELETE FROM authorization_codes WHERE expires_at < %s", (now - day,))
        conn.execute("DELETE FROM consents WHERE expires_at < %s", (now,))

    # --- SessionStore ----------------------------------------------------------------

    def create_session(self, *, member_id: str, client_id: str, audience: str, scope: str,
                       upstream_claims: Mapping[str, Any], now: int, expires_at: int, origin: str = "id_token") -> Session:
        sid = "s_" + secrets.token_urlsafe(18)
        with self._tx() as conn:
            row = conn.execute(
                "INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at,"
                " expires_at, origin) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *",
                (sid, member_id, client_id, audience, scope, json.dumps(dict(upstream_claims)), now, expires_at, origin),
            ).fetchone()
            self._maybe_purge(conn, now)
        return self._session(row)  # type: ignore[return-value]

    def issue_refresh(self, sid: str, client_id: str, *, now: int, idle_seconds: int) -> str:
        with self._tx() as conn:
            session = self._session(conn.execute("SELECT * FROM sessions WHERE sid = %s FOR UPDATE", (sid,)).fetchone())
            if session is None or not session.live(now):
                raise ValueError("no live session")
            return self._insert_refresh(conn, sid, client_id, now, min(now + idle_seconds, session.expires_at))

    def rotate_refresh(self, token: str, client_id: str, *, now: int, idle_seconds: int,
                       grace_seconds: int) -> RotateResult:
        if not isinstance(token, str) or not token.startswith(REFRESH_PREFIX) or len(token) > 128:
            return RotateResult("unknown")
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM refresh_tokens WHERE token_hash = %s FOR UPDATE",
                               (hash_refresh_token(token),)).fetchone()
            if row is None:
                return RotateResult("unknown")
            session = self._session(conn.execute("SELECT * FROM sessions WHERE sid = %s FOR UPDATE",
                                                 (row["sid"],)).fetchone())
            assert session is not None
            if row["client_id"] != client_id:
                return RotateResult("wrong_client", session)
            if session.revoked_at is not None:
                return RotateResult("revoked", session)
            if now >= session.expires_at:
                return RotateResult("expired", session)
            idle_expiry = min(now + idle_seconds, session.expires_at)
            if row["retired_at"] is not None:
                if grace_seconds > 0 and now - row["retired_at"] <= grace_seconds:
                    return RotateResult("sibling", session, self._insert_refresh(conn, session.sid, client_id, now,
                                                                                 idle_expiry))
                revoked = conn.execute(
                    "UPDATE sessions SET revoked_at = %s, revoked_reason = %s WHERE sid = %s RETURNING *",
                    (now, "refresh token reuse", session.sid)).fetchone()
                return RotateResult("reused", self._session(revoked))
            if now >= row["expires_at"]:
                return RotateResult("expired", session)
            conn.execute("UPDATE refresh_tokens SET retired_at = %s WHERE token_hash = %s", (now, row["token_hash"]))
            fresh = self._insert_refresh(conn, session.sid, client_id, now, idle_expiry)
            self._maybe_purge(conn, now)
            return RotateResult("rotated", session, fresh)

    def session(self, sid: str) -> Session | None:
        return self._session(self._one("SELECT * FROM sessions WHERE sid = %s", (sid,)))

    def session_for_refresh(self, token: str) -> tuple[Session, str] | None:
        if not isinstance(token, str) or not token.startswith(REFRESH_PREFIX) or len(token) > 128:
            return None
        row = self._one("SELECT s.*, r.client_id AS owner FROM refresh_tokens r JOIN sessions s ON s.sid = r.sid"
                        " WHERE r.token_hash = %s", (hash_refresh_token(token),))
        if row is None:
            return None
        return self._session(row), row["owner"]  # type: ignore[return-value]

    def revoke_session(self, sid: str, reason: str, *, now: int) -> bool:
        with self._tx() as conn:
            return conn.execute("UPDATE sessions SET revoked_at = %s, revoked_reason = %s"
                                " WHERE sid = %s AND revoked_at IS NULL", (now, reason, sid)).rowcount > 0

    def revoke_member(self, member_id: str, reason: str, *, now: int) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute("UPDATE sessions SET revoked_at = %s, revoked_reason = %s"
                                " WHERE member_id = %s AND revoked_at IS NULL RETURNING sid",
                                (now, reason, member_id)).fetchall()
        return [r["sid"] for r in rows]

    def sessions(self, *, member_id: str | None = None, now: int, include_dead: bool = False) -> list[Session]:
        query, args = "SELECT * FROM sessions", ()
        if member_id is not None:
            query, args = query + " WHERE member_id = %s", (member_id,)
        with self._tx() as conn:
            rows = conn.execute(query + " ORDER BY created_at, sid", args).fetchall()
        found = [self._session(r) for r in rows]
        return [s for s in found if s is not None and (include_dead or s.live(now))]

    def spend_assertion(self, client_id: str, jti: str, *, expires_at: int, now: int) -> bool:
        with self._tx() as conn:
            spent = conn.execute("INSERT INTO spent_assertions (client_id, jti, expires_at) VALUES (%s, %s, %s)"
                                 " ON CONFLICT DO NOTHING", (client_id, jti, expires_at)).rowcount == 1
            self._maybe_purge(conn, now)
            return spent

    def put_permission_sets(self, version: str, body: bytes, *, now: int, prune_before: int) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO permission_set_documents (version, body, last_used_at) VALUES (%s, %s, %s) "
                "ON CONFLICT (version) DO UPDATE SET last_used_at = "
                "GREATEST(permission_set_documents.last_used_at, EXCLUDED.last_used_at)",
                (version, body, now),
            )
            conn.execute("DELETE FROM permission_set_documents WHERE last_used_at < %s", (prune_before,))

    def permission_sets(self, version: str) -> bytes | None:
        row = self._one("SELECT body FROM permission_set_documents WHERE version = %s", (version,))
        return None if row is None else bytes(row["body"])

    def revoked_since(self, since: int) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute("SELECT sid FROM sessions WHERE revoked_at >= %s ORDER BY sid", (since,)).fetchall()
        return [r["sid"] for r in rows]

    def reconcile_principals(self, present: Mapping[str, str], *, now: int, prune_before: int) -> None:
        with self._tx() as conn:
            for pid, kind in present.items():
                conn.execute(
                    "INSERT INTO principals (id, kind, present_at) VALUES (%s, %s, %s) "
                    "ON CONFLICT (id) DO UPDATE SET kind = EXCLUDED.kind, "
                    "present_at = GREATEST(principals.present_at, EXCLUDED.present_at)",
                    (pid, kind, now),
                )
            known = [r["id"] for r in conn.execute(
                "SELECT id FROM principals WHERE removed_at IS NULL OR removed_at <= present_at").fetchall()]
            for pid in known:
                if pid not in present:
                    conn.execute("UPDATE principals SET removed_at = %s WHERE id = %s", (now, pid))
            conn.execute("DELETE FROM principals WHERE removed_at IS NOT NULL AND removed_at >= present_at "
                         "AND removed_at < %s", (prune_before,))

    def removed_principals(self, since: int) -> dict[str, int]:
        with self._tx() as conn:
            rows = conn.execute("SELECT id, removed_at FROM principals WHERE removed_at >= %s", (since,)).fetchall()
        return {r["id"]: r["removed_at"] for r in rows}

    def ping(self) -> None:
        self._one("SELECT 1 AS ok")

    # --- AuthorizationStore -----------------------------------------------------------

    @staticmethod
    def _pending(row: Mapping[str, Any] | None) -> PendingAuthorization | None:
        if row is None:
            return None
        return PendingAuthorization(
            handle=row["handle"], binding_hash=row["binding_hash"], request=json.loads(row["request"]),
            upstream=json.loads(row["upstream"]), identity=json.loads(row["identity"]) if row["identity"] else None,
            created_at=row["created_at"], expires_at=row["expires_at"], used_at=row["used_at"],
        )

    def create_pending(self, *, binding: str, request: Mapping[str, Any], upstream: Mapping[str, Any],
                       state: str | None, now: int, expires_at: int) -> str:
        handle = "gip_" + secrets.token_urlsafe(24)
        with self._tx() as conn:
            conn.execute("INSERT INTO pending_authorizations (handle, binding_hash, state_hash, request, upstream,"
                         " created_at, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                         (handle, hash_secret(binding), hash_secret(state) if state else None,
                          json.dumps(dict(request)), json.dumps(dict(upstream)), now, expires_at))
            self._maybe_purge(conn, now)
        return handle

    def pending(self, handle: str) -> PendingAuthorization | None:
        if not isinstance(handle, str) or not handle.startswith("gip_") or len(handle) > 64:
            return None
        return self._pending(self._one("SELECT * FROM pending_authorizations WHERE handle = %s", (handle,)))

    def pending_by_state(self, state: str) -> PendingAuthorization | None:
        if not isinstance(state, str) or not state or len(state) > 128:
            return None
        return self._pending(self._one("SELECT * FROM pending_authorizations WHERE state_hash = %s",
                                       (hash_secret(state),)))

    def attach_identity(self, handle: str, identity: Mapping[str, Any], *, now: int) -> bool:
        with self._tx() as conn:
            return conn.execute("UPDATE pending_authorizations SET identity = %s WHERE handle = %s"
                                " AND identity IS NULL AND used_at IS NULL AND expires_at > %s",
                                (json.dumps(dict(identity)), handle, now)).rowcount == 1

    def finish_pending(self, handle: str, *, now: int) -> bool:
        with self._tx() as conn:
            return conn.execute("UPDATE pending_authorizations SET used_at = %s WHERE handle = %s"
                                " AND used_at IS NULL AND expires_at > %s", (now, handle, now)).rowcount == 1

    def issue_code(self, grant: Mapping[str, Any], *, now: int, expires_at: int) -> str:
        code = CODE_PREFIX + secrets.token_urlsafe(32)
        with self._tx() as conn:
            conn.execute("INSERT INTO authorization_codes (code_hash, grant_data, created_at, expires_at)"
                         " VALUES (%s, %s, %s, %s)", (hash_secret(code), json.dumps(dict(grant)), now, expires_at))
        return code

    def redeem_code(self, code: str, *, now: int) -> CodeRedemption:
        if not isinstance(code, str) or not code.startswith(CODE_PREFIX) or len(code) > 128:
            return CodeRedemption("unknown")
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM authorization_codes WHERE code_hash = %s FOR UPDATE",
                               (hash_secret(code),)).fetchone()
            if row is None:
                return CodeRedemption("unknown")
            if row["used_at"] is not None:
                conn.execute("UPDATE authorization_codes SET reuse_attempted = TRUE WHERE code_hash = %s",
                             (row["code_hash"],))
                return CodeRedemption("reused", sid=row["sid"])
            if now >= row["expires_at"]:
                return CodeRedemption("expired")
            conn.execute("UPDATE authorization_codes SET used_at = %s WHERE code_hash = %s", (now, row["code_hash"]))
            return CodeRedemption("ok", grant=json.loads(row["grant_data"]))

    def bind_code_session(self, code: str, sid: str) -> bool:
        with self._tx() as conn:
            row = conn.execute("UPDATE authorization_codes SET sid = %s WHERE code_hash = %s RETURNING reuse_attempted",
                               (sid, hash_secret(code))).fetchone()
            return row is not None and not row["reuse_attempted"]

    def remember_consent(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int,
                         expires_at: int) -> None:
        with self._tx() as conn:
            conn.execute("INSERT INTO consents (member_id, client_id, resource, scope, granted_at, expires_at)"
                         " VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (member_id, client_id, resource, scope)"
                         " DO UPDATE SET granted_at = EXCLUDED.granted_at, expires_at = EXCLUDED.expires_at",
                         (member_id, client_id, resource, _scope_key(scope), now, expires_at))

    def consented(self, *, member_id: str, client_id: str, resource: str, scope: str, now: int) -> bool:
        wanted = set(scope.split())
        with self._tx() as conn:
            rows = conn.execute("SELECT scope FROM consents WHERE member_id = %s AND client_id = %s AND resource = %s"
                                " AND expires_at > %s", (member_id, client_id, resource, now)).fetchall()
        return any(wanted <= set(r["scope"].split()) for r in rows)

    def consents(self, *, member_id: str | None = None, now: int) -> list[Consent]:
        query, args = "SELECT * FROM consents WHERE expires_at > %s", [now]
        if member_id is not None:
            query += " AND member_id = %s"
            args.append(member_id)
        with self._tx() as conn:
            rows = conn.execute(query + " ORDER BY granted_at", args).fetchall()
        return [Consent(r["member_id"], r["client_id"], r["resource"], r["scope"], r["granted_at"], r["expires_at"])
                for r in rows]

    def revoke_consents(self, member_id: str, client_id: str | None = None) -> int:
        with self._tx() as conn:
            if client_id is None:
                return conn.execute("DELETE FROM consents WHERE member_id = %s", (member_id,)).rowcount
            return conn.execute("DELETE FROM consents WHERE member_id = %s AND client_id = %s",
                                (member_id, client_id)).rowcount

    # --- members (membership: store) ---------------------------------------------------------

    @staticmethod
    def _member(row: Mapping[str, Any] | None) -> Any:
        from .membership import Member

        if row is None:
            return None
        return Member(row["id"], row["upstream_subject"], tuple(json.loads(row["groups"])), row["org"],
                      MappingProxyType(json.loads(row["metadata"])))

    def member(self, member_id: str) -> Any:
        return self._member(self._one("SELECT * FROM members WHERE id = %s", (member_id,)))

    def member_by_upstream(self, upstream_subject: str) -> Any:
        return self._member(self._one("SELECT * FROM members WHERE upstream_subject = %s", (upstream_subject,)))

    def members(self, *, org: str | None = None) -> list[Any]:
        query, args = "SELECT * FROM members", ()
        if org is not None:
            query, args = query + " WHERE org = %s", (org,)
        with self._tx() as conn:
            return [self._member(r) for r in conn.execute(query + " ORDER BY id", args).fetchall()]

    def count(self) -> int:
        return self._one("SELECT COUNT(*) AS n FROM members")["n"]  # type: ignore[index]

    def put_member(self, member: Any, *, now: int) -> bool:
        with self._tx() as conn:
            conn.execute("LOCK TABLE members IN SHARE ROW EXCLUSIVE MODE")
            clash = conn.execute("SELECT id FROM members WHERE upstream_subject = %s AND id != %s",
                                 (member.upstream_subject, member.id)).fetchone()
            if clash is not None:
                raise ValueError("that upstream subject already belongs to another member")
            row = conn.execute(
                "INSERT INTO members (id, upstream_subject, groups, org, metadata, updated_at)"
                " VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (id) DO UPDATE SET upstream_subject ="
                " EXCLUDED.upstream_subject, groups = EXCLUDED.groups, org = EXCLUDED.org, metadata = EXCLUDED.metadata,"
                " updated_at = EXCLUDED.updated_at RETURNING (xmax = 0) AS created",
                (member.id, member.upstream_subject, json.dumps(list(member.groups)), member.org,
                 json.dumps(dict(member.metadata)), now)).fetchone()
            return bool(row["created"])

    def delete_member(self, member_id: str) -> bool:
        with self._tx() as conn:
            return conn.execute("DELETE FROM members WHERE id = %s", (member_id,)).rowcount == 1

    # --- signing-key records, for a KMS key backend (B20) -------------------------------------

    def key_records(self) -> list[dict[str, Any]]:
        with self._tx() as conn:
            rows = conn.execute("SELECT record FROM signing_keys ORDER BY created_at, kid").fetchall()
        return [json.loads(r["record"]) for r in rows]

    def put_key_record(self, kid: str, record: Mapping[str, Any], *, created_at: int) -> None:
        with self._tx() as conn:
            conn.execute("INSERT INTO signing_keys (kid, record, created_at) VALUES (%s, %s, %s)"
                         " ON CONFLICT (kid) DO UPDATE SET record = EXCLUDED.record",
                         (kid, json.dumps(dict(record)), created_at))

    def delete_key_record(self, kid: str) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM signing_keys WHERE kid = %s", (kid,))
