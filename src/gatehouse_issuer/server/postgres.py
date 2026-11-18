"""The store in Postgres (decision B20): ``pip install gatehouse-issuer[postgres]``.

::

    store:
      postgres: postgresql://issuer@db.internal/issuer   # no password here
      schema: issuer                                     # optional

The same store as the SQLite file (:class:`~.store.SqlStore`, the same SQL),
so every replica shares one: sessions and refresh tokens, spent assertions,
pending authorizations, codes, consents, members (``membership: store``),
the policy's revisions (``policy: store``), access requests
(``access_requests: true``) and the signing-key records a KMS backend
keeps. It's psycopg 3 with its connection pool, synchronous, run in worker
threads like the SQLite store.

- Rotating a refresh token and redeeming a code lock their row
  (``SELECT ... FOR UPDATE``), so two replicas can't both rotate one token
  or both redeem one code; writing a member locks the members table.
- The schema is created under an advisory lock, so replicas starting
  together don't race.

The DSN may not carry a password: the config is meant for version
control. libpq's own sources supply it (``PGPASSWORD``, ``~/.pgpass``,
``PGPASSFILE``, or IAM authentication).
"""

from __future__ import annotations

import re
import urllib.parse
from contextlib import contextmanager
from typing import Any, Iterator

from .store import SCHEMA_VERSION, SqlStore

__all__ = ["PostgresStore"]

_SCHEMA_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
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
CREATE TABLE IF NOT EXISTS policy_revisions (
    revision BIGINT PRIMARY KEY, body TEXT NOT NULL, saved_at BIGINT NOT NULL, saved_by TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS access_requests (
    id TEXT PRIMARY KEY, upstream_issuer TEXT NOT NULL, upstream_subject TEXT NOT NULL UNIQUE, email TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE, name TEXT, client_id TEXT, first_seen BIGINT NOT NULL,
    last_seen BIGINT NOT NULL, attempts BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS access_requests_seen ON access_requests (last_seen);
"""
#: Earlier schemas this one is a superset of: its tables are all created IF NOT EXISTS.
_UPGRADES_FROM = ("2", "3", "4")


def dsn_has_password(dsn: str) -> bool:
    if dsn.startswith(("postgresql://", "postgres://")):
        parts = urllib.parse.urlsplit(dsn)
        return parts.password is not None or "password=" in parts.query.lower()
    return re.search(r"(?:^|\s)password\s*=", dsn, re.I) is not None


class _Connection:
    """A psycopg connection that takes the store's ``?`` placeholders (no
    query in :class:`~.store.SqlStore` holds a ``%`` or a literal ``?``)."""

    __slots__ = ("_conn",)

    def __init__(self, conn: Any) -> None:
        self._conn = conn

    def execute(self, query: str, args: Any = ()) -> Any:
        return self._conn.execute(query.replace("?", "%s"), args)


class PostgresStore(SqlStore):
    _FOR_UPDATE = " FOR UPDATE"
    _GREATEST = "GREATEST"

    def __init__(self, dsn: str, *, schema: str | None = None, min_size: int = 1, max_size: int = 10) -> None:
        try:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError:  # pragma: no cover - the extra is the documented way in
            raise RuntimeError("the Postgres store needs pip install 'gatehouse-issuer[postgres]'") from None
        if dsn_has_password(dsn):
            raise ValueError("keep the Postgres password out of the DSN: use PGPASSWORD, ~/.pgpass or IAM")
        if schema is not None and not _SCHEMA_NAME.fullmatch(schema):
            raise ValueError("store.schema must be a lower-case SQL identifier")
        super().__init__()

        def configure(conn: Any) -> None:
            if schema is not None:
                conn.execute(f'SET search_path TO "{schema}"')
                conn.commit()

        self._pool = ConnectionPool(dsn, min_size=min_size, max_size=max_size, open=True, configure=configure,
                                    kwargs={"row_factory": dict_row, "autocommit": False},
                                    check=ConnectionPool.check_connection)
        self._migrate(schema)

    def _migrate(self, schema: str | None) -> None:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('gatehouse-issuer-schema'))")
            if schema is not None:
                conn.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
                conn.execute(f'SET LOCAL search_path TO "{schema}"')
            for statement in filter(None, (s.strip() for s in _DDL.split(";"))):
                conn.execute(statement)
            row = conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
            if row is None:
                conn.execute("INSERT INTO meta (key, value) VALUES ('schema', %s)", (SCHEMA_VERSION,))
            elif row["value"] in _UPGRADES_FROM:
                conn.execute("UPDATE meta SET value = %s WHERE key = 'schema'", (SCHEMA_VERSION,))
            elif row["value"] != SCHEMA_VERSION:
                raise RuntimeError(f"the Postgres store has schema {row['value']}, this version needs {SCHEMA_VERSION}")

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def _write(self) -> Iterator[_Connection]:
        with self._pool.connection() as conn, conn.transaction():
            yield _Connection(conn)

    _read = _write

    def _lock_members(self, db: Any) -> None:
        db.execute("LOCK TABLE members IN SHARE ROW EXCLUSIVE MODE")

    def _lock_policy(self, db: Any) -> None:
        db.execute("LOCK TABLE policy_revisions IN SHARE ROW EXCLUSIVE MODE")
