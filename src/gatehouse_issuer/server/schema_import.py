"""Resources from a database's schema (decision B56).

A deployment names the databases it may read under ``schema_sources:``::

    schema_sources:
      app:
        postgres: postgresql://catalog_reader@db.internal/app   # no password here
        schema: public                                          # the default
      local:
        sqlite: ./app.db

Only the schema is read, never a row: ``information_schema`` in a read-only
transaction with a 5 s statement timeout on Postgres (so the role sees only
what it was granted), ``sqlite_master`` and ``pragma_table_info`` on a
SQLite file opened read-only. :func:`propose` turns the tables into catalog
resources: a name in the permission language, the columns as fields,
``read``, ``create``, ``update`` and ``delete`` for a table and ``read`` for
a view, and the ``own`` and ``org`` fields guessed from the column names.
The admin portal shows the proposal to accept or trim; nothing is saved
until then.
"""

from __future__ import annotations

import re
import sqlite3
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from ..permissions import SCOPES, is_name
from .policy import BUILTIN_RESOURCES, Catalog, Named, Resource
from .values import ConfigError, mapping, only

__all__ = ["Proposal", "SchemaReadError", "SchemaSource", "Table", "parse_schema_sources", "propose", "read_tables"]

MAX_TABLES = 500
MAX_COLUMNS = 500
STATEMENT_TIMEOUT_MS = 5000

#: Column names that usually hold a record's owner, and its org, most likely first.
OWNER_COLUMNS = ("owner_id", "owner", "user_id", "created_by", "created_by_id", "author_id", "customer_id",
                 "member_id")
ORG_COLUMNS = ("org_id", "organization_id", "organisation_id", "tenant_id", "company_id", "workspace_id",
               "account_id", "team_id")
TABLE_ACTIONS = ("read", "create", "update", "delete")
VIEW_ACTIONS = ("read",)

_SOURCE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
_PG_SCHEMA = re.compile(r"[A-Za-z_][A-Za-z0-9_$]{0,62}")


class SchemaReadError(Exception):
    """The schema couldn't be read. The message is safe to show an admin."""


@dataclass(frozen=True)
class SchemaSource:
    name: str
    kind: str
    """``postgres`` or ``sqlite``."""
    dsn: str | None = None
    schema: str = "public"
    path: Path | None = None

    def describe(self) -> str:
        """Where it is, without anything that could be a secret."""
        if self.kind == "sqlite":
            return f"SQLite file {self.path}"
        assert self.dsn is not None
        where = ""
        if self.dsn.startswith(("postgresql://", "postgres://")):
            parts = urllib.parse.urlsplit(self.dsn)
            where = f"{parts.hostname or 'localhost'}{parts.path or ''}"
        else:
            found = dict(re.findall(r"(\w+)\s*=\s*(\S+)", self.dsn))
            where = f"{found.get('host', 'localhost')}/{found.get('dbname', '')}"
        return f"Postgres {where}, schema {self.schema}"


def parse_schema_sources(raw: Any, base_dir: Path) -> Mapping[str, SchemaSource]:
    """The ``schema_sources:`` section, checked."""
    from .postgres import dsn_has_password

    section = mapping(raw, "schema_sources")
    sources = {}
    for name, entry in section.items():
        where = f"schema_sources.{name}"
        if not isinstance(name, str) or not _SOURCE_NAME.fullmatch(name):
            raise ConfigError(f"schema_sources: {name!r} must be lower-case letters, digits, _ and -")
        entry = mapping(entry, where)
        only(entry, {"postgres", "schema", "sqlite"}, where)
        if ("postgres" in entry) == ("sqlite" in entry):
            raise ConfigError(f"{where}: give exactly one of postgres or sqlite")
        if "postgres" in entry:
            dsn = entry["postgres"]
            if not isinstance(dsn, str) or not dsn:
                raise ConfigError(f"{where}.postgres must be a Postgres connection string")
            if dsn_has_password(dsn):
                raise ConfigError(f"{where}.postgres: keep the password out of the config; use PGPASSWORD, "
                                  "~/.pgpass or IAM")
            schema = entry.get("schema", "public")
            if not isinstance(schema, str) or not _PG_SCHEMA.fullmatch(schema):
                raise ConfigError(f"{where}.schema must be a schema name")
            sources[name] = SchemaSource(name, "postgres", dsn=dsn, schema=schema)
        else:
            if "schema" in entry:
                raise ConfigError(f"{where}.schema is for a Postgres source")
            value = entry["sqlite"]
            if not isinstance(value, str) or not value:
                raise ConfigError(f"{where}.sqlite must be a path")
            path = Path(value).expanduser()
            sources[name] = SchemaSource(name, "sqlite", path=path if path.is_absolute() else base_dir / path)
    return sources


@dataclass(frozen=True)
class Table:
    name: str
    view: bool
    columns: tuple[tuple[str, str], ...]
    """``(name, type)``, in the table's order."""


def read_tables(source: SchemaSource) -> list[Table]:
    """Every table and view in ``source`` (at most :data:`MAX_TABLES`), with
    their columns. :class:`SchemaReadError` if it can't be read."""
    if source.kind == "sqlite":
        return _sqlite_tables(source)
    return _postgres_tables(source)


def _collect(rows: list[tuple[str, str, str, bool]]) -> list[Table]:
    tables: dict[str, tuple[bool, list[tuple[str, str]]]] = {}
    for table, column, kind, view in rows:
        if table not in tables:
            if len(tables) >= MAX_TABLES:
                raise SchemaReadError(f"more than {MAX_TABLES} tables; point the source at a narrower schema")
            tables[table] = (view, [])
        columns = tables[table][1]
        if len(columns) < MAX_COLUMNS:
            columns.append((column, kind))
    return [Table(name, view, tuple(columns)) for name, (view, columns) in tables.items()]


def _postgres_tables(source: SchemaSource) -> list[Table]:
    try:
        import psycopg
    except ImportError:  # pragma: no cover - the extra is the documented way in
        raise SchemaReadError("reading a Postgres schema needs pip install 'gatehouse-issuer[postgres]'") from None
    query = (
        "SELECT c.table_name, c.column_name, c.data_type, t.table_type FROM information_schema.columns c"
        " JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name"
        " WHERE c.table_schema = %s AND t.table_type IN ('BASE TABLE', 'VIEW')"
        " ORDER BY c.table_name, c.ordinal_position LIMIT %s"
    )
    try:
        with psycopg.connect(source.dsn, connect_timeout=5, autocommit=False) as conn:
            conn.read_only = True
            with conn.transaction():
                conn.execute(f"SET LOCAL statement_timeout = {STATEMENT_TIMEOUT_MS}")
                rows = conn.execute(query, (source.schema, MAX_TABLES * MAX_COLUMNS)).fetchall()
    except psycopg.Error as exc:
        raise SchemaReadError(f"couldn't read the schema from {source.describe()}: {type(exc).__name__}: "
                              f"{_first_line(exc)}") from None
    return _collect([(r[0], r[1], r[2], r[3] == "VIEW") for r in rows])


def _sqlite_tables(source: SchemaSource) -> list[Table]:
    assert source.path is not None
    if not source.path.is_file():
        raise SchemaReadError(f"no SQLite file at {source.path}")
    uri = "file:" + urllib.parse.quote(str(source.path.resolve())) + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=STATEMENT_TIMEOUT_MS / 1000)
    except sqlite3.Error as exc:
        raise SchemaReadError(f"couldn't open {source.path}: {_first_line(exc)}") from None
    try:
        conn.execute("PRAGMA query_only = 1")
        tables = conn.execute(
            "SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite\\_%'"
            " ESCAPE '\\' ORDER BY name LIMIT ?", (MAX_TABLES + 1,)).fetchall()
        rows = []
        for name, kind in tables:
            for column, declared in conn.execute("SELECT name, type FROM pragma_table_info(?)", (name,)):
                rows.append((name, column, declared or "", kind == "view"))
    except sqlite3.Error as exc:
        raise SchemaReadError(f"couldn't read the schema from {source.path}: {_first_line(exc)}") from None
    finally:
        conn.close()
    return _collect(rows)


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip().splitlines()
    return re.sub(r"[^\x20-\x7e]", "?", text[0])[:200] if text else "no detail"


# --- names --------------------------------------------------------------------------------------


def snake(name: str) -> str | None:
    """``OrderItems`` or ``order-items`` → ``order_items``; ``None`` if nothing usable is left."""
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    text = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    text = re.sub(r"_+", "_", text)[:63].strip("_")
    return text if is_name(text) else None


def singular(word: str) -> str:
    """A plural ending made singular, on the last word only: a guess the
    portal lets the admin change."""
    head, _, last = word.rpartition("_")
    for plural, single in (("ies", "y"), ("sses", "ss"), ("shes", "sh"), ("ches", "ch"), ("xes", "x"),
                           ("zes", "z")):
        if last.endswith(plural) and len(last) > len(plural) + 1:
            last = last[: -len(plural)] + single
            break
    else:
        if last.endswith("s") and not last.endswith(("ss", "us", "is")) and len(last) > 3:
            last = last[:-1]
    return f"{head}_{last}" if head else last


@dataclass(frozen=True)
class Proposal:
    """One table, as a catalog resource."""

    table: str
    name: str
    """The resource name proposed: the table's name, singular."""
    view: bool
    fields: tuple[str, ...]
    types: Mapping[str, str]
    owner_field: str | None
    org_field: str | None
    scopes: tuple[str, ...]
    actions: tuple[str, ...]
    existing: Resource | None = None
    """The catalog's resource of that name, which an import adds to."""
    skipped: tuple[str, ...] = field(default=())
    """Columns whose names can't be a field."""

    @property
    def new_fields(self) -> tuple[str, ...]:
        have = set(self.existing.fields) if self.existing else set()
        return tuple(f for f in self.fields if f not in have)

    @property
    def new_actions(self) -> tuple[str, ...]:
        have = set(self.existing.actions) if self.existing else set()
        return tuple(a for a in self.actions if a not in have)


def propose(tables: list[Table], catalog: Catalog) -> list[Proposal]:
    """A resource for each table, named so no two clash and none takes a
    built-in name. One whose name is already in the catalog is marked
    ``existing``, and importing it only adds what it lacks. Tables it can't
    name are left out: ``unimported`` says which, and why."""
    return _plan(tables, catalog)[0]


def unimported(tables: list[Table], catalog: Catalog) -> list[tuple[str, str]]:
    """The tables ``propose`` leaves out, each with the reason, so an admin
    knows the import isn't the whole database (B77)."""
    return _plan(tables, catalog)[1]


def _plan(tables: list[Table], catalog: Catalog) -> tuple[list[Proposal], list[tuple[str, str]]]:
    taken: set[str] = set()
    out = []
    left_out: list[tuple[str, str]] = []
    for table in tables:
        base = snake(table.name)
        if base is None:
            left_out.append((table.name, "no a-z or 0-9 in its name to make a resource name from"))
            continue
        name = singular(base)
        candidates = list(dict.fromkeys((name, base, f"{base}_record")))
        for candidate in candidates:
            if candidate not in BUILTIN_RESOURCES and candidate not in taken:
                name = candidate
                break
        else:
            left_out.append((table.name, f"{', '.join(candidates)} are all taken"))
            continue
        taken.add(name)
        fields: list[str] = []
        types: dict[str, str] = {}
        skipped = []
        for column, kind in table.columns:
            f = snake(column)
            if f is None or f in types:
                skipped.append(column)
                continue
            fields.append(f)
            types[f] = kind
        owner = next((c for c in OWNER_COLUMNS if c in types), None)
        org = next((c for c in ORG_COLUMNS if c in types and c != owner), None)
        scopes = tuple(s for s, on in zip(SCOPES, (owner is not None, org is not None, True), strict=True) if on)
        out.append(Proposal(
            table=table.name, name=name, view=table.view, fields=tuple(fields), types=types, owner_field=owner,
            org_field=org, scopes=scopes, actions=VIEW_ACTIONS if table.view else TABLE_ACTIONS,
            existing=catalog.resources.get(name), skipped=tuple(skipped),
        ))
    return out, left_out


def merged(proposal: Proposal, *, name: str, actions: tuple[str, ...], owner_field: str | None,
           org_field: str | None, used: Named | None = None) -> Resource:
    """The resource an import saves for ``proposal``, with the admin's
    choices. An existing resource keeps everything it had, and gains the
    fields and actions it lacks. ``used``, what permission sets already name
    on it, is kept too, so the first import doesn't refuse sets that work
    today (B57)."""
    existing = proposal.existing if proposal.existing is not None and proposal.existing.name == name else None
    used = used or Named()
    scopes = set(existing.scopes) if existing else {"any"}
    scopes |= used.scopes
    if owner_field:
        scopes.add("own")
    if org_field:
        scopes.add("org")
    fields = list(existing.fields) if existing else []
    fields += [f for f in proposal.fields if f not in fields]
    fields += sorted(f for f in used.fields if f not in fields)
    all_actions = list(existing.actions) if existing else []
    all_actions += [a for a in actions if a not in all_actions]
    all_actions += sorted(a for a in used.actions if a not in all_actions)
    return Resource(
        name,
        existing.description if existing and existing.description else f"From the {proposal.table} "
        f"{'view' if proposal.view else 'table'}",
        tuple(s for s in SCOPES if s in scopes), tuple(all_actions), tuple(fields),
        owner_field or (existing.owner_field if existing else None),
        org_field or (existing.org_field if existing else None),
    )
