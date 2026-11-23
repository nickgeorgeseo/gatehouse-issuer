"""Catalog resources from a database's schema (decision B56)."""

from __future__ import annotations

import secrets
import sqlite3

import pytest

from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server.policy import Catalog, Named, parse_policy
from gatehouse_issuer.server.schema_import import (SchemaReadError, SchemaSource, Table, merged, parse_schema_sources,
                                                   propose, read_tables, singular, snake, unimported)

from .server_support import POSTGRES, base_config

SHOP = """
CREATE TABLE orders (id INTEGER PRIMARY KEY, owner_id TEXT, org_id TEXT, status TEXT, cost NUMERIC);
CREATE TABLE OrderItems (id INTEGER PRIMARY KEY, order_id INTEGER, unitPrice NUMERIC, "é" TEXT);
CREATE TABLE members (id INTEGER PRIMARY KEY, email TEXT);
CREATE TABLE support_tickets (id INTEGER PRIMARY KEY, created_by TEXT, tenant_id TEXT);
CREATE VIEW order_totals AS SELECT org_id, SUM(cost) AS total FROM orders GROUP BY org_id;
"""


@pytest.fixture
def shop(tmp_path):
    path = tmp_path / "shop.db"
    db = sqlite3.connect(path)
    db.executescript(SHOP)
    db.execute("INSERT INTO orders (owner_id, status) VALUES ('alice', 'secret-row')")
    db.commit()
    db.close()
    return SchemaSource("shop", "sqlite", path=path)


@pytest.mark.parametrize("name,expected", [
    ("orders", "orders"), ("OrderItems", "order_items"), ("order-items", "order_items"), ("Order Items", "order_items"),
    ("__x__", "x"), ("é", None), ("HTTPRequests", "httprequests"), ("unitPrice", "unit_price"),
])
def test_snake(name, expected):
    assert snake(name) == expected


@pytest.mark.parametrize("word,expected", [
    ("orders", "order"), ("categories", "category"), ("addresses", "address"), ("boxes", "box"),
    ("matches", "match"), ("status", "status"), ("analysis", "analysis"), ("bus", "bus"), ("order_items", "order_item"),
    ("data", "data"), ("ids", "ids"), ("class", "class"),
])
def test_singular(word, expected):
    assert singular(word) == expected


def test_reading_a_sqlite_schema(shop):
    tables = {t.name: t for t in read_tables(shop)}
    assert set(tables) == {"orders", "OrderItems", "members", "support_tickets", "order_totals"}
    assert tables["orders"].columns[1] == ("owner_id", "TEXT") and not tables["orders"].view
    assert tables["order_totals"].view


def test_reading_opens_the_file_read_only(shop, monkeypatch):
    real = sqlite3.connect
    seen = []

    def spy(target, **kwargs):
        conn = real(target, **kwargs)
        seen.append((target, kwargs, conn))
        return conn

    monkeypatch.setattr(sqlite3, "connect", spy)
    read_tables(shop)
    target, kwargs, _ = seen[0]
    assert target.endswith("?mode=ro") and kwargs["uri"] is True
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        real(target, uri=True).execute("DELETE FROM orders")


def test_a_missing_file_is_a_clear_error(tmp_path):
    with pytest.raises(SchemaReadError, match="no SQLite file"):
        read_tables(SchemaSource("x", "sqlite", path=tmp_path / "nope.db"))


def test_proposals(shop):
    proposals = {p.table: p for p in propose(read_tables(shop), Catalog())}
    order = proposals["orders"]
    assert order.name == "order" and order.owner_field == "owner_id" and order.org_field == "org_id"
    assert order.scopes == ("own", "org", "any") and order.actions == ("read", "create", "update", "delete")
    items = proposals["OrderItems"]
    assert items.name == "order_item" and items.fields == ("id", "order_id", "unit_price") and items.skipped == ("é",)
    assert items.scopes == ("any",) and items.owner_field is None
    assert proposals["members"].name == "members", "member is the issuer's own; the plural is kept"
    ticket = proposals["support_tickets"]
    assert (ticket.owner_field, ticket.org_field) == ("created_by", "tenant_id")
    assert proposals["order_totals"].actions == ("read",) and proposals["order_totals"].scopes == ("org", "any")


def test_two_tables_never_share_a_name():
    tables = [Table("orders", False, (("id", "int"),)), Table("order", False, (("id", "int"),))]
    names = [p.name for p in propose(tables, Catalog())]
    assert names == ["order", "order_record"]
    assert unimported(tables, Catalog()) == []


def test_the_tables_it_cant_name_are_listed_with_why():
    """A table left out is said, so the import isn't taken for the whole database (B77)."""
    cols = (("id", "int"),)
    tables = [Table(n, False, cols) for n in ("注文", "---", "orders", "Orders", "ORDERS", "Orders_", "session")]
    assert [(p.table, p.name) for p in propose(tables, Catalog())] == [
        ("orders", "order"), ("Orders", "orders"), ("ORDERS", "orders_record"), ("session", "session_record")]
    assert unimported(tables, Catalog()) == [
        ("注文", "no a-z or 0-9 in its name to make a resource name from"),
        ("---", "no a-z or 0-9 in its name to make a resource name from"),
        ("Orders_", "order, orders, orders_record are all taken"),
    ]


def test_an_existing_resource_only_gains(shop):
    catalog = parse_policy({"resources": {"order": {"description": "Ours", "scopes": ["own", "any"],
                                                    "actions": ["read", "cancel"], "fields": ["id", "note"]}}}).catalog
    proposal = next(p for p in propose(read_tables(shop), catalog) if p.table == "orders")
    assert proposal.existing is not None and proposal.new_fields == ("owner_id", "org_id", "status", "cost")
    resource = merged(proposal, name="order", actions=("read", "update"), owner_field="owner_id", org_field=None)
    assert resource.description == "Ours" and resource.actions == ("read", "cancel", "update")
    assert resource.fields == ("id", "note", "owner_id", "org_id", "status", "cost")
    assert resource.scopes == ("own", "any") and resource.owner_field == "owner_id"


def test_what_permission_sets_use_is_kept(shop):
    proposal = next(p for p in propose(read_tables(shop), Catalog()) if p.table == "orders")
    used = Named(actions={"cancel", "read"}, fields={"legacy"}, scopes={"own"})
    resource = merged(proposal, name="order", actions=("read",), owner_field=None, org_field=None, used=used)
    assert resource.actions == ("read", "cancel") and resource.fields[-1] == "legacy" and "own" in resource.scopes
    parse_policy({"resources": {"order": resource.to_document()},
                  "permission_sets": {"s": ["order.own.cancel", "-order.own.read.legacy"]}})


# --- config -----------------------------------------------------------------------------------


def test_schema_sources_parse(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["schema_sources"] = {"app": {"postgres": "postgresql://reader@db.internal/app", "schema": "shop"},
                             "local": {"sqlite": "app.db"}}
    sources = parse_config(raw, base_dir=tmp_path).schema_sources
    assert sources["app"].describe() == "Postgres db.internal/app, schema shop"
    assert sources["local"].path == tmp_path / "app.db" and sources["local"].describe().startswith("SQLite file")
    assert SchemaSource("k", "postgres", dsn="host=db dbname=app user=r").describe() == "Postgres db/app, schema public"


@pytest.mark.parametrize("entry,message", [
    ({"postgres": "postgresql://reader:hunter2@db/app"}, "keep the password out"),
    ({"postgres": "host=db password=hunter2"}, "keep the password out"),
    ({"postgres": "postgresql://db/app", "sqlite": "x.db"}, "exactly one"),
    ({}, "exactly one"),
    ({"sqlite": "x.db", "schema": "public"}, "for a Postgres source"),
    ({"postgres": "postgresql://db/app", "schema": "a;drop"}, "schema name"),
    ({"postgres": "postgresql://db/app", "port": 5432}, "unknown key"),
])
def test_schema_sources_are_checked(tmp_path, entry, message):
    with pytest.raises(ConfigError, match=message):
        parse_schema_sources({"app": entry}, tmp_path)
    with pytest.raises(ConfigError, match="lower-case"):
        parse_schema_sources({"App": {"sqlite": "x.db"}}, tmp_path)


# --- Postgres ---------------------------------------------------------------------------------


@pytest.fixture
def pg_schema():
    if not POSTGRES:
        pytest.skip("set GATEHOUSE_ISSUER_TEST_POSTGRES to read a Postgres schema")
    import psycopg

    schema = "shop_" + secrets.token_hex(6)
    with psycopg.connect(POSTGRES, autocommit=True) as conn:
        conn.execute(f'CREATE SCHEMA "{schema}"')
        conn.execute(f'CREATE TABLE "{schema}".orders (id serial PRIMARY KEY, owner_id text, org_id text, cost numeric)')
        conn.execute(f'CREATE TABLE "{schema}"."OrderItems" (id serial PRIMARY KEY, "unitPrice" numeric)')
        conn.execute(f'CREATE VIEW "{schema}".order_totals AS SELECT org_id, sum(cost) AS total FROM "{schema}".orders'
                     " GROUP BY org_id")
    yield schema
    with psycopg.connect(POSTGRES, autocommit=True) as conn:
        conn.execute(f'DROP SCHEMA "{schema}" CASCADE')


def test_reading_a_postgres_schema(pg_schema):
    tables = {t.name: t for t in read_tables(SchemaSource("app", "postgres", dsn=POSTGRES, schema=pg_schema))}
    assert set(tables) == {"orders", "OrderItems", "order_totals"}
    assert [c for c, _ in tables["orders"].columns] == ["id", "owner_id", "org_id", "cost"]
    assert tables["order_totals"].view and tables["OrderItems"].columns[1] == ("unitPrice", "numeric")
    proposals = {p.table: p for p in propose(list(tables.values()), Catalog())}
    assert proposals["orders"].owner_field == "owner_id" and proposals["OrderItems"].fields == ("id", "unit_price")


def test_a_postgres_schema_read_is_read_only(pg_schema, monkeypatch):
    import psycopg

    real = psycopg.connect
    seen = []

    def spy(*args, **kwargs):
        conn = real(*args, **kwargs)
        seen.append(conn)
        return conn

    monkeypatch.setattr(psycopg, "connect", spy)
    read_tables(SchemaSource("app", "postgres", dsn=POSTGRES, schema=pg_schema))
    assert seen and seen[0].read_only is True


def test_an_unreachable_postgres_is_a_clear_error():
    if not POSTGRES:
        pytest.skip("needs psycopg, which the Postgres CI job installs")
    source = SchemaSource("app", "postgres", dsn="postgresql://nobody@127.0.0.1:1/none")
    with pytest.raises(SchemaReadError, match="couldn't read the schema from Postgres 127.0.0.1/none"):
        read_tables(source)


# --- the edges ------------------------------------------------------------------------------------


@pytest.mark.parametrize("entry,message", [
    ({"postgres": ""}, "a Postgres connection string"),
    ({"postgres": 5432}, "a Postgres connection string"),
    ({"sqlite": ""}, "must be a path"),
    ({"sqlite": ["a.db"]}, "must be a path"),
    ({"postgres": "postgresql://db/app", "schema": 7}, "schema name"),
    ("app.db", "schema_sources.app"),
])
def test_more_schema_sources_that_are_refused(tmp_path, entry, message):
    with pytest.raises(ConfigError, match=message):
        parse_schema_sources({"app": entry}, tmp_path)


def test_a_sqlite_path_is_relative_to_the_config_unless_absolute(tmp_path):
    sources = parse_schema_sources({"a": {"sqlite": str(tmp_path / "abs.db")}, "b": {"sqlite": "~/x.db"},
                                    "c": {"sqlite": "sub/rel.db"}}, tmp_path / "conf")
    assert sources["a"].path == tmp_path / "abs.db"
    assert sources["b"].path.is_absolute() and sources["b"].path.name == "x.db" and "~" not in str(sources["b"].path)
    assert sources["c"].path == tmp_path / "conf" / "sub" / "rel.db"
    assert parse_schema_sources(None, tmp_path) == {}


def test_a_postgres_source_is_described_without_its_secrets():
    assert SchemaSource("k", "postgres", dsn="postgres://reader@db.internal:6432/app?sslmode=require").describe() == \
        "Postgres db.internal/app, schema public"
    assert SchemaSource("k", "postgres", dsn="postgresql:///app").describe() == "Postgres localhost/app, schema public"
    assert SchemaSource("k", "postgres", dsn="dbname=app").describe() == "Postgres localhost/app, schema public"


def test_at_most_500_tables_are_read(tmp_path):
    path = tmp_path / "big.db"
    db = sqlite3.connect(path)
    db.executescript("".join(f"CREATE TABLE t{i} (id INTEGER);" for i in range(501)))
    db.close()
    with pytest.raises(SchemaReadError, match="more than 500 tables"):
        read_tables(SchemaSource("big", "sqlite", path=path))


def test_at_most_500_columns_of_a_table_are_kept(tmp_path):
    path = tmp_path / "wide.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE wide (" + ", ".join(f"c{i} TEXT" for i in range(501)) + ")")
    db.close()
    (table,) = read_tables(SchemaSource("wide", "sqlite", path=path))
    assert len(table.columns) == 500 and table.columns[-1] == ("c499", "TEXT")


def test_a_file_that_isnt_a_database_is_a_clear_error(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"not a database, just some text that is long enough to have a header" * 10)
    with pytest.raises(SchemaReadError, match="couldn't read the schema from .*notes.txt: file is not a database"):
        read_tables(SchemaSource("x", "sqlite", path=path))


def test_a_file_that_cant_be_opened_is_a_clear_error(tmp_path, monkeypatch):
    path = tmp_path / "shop.db"
    sqlite3.connect(path).close()

    def refuse(*args, **kwargs):
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(sqlite3, "connect", refuse)
    with pytest.raises(SchemaReadError, match="couldn't open .*shop.db: unable to open database file"):
        read_tables(SchemaSource("x", "sqlite", path=path))


def test_an_error_is_shown_as_one_safe_line():
    from gatehouse_issuer.server.schema_import import _first_line

    assert _first_line(Exception("first\x1b[31m line\nsecond")) == "first?[31m line"
    assert _first_line(Exception("")) == "no detail"
    assert len(_first_line(Exception("x" * 500))) == 200


def test_a_postgres_that_cant_be_reached_is_a_clear_error():
    pytest.importorskip("psycopg")
    source = SchemaSource("app", "postgres", dsn="postgresql://nobody@127.0.0.1:1/none")
    with pytest.raises(SchemaReadError, match=r"couldn't read the schema from Postgres 127\.0\.0\.1/none, schema public: "
                                              r"OperationalError"):
        read_tables(source)


def test_what_an_existing_resource_lacks(shop):
    catalog = parse_policy({"resources": {"order": {"actions": ["read", "create"],
                                                    "fields": ["id", "owner_id", "org_id", "status", "cost"]}}}).catalog
    proposal = next(p for p in propose(read_tables(shop), catalog) if p.table == "orders")
    assert proposal.new_fields == () and proposal.new_actions == ("update", "delete")
    fresh = next(p for p in propose(read_tables(shop), catalog) if p.table == "support_tickets")
    assert fresh.existing is None and fresh.new_actions == fresh.actions


def test_a_view_is_described_as_one(shop):
    view = next(p for p in propose(read_tables(shop), Catalog()) if p.table == "order_totals")
    resource = merged(view, name="order_total", actions=view.actions, owner_field=None, org_field=view.org_field)
    assert resource.description == "From the order_totals view" and resource.scopes == ("org", "any")


def test_an_import_under_a_new_name_starts_afresh(shop):
    """Renamed in the preview, it doesn't take what the old name had."""
    catalog = parse_policy({"resources": {"order": {"description": "Ours", "actions": ["read", "cancel"],
                                                    "fields": ["note"]}}}).catalog
    proposal = next(p for p in propose(read_tables(shop), catalog) if p.table == "orders")
    resource = merged(proposal, name="purchase", actions=("read",), owner_field=None, org_field=None)
    assert resource.description == "From the orders table" and resource.actions == ("read",)
    assert "note" not in resource.fields and resource.scopes == ("any",)
