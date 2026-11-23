"""What the store must do, on SQLite and on Postgres (B20), and how an older
store moves to the current schema. The Postgres half runs when
GATEHOUSE_ISSUER_TEST_POSTGRES names a database (password in PGPASSWORD);
CI's postgres job sets it, and then the whole server suite runs on Postgres
as well (tests/server_support.py)."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time

import pytest

from gatehouse_issuer.server import ConfigError, parse_config
from gatehouse_issuer.server.membership import Member
from gatehouse_issuer.server.store import _SCHEMA, SqliteStore

from .server_support import POSTGRES, base_config


def make_postgres():
    from gatehouse_issuer.server.postgres import PostgresStore

    return PostgresStore(POSTGRES, schema="c_" + secrets.token_hex(6), max_size=20)


@pytest.fixture(params=["sqlite", "postgres"])
def store(request, tmp_path):
    if request.param == "postgres":
        if not POSTGRES:
            pytest.skip("set GATEHOUSE_ISSUER_TEST_POSTGRES to run the Postgres store")
        s = make_postgres()
    else:
        s = SqliteStore(tmp_path / "s.db")
    yield s
    s.close()


NOW = int(time.time())


def session(store, member="alice", client="web"):
    return store.create_session(member_id=member, client_id=client, audience="https://api.example.com", scope="",
                                upstream_claims={"iss": "x", "sub": "y"}, now=NOW, expires_at=NOW + 3600)


def rows(store, table):
    """Every row of a table, on either store."""
    with store._read() as db:
        return [dict(r) for r in db.execute(f"SELECT * FROM {table}").fetchall()]


def test_refresh_rotation_and_reuse(store):
    s = session(store)
    first = store.issue_refresh(s.sid, "web", now=NOW, idle_seconds=600)
    rotated = store.rotate_refresh(first, "web", now=NOW + 1, idle_seconds=600, grace_seconds=5)
    assert rotated.status == "rotated" and rotated.refresh_token != first
    assert store.rotate_refresh(first, "web", now=NOW + 2, idle_seconds=600, grace_seconds=5).status == "sibling"
    assert store.rotate_refresh(first, "web", now=NOW + 20, idle_seconds=600, grace_seconds=5).status == "reused"
    assert not store.session(s.sid).live(NOW + 21)
    assert store.rotate_refresh(rotated.refresh_token, "web", now=NOW + 22, idle_seconds=600,
                                grace_seconds=5).status == "revoked"
    assert store.rotate_refresh("gir_nope", "web", now=NOW, idle_seconds=600, grace_seconds=5).status == "unknown"


def test_a_refresh_token_belongs_to_its_client_and_expires(store):
    s = session(store)
    token = store.issue_refresh(s.sid, "web", now=NOW, idle_seconds=60)
    assert store.rotate_refresh(token, "spa", now=NOW, idle_seconds=60, grace_seconds=5).status == "wrong_client"
    assert store.rotate_refresh(token, "web", now=NOW + 61, idle_seconds=60, grace_seconds=5).status == "expired"
    assert store.session_for_refresh(token)[1] == "web"


def test_sessions_and_revocation(store):
    a, b = session(store), session(store)
    session(store, member="dana")
    assert {x.sid for x in store.sessions(member_id="alice", now=NOW)} == {a.sid, b.sid}
    assert store.revoke_session(a.sid, "test", now=NOW) and not store.revoke_session(a.sid, "test", now=NOW)
    assert store.revoke_member("alice", "test", now=NOW) == [b.sid]
    assert store.sessions(member_id="alice", now=NOW) == []
    assert len(store.sessions(member_id="alice", now=NOW, include_dead=True)) == 2
    assert store.session("s_nope") is None


def test_an_assertion_is_spent_once(store):
    assert store.spend_assertion("bot", "j1", expires_at=NOW + 60, now=NOW)
    assert not store.spend_assertion("bot", "j1", expires_at=NOW + 60, now=NOW)
    assert store.spend_assertion("other", "j1", expires_at=NOW + 60, now=NOW)


def test_pending_requests_codes_and_consents(store):
    handle = store.create_pending(binding="b", request={"client_id": "c"}, upstream={"nonce": "n"}, state="st",
                                  now=NOW, expires_at=NOW + 600)
    assert store.pending(handle).request == {"client_id": "c"} and store.pending_by_state("st").handle == handle
    assert store.attach_identity(handle, {"upstream": {"sub": "s"}}, now=NOW)
    assert not store.attach_identity(handle, {"upstream": {"sub": "other"}}, now=NOW)
    assert store.finish_pending(handle, now=NOW) and not store.finish_pending(handle, now=NOW)

    code = store.issue_code({"client_id": "c"}, now=NOW, expires_at=NOW + 60)
    redeemed = store.redeem_code(code, now=NOW)
    assert redeemed.status == "ok" and redeemed.grant == {"client_id": "c"}
    assert store.redeem_code(code, now=NOW).status == "reused"
    assert store.bind_code_session(code, "s_1") is False, "a reuse meanwhile is reported"
    assert store.redeem_code("gic_unknown", now=NOW).status == "unknown"
    assert store.redeem_code("not-a-code", now=NOW).status == "unknown"
    late = store.issue_code({}, now=NOW, expires_at=NOW + 60)
    assert store.redeem_code(late, now=NOW + 61).status == "expired"
    (row,) = [r for r in rows(store, "authorization_codes") if json.loads(r["grant_data"]) == {"client_id": "c"}]
    assert code not in json.dumps(row), "only the hash is stored"

    store.remember_consent(member_id="m", client_id="c", resource="r", scope="b a", now=NOW, expires_at=NOW + 60)
    assert [c.scope for c in store.consents(member_id="m", now=NOW)] == ["a b"]
    store.remember_consent(member_id="m", client_id="c", resource="r", scope="a b", now=NOW, expires_at=NOW + 90)
    assert store.consented(member_id="m", client_id="c", resource="r", scope="a", now=NOW)
    assert store.consented(member_id="m", client_id="c", resource="r", scope="a b", now=NOW)
    assert not store.consented(member_id="m", client_id="c", resource="r", scope="a b c", now=NOW)
    assert not store.consented(member_id="m", client_id="c", resource="other", scope="a", now=NOW)
    assert not store.consented(member_id="m", client_id="c", resource="r", scope="a", now=NOW + 90)
    assert [c.expires_at for c in store.consents(member_id="m", now=NOW)] == [NOW + 90]
    store.remember_consent(member_id="m", client_id="d", resource="r", scope="a", now=NOW, expires_at=NOW + 60)
    assert store.revoke_consents("m", "c") == 1
    assert store.revoke_consents("m") == 1 and store.consents(now=NOW) == []


def test_members(store):
    members = store.member_store
    assert members.put_member(Member("alice", "fb-alice", ("buyers",), "acme"), now=NOW) is True
    assert members.put_member(Member("alice", "fb-alice", ("buyers", "x"), "acme"), now=NOW) is False
    with pytest.raises(ValueError, match="another member"):
        members.put_member(Member("bob", "fb-alice", (), None), now=NOW)
    assert members.member_by_upstream("fb-alice").groups == ("buyers", "x")
    assert [m.id for m in members.members(org="acme")] == ["alice"] and len(members.members()) == 1
    assert members.delete_member("alice") and members.member("alice") is None


def test_joining_makes_one_member_per_upstream_subject(store):
    """Two first sign-ins at once (B69): the second gets the first's member."""
    members = store.member_store
    first = Member("m-aaaaaaaaaaaa", "fb-zoe", ("buyers",), "acme", {"email": "zoe@example.com"})
    assert members.join_member(first, now=NOW) == first
    late = Member("m-bbbbbbbbbbbb", "fb-zoe", ("admins",), None)
    assert members.join_member(late, now=NOW) == first and members.member("m-bbbbbbbbbbbb") is None
    with pytest.raises(ValueError, match="ID is taken"):
        members.join_member(Member("m-aaaaaaaaaaaa", "fb-yan", (), None), now=NOW)
    assert members.member_by_upstream("fb-yan") is None and len(members.members()) == 1


def test_policy_revisions(store):
    """policy: store (B54): every save a revision, compare-and-swap, the newest kept."""
    from gatehouse_issuer.server.store import POLICY_REVISIONS_KEPT, PolicyConflict

    assert store.policy_revision() == 0 and store.policy(1) is None and store.policy_revisions() == []
    body = {"resources": {}, "permission_sets": {"a": ["order.own.read"]}, "groups": {}}
    assert store.save_policy(body, expected=0, now=NOW, by="admin:root", summary="added a") == 1
    with pytest.raises(PolicyConflict) as stale:
        store.save_policy({}, expected=0, now=NOW, by="admin:olga", summary="late")
    assert stale.value.current == 1
    saved = store.policy(1)
    assert saved.body == body and saved.saved_by == "admin:root" and saved.summary == "added a" and saved.saved_at == NOW
    for n in range(2, POLICY_REVISIONS_KEPT + 3):
        store.save_policy({"n": n}, expected=n - 1, now=NOW + n, by="cli", summary=str(n))
    newest = store.policy_revision()
    assert newest == POLICY_REVISIONS_KEPT + 2
    assert store.policy(1) is None and store.policy(2) is None, "only the newest are kept"
    listed = store.policy_revisions(limit=3)
    assert [r.revision for r in listed] == [newest, newest - 1, newest - 2] and listed[0].body == {"n": newest}


def test_racing_policy_saves_save_once(store):
    from gatehouse_issuer.server.store import PolicyConflict

    results = []

    def save():
        try:
            results.append(store.save_policy({}, expected=0, now=NOW, by="t", summary="race"))
        except PolicyConflict:
            results.append("conflict")

    threads = [threading.Thread(target=save) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results, key=str) == [1] + ["conflict"] * 7 and store.policy_revision() == 1


def test_key_records(store):
    store.put_key_record("k1", {"kid": "k1", "state": "a"}, created_at=NOW)
    store.put_key_record("k2", {"kid": "k2"}, created_at=NOW + 1)
    store.put_key_record("k1", {"kid": "k1", "state": "b"}, created_at=NOW)
    assert store.key_records() == [{"kid": "k1", "state": "b"}, {"kid": "k2"}]
    store.delete_key_record("k1")
    assert [r["kid"] for r in store.key_records()] == ["k2"]


def test_permission_set_documents(store):
    """Kept by version, marked used, dropped once unused (B37)."""
    store.put_permission_sets("v1", b'{"a":1}', now=NOW - 1000, prune_before=0)
    store.put_permission_sets("v2", b'{"b":2}', now=NOW, prune_before=NOW - 500)
    assert store.permission_sets("v1") is None
    assert store.permission_sets("v2") == b'{"b":2}'
    store.put_permission_sets("v2", b'{"b":2}', now=NOW - 900, prune_before=NOW - 500)
    assert store.permission_sets("v2") == b'{"b":2}', "an older touch never moves last use back"
    assert store.permission_sets("nope") is None


def test_revoked_sessions_since(store):
    """What the revocation list is built from (B32)."""
    a, b = session(store), session(store)
    store.revoke_session(a.sid, "test", now=NOW - 100)
    store.revoke_session(b.sid, "test", now=NOW)
    assert store.revoked_since(NOW - 50) == [b.sid]
    assert sorted(store.revoked_since(NOW - 100)) == sorted([a.sid, b.sid])


def test_removed_clients_and_agents(store):
    """Removed, put back, removed again, and dropped (B34)."""
    store.reconcile_principals({"web": "client", "bot": "agent"}, now=NOW, prune_before=0)
    assert store.removed_principals(0) == {}
    store.reconcile_principals({"web": "client"}, now=NOW + 10, prune_before=0)
    assert store.removed_principals(0) == {"bot": NOW + 10}
    store.reconcile_principals({"web": "client"}, now=NOW + 20, prune_before=0)
    assert store.removed_principals(0) == {"bot": NOW + 10}, "still removed, at the same time"
    store.reconcile_principals({"web": "client", "bot": "agent"}, now=NOW + 30, prune_before=0)
    assert store.removed_principals(0) == {"bot": NOW + 10}, "back, but tokens from before stay refused"
    store.reconcile_principals({"web": "client"}, now=NOW + 40, prune_before=0)
    assert store.removed_principals(0) == {"bot": NOW + 40}, "removed again: the newer time counts"
    assert store.removed_principals(NOW + 41) == {}
    store.reconcile_principals({"web": "client"}, now=NOW + 1000, prune_before=NOW + 500)
    assert store.removed_principals(0) == {}, "dropped once no token from before can be live"


def test_a_removal_and_a_re_add_in_the_same_second(store):
    """One replica removes X while another, on the old config, still names it:
    a later removal must still be seen."""
    store.reconcile_principals({"x": "client"}, now=NOW, prune_before=0)
    store.reconcile_principals({}, now=NOW + 200, prune_before=0)
    store.reconcile_principals({"x": "client"}, now=NOW + 200, prune_before=0)
    store.reconcile_principals({}, now=NOW + 300, prune_before=0)
    assert store.removed_principals(0) == {"x": NOW + 300}


# --- what only a shared database shows -------------------------------------------------------


def hammer(n, fn):
    barrier, results = threading.Barrier(n), []

    def run():
        barrier.wait()
        results.append(fn())

    threads = [threading.Thread(target=run) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_racing_rotations_rotate_once(store):
    s = session(store)
    token = store.issue_refresh(s.sid, "web", now=NOW, idle_seconds=600)
    statuses = [r.status for r in hammer(12, lambda: store.rotate_refresh(token, "web", now=NOW, idle_seconds=600,
                                                                           grace_seconds=5))]
    assert statuses.count("rotated") == 1 and statuses.count("sibling") == 11


def test_racing_redemptions_redeem_once(store):
    code = store.issue_code({"client_id": "c"}, now=NOW, expires_at=NOW + 60)
    statuses = [r.status for r in hammer(12, lambda: store.redeem_code(code, now=NOW))]
    assert statuses.count("ok") == 1 and statuses.count("reused") == 11


def test_racing_assertions_spend_once(store):
    assert sum(hammer(12, lambda: store.spend_assertion("bot", "jti", expires_at=NOW + 60, now=NOW))) == 1


# --- access requests (B58 to B64) ----------------------------------------------------------------


def sighting(store, sub="fb-sam", *, now=NOW, email="sam@example.com", verified=True, name="Sam", client="web"):
    return store.record_access_request(upstream_issuer="https://idp.example.com", upstream_subject=sub, email=email,
                                       email_verified=verified, name=name, client_id=client, now=now)


def test_an_access_request_per_upstream_subject(store):
    assert sighting(store, now=NOW - 10) == 0
    (first,) = store.access_requests(now=NOW)
    assert first.id.startswith("gia_") and first.attempts == 1 and first.email_verified is True
    assert sighting(store, now=NOW, email=None, verified=False, name="Sam S.", client="cli") == 0
    (again,) = store.access_requests(now=NOW)
    assert (again.id, again.first_seen, again.last_seen, again.attempts) == (first.id, NOW - 10, NOW, 2)
    assert (again.email, again.email_verified, again.name, again.client_id) == (None, False, "Sam S.", "cli")
    sighting(store, now=NOW - 100)
    assert store.access_requests(now=NOW)[0].last_seen == NOW, "a late write never moves last seen back"
    assert store.access_request(first.id, now=NOW) == store.access_requests(now=NOW)[0]
    assert store.access_request("gia_nope", now=NOW) is None and store.access_request("x" * 500, now=NOW) is None


def test_access_requests_newest_first_and_expiring(store):
    from gatehouse_issuer.server.store import ACCESS_REQUEST_SECONDS

    sighting(store, "fb-old", now=NOW - ACCESS_REQUEST_SECONDS)
    sighting(store, "fb-a", now=NOW - 5)
    sighting(store, "fb-b", now=NOW - 1)
    assert [r.upstream_subject for r in store.access_requests(now=NOW)] == ["fb-b", "fb-a"], "7 days, then gone"
    old = [r for r in store.access_requests(now=NOW - 10) if r.upstream_subject == "fb-old"][0]
    assert store.access_request(old.id, now=NOW) is None
    sighting(store, "fb-c", now=NOW)
    assert "fb-old" not in [r["upstream_subject"] for r in rows(store, "access_requests")], "deleted by the next write"


def test_access_requests_are_capped_least_recently_seen_first(store):
    from gatehouse_issuer.server.store import ACCESS_REQUESTS_KEPT

    for i in range(ACCESS_REQUESTS_KEPT):
        assert sighting(store, f"fb-{i:03}", now=NOW - 500 + i) == 0
    assert sighting(store, "fb-new", now=NOW) == 1
    subjects = {r.upstream_subject for r in store.access_requests(now=NOW)}
    assert len(subjects) == ACCESS_REQUESTS_KEPT and "fb-000" not in subjects and "fb-new" in subjects
    assert sighting(store, "fb-older", now=NOW - 10_000) == 1, "the one being recorded is never the one dropped"
    assert "fb-older" in {r.upstream_subject for r in store.access_requests(now=NOW)}
    assert sighting(store, "fb-new", now=NOW) == 0, "an update adds nothing"


def test_creating_a_member_never_replaces_one(store):
    assert store.create_member(Member("sam", "fb-sam", ("buyers",), None), now=NOW) is True
    assert store.create_member(Member("sam", "fb-other", (), None), now=NOW) is False
    assert store.member("sam").upstream_subject == "fb-sam"
    with pytest.raises(ValueError, match="another member"):
        store.create_member(Member("sam2", "fb-sam", (), None), now=NOW)
    assert sum(hammer(8, lambda: store.create_member(Member("pat", "fb-pat", (), None), now=NOW))) == 1


def test_deleting_access_requests(store):
    sighting(store, "fb-a")
    sighting(store, "fb-b")
    a = [r for r in store.access_requests(now=NOW) if r.upstream_subject == "fb-a"][0]
    assert store.delete_access_request(a.id) is True and store.delete_access_request(a.id) is False
    assert store.delete_access_requests_for("fb-b") == 1 and store.access_requests(now=NOW) == []


@pytest.mark.skipif(not POSTGRES, reason="set GATEHOUSE_ISSUER_TEST_POSTGRES")
def test_replicas_starting_together_share_one_schema():
    from gatehouse_issuer.server.postgres import PostgresStore

    schema = "r_" + secrets.token_hex(6)
    stores = hammer(6, lambda: PostgresStore(POSTGRES, schema=schema, max_size=2))
    a, b = stores[0], stores[1]
    s = session(a)
    assert b.session(s.sid).member_id == "alice"
    for x in stores:
        x.close()


# --- schema migrations -----------------------------------------------------------------------


def test_a_schema_1_store_moves_to_the_current_schema(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript(_SCHEMA)
    db.execute("INSERT INTO meta (key, value) VALUES ('schema', '1')")
    now = int(time.time())
    db.execute("INSERT INTO sessions (sid, member_id, client_id, audience, scope, upstream_claims, created_at, expires_at)"
               " VALUES ('s_old', 'alice', 'web', 'https://api.example.com', '', '{}', ?, ?)", (now, now + 3600))
    db.commit()
    db.close()
    store = SqliteStore(path)
    assert store.session("s_old").origin == "id_token"
    assert store._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()["value"] == "5"
    store.create_pending(binding="b", request={}, upstream={}, state=None, now=now, expires_at=now + 60)
    assert store.policy_revision() == 0 and store.save_policy({}, expected=0, now=now, by="t", summary="s") == 1
    sighting(store, now=now)
    assert len(store.access_requests(now=now)) == 1
    store.close()
    assert SqliteStore(path).session("s_old") is not None, "and opens again"


@pytest.mark.parametrize("old", ["2", "3", "4"])
def test_a_schema_2_to_4_store_moves_to_schema_5(tmp_path, old):
    path = tmp_path / "old.db"
    SqliteStore(path).close()
    db = sqlite3.connect(path)
    db.execute("DROP TABLE access_requests")
    db.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (old,))
    db.commit()
    db.close()
    store = SqliteStore(path)
    assert store._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()["value"] == "5"
    sighting(store)
    assert [r.upstream_subject for r in store.access_requests(now=NOW)] == ["fb-sam"]
    store.close()


def test_a_write_that_cant_begin_leaves_the_store_usable(tmp_path):
    path = tmp_path / "busy.db"
    store = SqliteStore(path)
    store._db.execute("PRAGMA busy_timeout = 50")
    other = sqlite3.connect(path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")  # another process holds the write lock
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        store.revoke_session("s_x", "test", now=int(time.time()))
    other.execute("ROLLBACK")
    other.close()
    assert store.revoke_session("s_x", "test", now=int(time.time())) is False, "the lock was released"
    store.close()


def test_a_store_from_a_newer_version_is_refused(tmp_path):
    path = tmp_path / "new.db"
    SqliteStore(path).close()
    db = sqlite3.connect(path)
    db.execute("UPDATE meta SET value = '6' WHERE key = 'schema'")
    db.commit()
    db.close()
    with pytest.raises(RuntimeError, match="schema 6"):
        SqliteStore(path)


def test_a_schema_2_postgres_store_moves_to_schema_5():
    if not POSTGRES:
        pytest.skip("set GATEHOUSE_ISSUER_TEST_POSTGRES to run the Postgres store")
    from gatehouse_issuer.server.postgres import PostgresStore

    schema = "m_" + secrets.token_hex(6)
    first = PostgresStore(POSTGRES, schema=schema, max_size=2)
    with first._pool.connection() as conn:
        conn.execute("DROP TABLE permission_set_documents")
        conn.execute("DROP TABLE policy_revisions")
        conn.execute("DROP TABLE access_requests")
        conn.execute("UPDATE meta SET value = '2' WHERE key = 'schema'")
        conn.commit()
    first.close()
    again = PostgresStore(POSTGRES, schema=schema, max_size=2)
    assert again._one("SELECT value FROM meta WHERE key = 'schema'")["value"] == "5"
    again.put_permission_sets("v", b"{}", now=NOW, prune_before=0)
    assert again.permission_sets("v") == b"{}"
    assert again.save_policy({}, expected=0, now=NOW, by="t", summary="s") == 1
    sighting(again)
    assert len(again.access_requests(now=NOW)) == 1
    again.close()


@pytest.mark.parametrize("old", ["3", "4"])
def test_a_schema_3_or_4_postgres_store_moves_to_schema_5(old):
    if not POSTGRES:
        pytest.skip("set GATEHOUSE_ISSUER_TEST_POSTGRES to run the Postgres store")
    from gatehouse_issuer.server.postgres import PostgresStore

    schema = "m_" + secrets.token_hex(6)
    first = PostgresStore(POSTGRES, schema=schema, max_size=2)
    with first._pool.connection() as conn:
        conn.execute("DROP TABLE access_requests")
        conn.execute("UPDATE meta SET value = %s WHERE key = 'schema'", (old,))
        conn.commit()
    first.close()
    again = PostgresStore(POSTGRES, schema=schema, max_size=2)
    assert again._one("SELECT value FROM meta WHERE key = 'schema'")["value"] == "5"
    sighting(again)
    assert [r.upstream_subject for r in again.access_requests(now=NOW)] == ["fb-sam"]
    again.close()


def test_a_newer_postgres_store_is_refused():
    if not POSTGRES:
        pytest.skip("set GATEHOUSE_ISSUER_TEST_POSTGRES to run the Postgres store")
    from gatehouse_issuer.server.postgres import PostgresStore

    schema = "m_" + secrets.token_hex(6)
    first = PostgresStore(POSTGRES, schema=schema, max_size=2)
    with first._pool.connection() as conn:
        conn.execute("UPDATE meta SET value = '6' WHERE key = 'schema'")
        conn.commit()
    first.close()
    with pytest.raises(RuntimeError, match="schema 6"):
        PostgresStore(POSTGRES, schema=schema, max_size=2)


# --- config ------------------------------------------------------------------------------------


@pytest.mark.parametrize("store_config,match", [
    ({"postgres": "postgresql://issuer:hunter2@db/issuer"}, "password out of the config"),
    ({"postgres": "host=db user=issuer password=hunter2"}, "password out of the config"),
    ({"postgres": "postgresql://issuer@db/issuer?password=x"}, "password out of the config"),
    ({"postgres": "postgresql://db/issuer", "sqlite": "x.db"}, "not both"),
    ({"sqlite": "x.db", "schema": "s"}, "for the Postgres store"),
    ({"postgres": "postgresql://db/issuer", "schema": "Bad-Name"}, "SQL identifier"),
])
def test_store_config(tmp_path, store_config, match):
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["store"] = store_config
    with pytest.raises(ConfigError, match=match):
        parse_config(raw, base_dir=tmp_path)


def test_a_postgres_store_config_parses(tmp_path):
    from gatehouse_issuer.keys import generate_es256

    raw = base_config(generate_es256(), generate_es256())
    raw["store"] = {"postgres": "postgresql://issuer@db.internal/issuer", "schema": "issuer"}
    config = parse_config(raw, base_dir=tmp_path)
    assert config.postgres_dsn == "postgresql://issuer@db.internal/issuer" and config.store_schema == "issuer"


# --- the edges -----------------------------------------------------------------------------------


def test_a_refresh_token_is_issued_only_for_a_live_session(store):
    s = session(store)
    store.revoke_session(s.sid, "test", now=NOW)
    with pytest.raises(ValueError, match="no live session"):
        store.issue_refresh(s.sid, "web", now=NOW, idle_seconds=600)
    with pytest.raises(ValueError, match="no live session"):
        store.issue_refresh("s_nope", "web", now=NOW, idle_seconds=600)
    late = session(store)
    with pytest.raises(ValueError, match="no live session"):
        store.issue_refresh(late.sid, "web", now=NOW + 3600, idle_seconds=600)


def test_a_refresh_token_never_outlives_its_session(store):
    s = session(store)
    token = store.issue_refresh(s.sid, "web", now=NOW, idle_seconds=7200)
    assert store.rotate_refresh(token, "web", now=NOW + 3601, idle_seconds=7200, grace_seconds=5).status != "rotated"


@pytest.mark.parametrize("handle", ["", "nope", "gip_" + "x" * 10, "gip_" + "x" * 200, None])
def test_a_pending_request_is_looked_up_only_by_a_well_formed_handle(store, handle):
    assert store.pending(handle) is None


@pytest.mark.parametrize("state", ["", "x" * 129, None, 7])
def test_a_pending_request_is_looked_up_only_by_a_plausible_state(store, state):
    store.create_pending(binding="b", request={}, upstream={}, state="st", now=NOW, expires_at=NOW + 600)
    assert store.pending_by_state(state) is None
    assert store.pending_by_state("other") is None


def test_member_records_round_trip_and_list_in_order(store):
    members = store.member_store
    for m in (Member("zed", "fb-zed", (), "acme", {"email": "z@acme.test", "n": [1, 2]}),
              Member("amy", "fb-amy", ("a", "b"), None)):
        members.put_member(m, now=NOW)
    assert [m.id for m in members.members()] == ["amy", "zed"]
    zed = members.member("zed")
    assert dict(zed.metadata) == {"email": "z@acme.test", "n": [1, 2]} and zed.groups == () and zed.org == "acme"
    assert members.members(org="beta") == []
    assert not members.delete_member("nobody")


def test_a_member_can_move_to_a_new_upstream_subject(store):
    members = store.member_store
    members.put_member(Member("amy", "fb-amy", (), None), now=NOW)
    assert members.put_member(Member("amy", "auth0|amy", (), None), now=NOW) is False
    assert members.member_by_upstream("fb-amy") is None and members.member_by_upstream("auth0|amy").id == "amy"
    assert members.put_member(Member("bob", "fb-amy", (), None), now=NOW), "the old subject is free again"


def test_an_in_memory_store_works(tmp_path):
    s = SqliteStore(":memory:")
    try:
        made = session(s)
        assert s.session(made.sid).member_id == "alice"
        assert not list(tmp_path.iterdir())
    finally:
        s.close()


def test_a_new_store_file_is_owner_only(tmp_path):
    import os
    import stat

    path = tmp_path / "deep" / "store.db"
    SqliteStore(path).close()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
