"""The issuer server, over HTTP. Every grant, and every refusal."""

from __future__ import annotations

import json
import time

import pytest

from gatehouse_issuer import InvalidToken
from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import Admit, Reject

from .server_support import (
    ACCESS, AGENT_AUD, API, ASSERTION, EXCHANGE, ID_TOKEN, ISSUER, JWT, MCP, TOKEN, Harness, jwk_for,
)
from .support import claims_of


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def signed_in(h, **kwargs):
    response = h.sign_in(**kwargs)
    assert response.status_code == 200, response.text
    return response.json()


def error(response, status=400):
    assert response.status_code == status, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()["error"], response.json()["error_description"]


# --- metadata, keys, health ----------------------------------------------------------


def test_metadata_at_both_well_known_paths(h):
    a = h.http.get("/.well-known/oauth-authorization-server").json()
    b = h.http.get("/.well-known/openid-configuration").json()
    assert a == b
    assert a["issuer"] == ISSUER
    assert a["token_endpoint"] == TOKEN
    assert a["jwks_uri"] == ISSUER + "/.well-known/jwks.json"
    assert a["revocation_endpoint"] == ISSUER + "/revoke"
    assert set(a["grant_types_supported"]) == {EXCHANGE, "refresh_token", "client_credentials"}
    assert a["token_endpoint_auth_methods_supported"] == ["none", "private_key_jwt"]
    assert "order" in a["authorization_details_types_supported"]


def test_jwks_is_public_and_cacheable(h):
    response = h.http.get("/.well-known/jwks.json")
    assert response.headers["cache-control"] == "public, max-age=300"
    (key,) = response.json()["keys"]
    assert key["kty"] == "EC" and key["alg"] == "ES256" and key["kid"] and "d" not in key


def test_healthz(h):
    response = h.http.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"signing_key": "ok", "store": "ok", "directory": "ok"}}


def test_healthz_reports_a_missing_signing_key(h):
    kid = h.issuer.keys.signer(int(time.time())).kid
    h.issuer.keys.revoke(kid, int(time.time()))
    response = h.http.get("/healthz")
    assert response.status_code == 503
    assert "revoked" in response.json()["checks"]["signing_key"]
    code, _ = error(h.sign_in(), 503)
    assert code == "temporarily_unavailable"


def test_healthz_reports_a_store_that_doesnt_answer(h, monkeypatch):
    import sqlite3

    def down():
        raise sqlite3.OperationalError("unable to open database file")

    monkeypatch.setattr(h.issuer.sessions, "ping", down)
    response = h.http.get("/healthz")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable",
                               "checks": {"signing_key": "ok", "store": "OperationalError", "directory": "ok"}}
    assert "unable to open" not in response.text, "the name of the failure, never its message"


def test_healthz_reports_a_policy_store_that_cant_be_read(tmp_path, monkeypatch):
    """With ``policy: store`` the directory comes from the store, so a store
    that can't be read leaves the issuer unable to say who may do what."""
    import sqlite3

    from .admin_support import admin_overrides

    h = Harness(tmp_path, overrides={**admin_overrides(store=True), "policy": "store", "groups": {},
                                     "permission_sets": {}})
    h.issuer.policy.check_interval = 0

    def down():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(h.issuer.policy.store, "policy_revision", down)
    response = h.http.get("/healthz")
    assert response.status_code == 503
    assert response.json()["checks"] == {"signing_key": "ok", "store": "ok", "directory": "OperationalError"}


def test_metadata_without_scope_ceilings_lists_no_scopes(tmp_path):
    from .authorize_support import authorize_overrides

    raw = authorize_overrides()
    raw.pop("scopes")
    raw.pop("client_metadata")
    raw["clients"] = {"spa": {**raw["clients"]["spa"], "first_party": True}}
    meta = Harness(tmp_path, overrides=raw).http.get("/.well-known/oauth-authorization-server").json()
    assert meta["authorization_endpoint"] == ISSUER + "/authorize"
    assert "scopes_supported" not in meta


# --- building an issuer --------------------------------------------------------------------------


def issuer_with(tmp_path, sessions, **changes):
    from gatehouse_issuer.server import parse_config
    from gatehouse_issuer.server.issuer import Issuer

    from .server_support import base_config

    raw = base_config(generate_es256(), generate_es256())
    raw.update(changes)
    config = parse_config(raw, base_dir=tmp_path)
    return lambda **kwargs: Issuer(config, keys=None, sessions=sessions, upstream=None, audit=None, login=None,
                                   **kwargs)


def test_membership_store_needs_a_store_that_keeps_members(tmp_path):
    build = issuer_with(tmp_path, object(), membership="store", members=[])
    with pytest.raises(ValueError, match="membership: store needs a member store for this session store; pass members="):
        build()


def test_policy_store_needs_a_store_that_keeps_policy(tmp_path):
    build = issuer_with(tmp_path, object(), membership="store", members=[], policy="store", groups={},
                        permission_sets={})
    with pytest.raises(ValueError, match="policy: store needs a policy store for this session store; pass policy="):
        build(members=object())


def test_revocations_need_a_store_that_keeps_them(tmp_path):
    build = issuer_with(tmp_path, object(), revocations={"enabled": True})
    with pytest.raises(ValueError, match="revocations: enabled needs a store that keeps them"):
        build()


# --- sign-in (ID token exchange) ----------------------------------------------------------


def test_sign_in_returns_a_token_pair(h):
    body = signed_in(h, scope="orders:read")
    assert body["token_type"] == "Bearer"
    assert body["issued_token_type"] == ACCESS
    assert body["expires_in"] == 300
    assert body["scope"] == "orders:read"
    assert body["refresh_token"].startswith("gir_")
    token = h.validator(AGENT_AUD).verify(body["access_token"])
    assert token.subject == "alice"           # the member ID, not the upstream sub
    assert token.client_id == "web"
    assert token.org == "acme"
    assert token.scopes == ("orders:read",)
    assert token.act is None
    assert set(token.claims["perms"]) == {
        "order.own.read", "-order.own.read.cost", "order.own.cancel", "order.own.note", "invoice.own.read",
    }
    assert token.claims["perms_v"] == 1
    assert "dev" not in token.claims
    (issued,) = h.events("token_issued")
    assert issued["grant"] == "id_token" and issued["sub"] == "alice" and issued["client_id"] == "web"
    assert issued["jti"] == token.token_id and issued["sid"] == token.session_id


def test_the_response_is_not_cacheable(h):
    response = h.sign_in()
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_a_token_is_only_for_its_audience(h):
    token = signed_in(h)["access_token"]
    with pytest.raises(InvalidToken, match="wrong audience"):
        h.validator(MCP).verify(token)


def test_sign_in_needs_a_resource_the_client_may_have(h):
    code, _ = error(h.sign_in(resource=""))
    assert code == "invalid_target"
    code, _ = error(h.sign_in(resource=MCP))  # an audience web isn't allowed
    assert code == "invalid_target"
    code, _ = error(h.sign_in(resource="https://elsewhere.example.com"))
    assert code == "invalid_target"


def test_two_resources_are_refused(h):
    form = [("grant_type", EXCHANGE), ("subject_token", h.idp.id_token()), ("subject_token_type", ID_TOKEN),
            ("client_id", "web"), ("resource", AGENT_AUD), ("resource", API)]
    code, _ = error(h.post("/token", form))
    assert code == "invalid_target"


def test_scopes_the_client_may_not_have_are_refused(h):
    code, description = error(h.sign_in(scope="orders:read admin"))
    assert code == "invalid_scope" and "admin" in description


def test_unknown_and_confidential_clients_cant_sign_in(h):
    code, _ = error(h.sign_in(client_id="nobody"), 401)
    assert code == "invalid_client"
    code, _ = error(h.sign_in(client_id="billing"), 401)
    assert code == "invalid_client"


@pytest.mark.parametrize(
    "claims,reason",
    [
        ({"aud": "someone-else"}, "ID token is for another client"),
        ({"iss": "https://evil.example.com"}, "ID token from another issuer"),
        ({"exp": int(time.time()) - 120}, "ID token expired"),
        ({"iat": int(time.time()) + 600, "exp": int(time.time()) + 1200}, "ID token issued in the future"),
    ],
)
def test_bad_id_tokens_are_refused(h, claims, reason):
    code, description = error(h.sign_in(claims=claims))
    assert code == "invalid_grant"
    assert reason in description


def test_an_id_token_signed_by_another_key_is_refused(h, tmp_path):
    from .server_support import FakeIdP

    impostor = FakeIdP(tmp_path / "impostor")
    form = {"grant_type": EXCHANGE, "subject_token": impostor.id_token(), "subject_token_type": ID_TOKEN,
            "client_id": "web", "resource": AGENT_AUD}
    code, description = error(h.post("/token", form))
    assert code == "invalid_grant" and "unknown key" in description


def test_an_access_token_isnt_an_id_token(h):
    access = signed_in(h)["access_token"]
    form = {"grant_type": EXCHANGE, "subject_token": access, "subject_token_type": ID_TOKEN,
            "client_id": "web", "resource": AGENT_AUD}
    code, _ = error(h.post("/token", form))
    assert code == "invalid_grant"


def test_a_user_with_no_membership_is_refused_and_audited(h):
    code, description = error(h.sign_in(sub="fb-stranger"))
    assert code == "access_denied"
    (refused,) = h.events("token_refused")
    assert refused["reason"] == "access_denied: no membership"
    assert refused["client_id"] == "web"


def test_sign_in_takes_no_actor_token(h):
    code, _ = error(h.sign_in(actor_token="x", actor_token_type=JWT))
    assert code == "invalid_request"


# --- admission hooks -------------------------------------------------------------------------


def test_hooks_see_only_the_listed_claims_and_the_stage(tmp_path):
    seen = []

    def hook(claims, member, stage):
        seen.append((dict(claims), member.id, member.metadata.get("tier"), stage))
        return Admit()

    h = Harness(tmp_path, hooks=[hook])
    body = signed_in(h, claims={"agreement_version": 3, "email": "alice@example.com"})
    assert seen == [({"iss": "https://idp.example.com", "sub": "fb-alice", "agreement_version": 3}, "alice", "gold", "login")]
    assert h.refresh(body["refresh_token"]).status_code == 200
    assert seen[1] == (seen[0][0], "alice", "gold", "refresh")


def test_a_rejection_at_login_is_access_denied(tmp_path):
    def agreement_v3(claims, member, stage):
        return Admit() if claims.get("agreement_version", 0) >= 3 else Reject("buyer agreement v3 not signed")

    h = Harness(tmp_path, hooks=[agreement_v3])
    code, description = error(h.sign_in(claims={"agreement_version": 2}))
    assert code == "access_denied" and description == "buyer agreement v3 not signed"
    (rejected,) = h.events("admission_rejected")
    assert rejected["sub"] == "alice" and rejected["reason"] == "buyer agreement v3 not signed"
    assert h.events("token_refused") == []  # one line per refusal
    assert h.sign_in(claims={"agreement_version": 3}).status_code == 200


def test_a_rejection_at_refresh_ends_the_session(tmp_path):
    required = {"version": 3}

    def agreement(claims, member, stage):
        if claims.get("agreement_version", 0) >= required["version"]:
            return Admit()
        return Reject(f"agreement v{required['version']} not signed")

    h = Harness(tmp_path, hooks=[agreement])
    body = signed_in(h, claims={"agreement_version": 3})
    required["version"] = 4  # the deployer bumps the agreement
    code, description = error(h.refresh(body["refresh_token"]))
    assert code == "invalid_grant" and "agreement v4" in description
    (revoked,) = h.events("session_revoked")
    assert revoked["reason"] == "admission: agreement v4 not signed"
    # The session is over: the rotated token is gone with it.
    assert error(h.refresh(body["refresh_token"]))[0] == "invalid_grant"


@pytest.mark.parametrize(
    "hook,reason",
    [
        (lambda c, m, s: True, "returned bool"),
        (lambda c, m, s: None, "returned NoneType"),
        (lambda c, m, s: 1 / 0, "failed (ZeroDivisionError)"),
    ],
)
def test_a_hook_that_doesnt_admit_rejects(tmp_path, hook, reason):
    h = Harness(tmp_path, hooks=[hook])
    code, description = error(h.sign_in())
    assert code == "access_denied" and reason in description


def test_async_hooks_and_hook_timeouts(tmp_path):
    import anyio

    async def slow(claims, member, stage):
        await anyio.sleep(10)
        return Admit()

    from gatehouse_issuer.server import admission

    async def run():
        return await admission.run_hooks([slow], {}, None, "login", timeout=0.05)

    outcome = anyio.run(run)
    assert isinstance(outcome, Reject) and "timed out" in outcome.reason

    async def fine(claims, member, stage):
        return Admit()

    h = Harness(tmp_path, hooks=[fine])
    assert h.sign_in().status_code == 200


@pytest.mark.parametrize("reason", ["", "   ", None, 3])
def test_a_rejection_must_say_why(reason):
    with pytest.raises(TypeError, match=r"Reject\(reason\) needs a non-empty reason"):
        Reject(reason)


def test_a_sync_hook_may_hand_back_an_awaitable(tmp_path):
    """A plain callable that returns a coroutine (a bound wrapper around an
    async check, say) is awaited, and its answer counts."""
    verdicts = {"fb-alice": Admit(), "fb-dana": Reject("dana's account is on hold")}

    class LaterCheck:
        def __call__(self, claims, member, stage):
            async def check():
                return verdicts[claims["sub"]]
            return check()

    h = Harness(tmp_path, hooks=[LaterCheck()])
    assert h.sign_in().status_code == 200
    code, description = error(h.sign_in(sub="fb-dana"))
    assert (code, description) == ("access_denied", "dana's account is on hold")


# --- refresh --------------------------------------------------------------------------------------


def test_refresh_rotates(h):
    first = signed_in(h)
    second = h.refresh(first["refresh_token"]).json()
    assert second["refresh_token"] != first["refresh_token"]
    a = h.validator(AGENT_AUD).verify(first["access_token"])
    b = h.validator(AGENT_AUD).verify(second["access_token"])
    assert a.session_id == b.session_id and a.token_id != b.token_id
    assert "issued_token_type" not in second


def test_a_racing_refresh_inside_the_grace_window_gets_a_sibling(h):
    first = signed_in(h)["refresh_token"]
    winner = h.refresh(first).json()["refresh_token"]
    loser = h.refresh(first)  # the parallel request that lost the race
    assert loser.status_code == 200
    sibling = loser.json()["refresh_token"]
    assert sibling not in (first, winner)
    # Both branches keep working.
    assert h.refresh(winner).status_code == 200
    assert h.refresh(sibling).status_code == 200
    assert [e.get("reason") for e in h.events("token_issued")].count("grace window sibling") == 1


def test_a_grace_window_of_0_gives_no_siblings(tmp_path):
    """SECURITY.md: set the window to 0 to refuse a racing reuse. Even one
    in the same second as the rotation is reuse, and revokes the session."""
    h = Harness(tmp_path, overrides={"tokens": {"refresh_grace_seconds": 0}})
    first = h.sign_in().json()["refresh_token"]
    assert h.refresh(first).status_code == 200
    again = h.refresh(first)
    assert again.status_code == 400 and h.events("refresh_reuse_detected")


def test_reuse_after_the_grace_window_revokes_the_session(tmp_path):
    clock = {"offset": 0}
    h = Harness(tmp_path, clock=lambda: time.time() + clock["offset"])
    body = signed_in(h)
    stolen = body["refresh_token"]
    current = h.refresh(stolen).json()["refresh_token"]
    clock["offset"] = 6  # past the 5 s grace window
    code, _ = error(h.refresh(stolen))
    assert code == "invalid_grant"
    (detected,) = h.events("refresh_reuse_detected")
    assert detected["sub"] == "alice" and detected["sid"]
    # The legitimate holder's token dies with the session.
    assert error(h.refresh(current))[0] == "invalid_grant"
    # So does the agent path.
    assert error(h.agent_exchange(body["access_token"]))[0] == "invalid_grant"


def test_refresh_tokens_expire_when_idle(tmp_path):
    clock = {"offset": 0}
    h = Harness(tmp_path, clock=lambda: time.time() + clock["offset"])
    token = signed_in(h)["refresh_token"]
    clock["offset"] = 3600
    code, _ = error(h.refresh(token))
    assert code == "invalid_grant"
    assert h.events("token_refused")[-1]["reason"].endswith("refresh token expired")


def test_sessions_end_at_the_absolute_maximum(tmp_path):
    clock = {"offset": 0}
    h = Harness(tmp_path, clock=lambda: time.time() + clock["offset"])
    token = signed_in(h)["refresh_token"]
    for step in range(1, 900):
        clock["offset"] = step * 3000  # keep refreshing within the idle timeout
        response = h.refresh(token)
        if response.status_code != 200:
            break
        token = response.json()["refresh_token"]
    assert clock["offset"] >= 30 * 86400
    assert response.json()["error"] == "invalid_grant"


def test_a_refresh_token_is_bound_to_its_client(h, tmp_path):
    token = signed_in(h)["refresh_token"]
    h.edit_config(lambda raw: raw["clients"].__setitem__("other", {"type": "public", "audiences": [API]}))
    code, _ = error(h.refresh(token, client_id="other"))
    assert code == "invalid_grant"
    assert h.events("token_refused")[-1]["reason"].endswith("wrong client")


def test_refresh_may_pick_another_allowed_audience(h):
    token = signed_in(h)["refresh_token"]
    body = h.refresh(token, resource=API).json()
    assert h.validator(API).verify(body["access_token"]).subject == "alice"
    code, _ = error(h.refresh(body["refresh_token"], resource=MCP))
    assert code == "invalid_target"


def test_refresh_cant_widen_scope(h):
    token = signed_in(h, scope="orders:read")["refresh_token"]
    code, _ = error(h.refresh(token, scope="orders:read orders:write"))
    assert code == "invalid_scope"


def test_permission_changes_apply_at_the_next_refresh(h):
    token = signed_in(h)["refresh_token"]
    h.edit_config(lambda raw: raw["permission_sets"].__setitem__("buyer-basic", ["order.own.read"]))
    body = h.refresh(token).json()
    assert h.validator(AGENT_AUD).verify(body["access_token"]).claims["perms"] == ("order.own.read",)


def test_a_removed_member_loses_their_session_at_refresh(h):
    token = signed_in(h)["refresh_token"]
    h.edit_config(lambda raw: raw.__setitem__("members", [m for m in raw["members"] if m["id"] != "alice"]))
    code, _ = error(h.refresh(token))
    assert code == "invalid_grant"
    assert h.events("session_revoked")[-1]["reason"] == "member removed"


def test_garbage_refresh_tokens(h):
    for token in ("", "gir_nope", "x" * 500, "not-even-prefixed"):
        response = h.refresh(token)
        assert response.status_code == 400
        assert response.json()["error"] in ("invalid_grant", "invalid_request")


# --- the agent exchange ---------------------------------------------------------------------------


def test_an_agent_gets_a_narrower_token_for_the_mcp_server(h):
    user = signed_in(h, scope="orders:read orders:write")
    response = h.agent_exchange(user["access_token"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["issued_token_type"] == ACCESS and "refresh_token" not in body
    assert body["scope"] == "orders:read"  # user's scopes ∩ the agent's
    token = h.validator(MCP).verify(body["access_token"])
    user_token = h.validator(AGENT_AUD).verify(user["access_token"])
    assert token.subject == "alice"
    assert token.client_id == "support-bot"
    assert token.agent == "agent:support-bot"
    assert token.session_id == user_token.session_id
    assert token.expires_at <= user_token.expires_at
    assert token.org == "acme"
    # user ∩ ceiling: invoice.own.read is gone, the cost denial stays.
    assert set(token.claims["perms"]) == {"order.own.read", "-order.own.read.cost", "order.own.cancel", "order.own.note"}
    (exchanged,) = h.events("token_exchanged")
    assert exchanged["client_id"] == "support-bot" and exchanged["subject_client_id"] == "web"
    assert exchanged["act"] == {"sub": "agent:support-bot"} and exchanged["sub"] == "alice"
    assert exchanged["subject_jti"] == user_token.token_id and exchanged["jti"] == token.token_id


def test_the_ceiling_caps_even_a_superuser(h):
    root = signed_in(h, sub="fb-root")["access_token"]
    token = h.validator(MCP).verify(h.agent_exchange(root).json()["access_token"])
    assert set(token.claims["perms"]) == {"order.own.read", "order.own.cancel", "order.own.note"}


def test_authorization_details_narrow_and_pin(h):
    user = signed_in(h)["access_token"]
    details = [{"type": "order", "identifier": "4417", "actions": ["cancel"]}]
    body = h.agent_exchange(user, authorization_details=json.dumps(details)).json()
    token = h.validator(MCP).verify(body["access_token"])
    assert token.claims["perms"] == ("order.own.cancel",)
    assert [d.to_claim() for d in token.authorization_details] == details
    assert h.events("token_exchanged")[0]["authorization_details"] == details


@pytest.mark.parametrize(
    "details",
    ["not json", "[]", '[{"type": "order", "locations": ["https://x"]}]', '[{"type": "Order"}]', '{"type": "order"}'],
)
def test_bad_authorization_details(h, details):
    user = signed_in(h)["access_token"]
    code, _ = error(h.agent_exchange(user, authorization_details=details))
    assert code == "invalid_authorization_details"


# --- pins the user sets (B65, B66) ----------------------------------------------------------------

CANCEL_4418 = [{"type": "order", "identifier": "4418", "actions": ["cancel"]}]


def pinned_refresh(h, details=CANCEL_4418):
    """alice signs in, then her front end pins a token to the task she picked."""
    response = h.refresh(signed_in(h)["refresh_token"], authorization_details=json.dumps(details))
    assert response.status_code == 200, response.text
    return response.json()


def test_a_user_pins_a_token_at_refresh(h):
    body = pinned_refresh(h)
    assert body["authorization_details"] == CANCEL_4418, "RFC 9396 §7: returned as granted"
    token = h.validator(AGENT_AUD).verify(body["access_token"])
    assert token.client_id == "web" and token.act is None
    assert token.claims["perms"] == ("order.own.cancel",)
    assert [d.to_claim() for d in token.authorization_details] == CANCEL_4418
    assert h.events("token_issued")[-1]["authorization_details"] == CANCEL_4418
    # Only that token is narrowed: the next refresh is her whole session again (RFC 9396 §6.1).
    later = h.refresh(body["refresh_token"]).json()
    assert "authorization_details" not in later
    assert "order.own.read" in h.validator(AGENT_AUD).verify(later["access_token"]).claims["perms"]


@pytest.mark.parametrize("details", ["not json", "[]", '[{"type": "order", "locations": ["https://x"]}]'])
def test_a_bad_pin_at_refresh_doesnt_spend_the_refresh_token(h, details):
    refresh = signed_in(h)["refresh_token"]
    code, _ = error(h.refresh(refresh, authorization_details=details))
    assert code == "invalid_authorization_details"
    assert h.refresh(refresh).status_code == 200


def test_an_agent_keeps_the_users_pins(h):
    user = pinned_refresh(h)["access_token"]
    body = h.agent_exchange(user).json()
    assert body["authorization_details"] == CANCEL_4418
    token = h.validator(MCP).verify(body["access_token"])
    assert token.agent == "agent:support-bot"
    assert token.claims["perms"] == ("order.own.cancel",)
    assert [d.to_claim() for d in token.authorization_details] == CANCEL_4418
    exchanged = h.events("token_exchanged")[-1]
    assert exchanged["pinned_by"] == "user" and exchanged["authorization_details"] == CANCEL_4418


def test_an_agent_may_only_narrow_the_users_pins(h):
    user = pinned_refresh(h, [{"type": "order", "actions": ["cancel", "note"]}])["access_token"]
    narrower = [{"type": "order", "identifier": "4418", "actions": ["note"]}]
    body = h.agent_exchange(user, authorization_details=json.dumps(narrower)).json()
    token = h.validator(MCP).verify(body["access_token"])
    assert [d.to_claim() for d in token.authorization_details] == narrower
    assert token.claims["perms"] == ("order.own.note",)
    for wider in ([{"type": "order", "actions": ["read"]}], [{"type": "order"}], [{"type": "invoice", "actions": ["note"]}]):
        code, description = error(h.agent_exchange(user, authorization_details=json.dumps(wider)))
        assert code == "invalid_authorization_details" and "more than the user's token is pinned to" in description
    one_order = pinned_refresh(h)["access_token"]
    another = [{"type": "order", "identifier": "4417", "actions": ["cancel"]}]
    assert error(h.agent_exchange(one_order, authorization_details=json.dumps(another)))[0] == "invalid_authorization_details"


def test_needs_user_pin_cuts_what_the_user_didnt_pin(h):
    h.edit_config(lambda raw: raw["agents"]["support-bot"].update(needs_user_pin=["order.*.cancel"]))
    user = signed_in(h)["access_token"]
    token = h.validator(MCP).verify(h.agent_exchange(user).json()["access_token"])
    assert set(token.claims["perms"]) == {"order.own.read", "-order.own.read.cost", "order.own.note"}
    exchanged = h.events("token_exchanged")[-1]
    assert exchanged["needs_user_pin"] == ["order.*.cancel"] and "pinned_by" not in exchanged
    # A pin the agent chooses itself doesn't lift it.
    own = h.validator(MCP).verify(h.agent_exchange(user, authorization_details=json.dumps(CANCEL_4418)).json()["access_token"])
    assert own.claims["perms"] == ()
    assert h.events("token_exchanged")[-1]["pinned_by"] == "agent"
    # The user's pin does, for the record she pinned.
    user_pinned = pinned_refresh(h)["access_token"]
    allowed = h.validator(MCP).verify(h.agent_exchange(user_pinned).json()["access_token"])
    assert allowed.claims["perms"] == ("order.own.cancel",)
    assert "needs_user_pin" not in h.events("token_exchanged")[-1]


def test_an_agent_can_only_exchange_tokens_sent_to_it(h):
    for_api = signed_in(h, resource=API)["access_token"]
    code, description = error(h.agent_exchange(for_api))
    assert code == "invalid_grant" and "wrong audience" in description and "this agent's audience" in description


def test_an_agent_can_only_ask_for_its_resources(h):
    user = signed_in(h)["access_token"]
    code, _ = error(h.agent_exchange(user, resource=API))
    assert code == "invalid_target"


def test_no_delegation_chains(h):
    """An agent token can't be exchanged again, even if the agent's own
    audience were the MCP server."""
    h.edit_config(lambda raw: raw["agents"]["support-bot"].update(audience=MCP, resources=[MCP]))
    user = signed_in(h)["access_token"]
    h.edit_config(lambda raw: raw["agents"]["support-bot"].update(audience=AGENT_AUD))
    agent_token = h.agent_exchange(user).json()["access_token"]
    h.edit_config(lambda raw: raw["agents"]["support-bot"].update(audience=MCP))
    code, description = error(h.agent_exchange(agent_token))
    assert code == "invalid_grant" and "delegation chains" in description


@pytest.mark.parametrize(
    "overrides,reason",
    [
        ({"exp": int(time.time()) - 120}, "expired"),
        ({"exp": int(time.time()) + 3600}, "longer than 300 seconds"),
        ({"aud": "https://elsewhere"}, "another audience"),
        ({"sub": "someone-else"}, "sub must be the client ID"),
        ({"jti": ...}, "has no jti"),
    ],
)
def test_bad_actor_tokens(h, overrides, reason):
    user = signed_in(h)["access_token"]
    code, description = error(h.agent_exchange(user, actor_token=h.assertion(**overrides)), 401)
    assert code == "invalid_client" and reason in description


def test_an_actor_token_signed_with_another_key(h):
    user = signed_in(h)["access_token"]
    forged = h.assertion(key=generate_es256())
    code, description = error(h.agent_exchange(user, actor_token=forged), 401)
    assert code == "invalid_client" and "unknown key" in description


def test_an_actor_token_works_once(h):
    user = signed_in(h)["access_token"]
    assertion = h.assertion()
    assert h.agent_exchange(user, actor_token=assertion).status_code == 200
    code, description = error(h.agent_exchange(user, actor_token=assertion), 401)
    assert code == "invalid_client" and "replayed" in description


def test_an_unknown_agent(h):
    user = signed_in(h)["access_token"]
    code, _ = error(h.agent_exchange(user, actor_token=h.assertion("ghost-bot", key=h.agent_key)), 401)
    assert code == "invalid_client"


def test_an_exchange_after_the_session_is_revoked(h):
    body = signed_in(h)
    assert h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"}).status_code == 200
    code, description = error(h.agent_exchange(body["access_token"]))
    assert code == "invalid_grant" and "session has ended" in description


# --- client_credentials ------------------------------------------------------------------------------


def client_credentials(h, **extra):
    form = {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
            "client_assertion": h.assertion("billing"), "resource": API}
    form.update(extra)
    return h.post("/token", form)


def test_client_credentials(h):
    body = client_credentials(h, scope="invoices:read").json()
    assert "refresh_token" not in body
    token = h.validator(API).verify(body["access_token"])
    assert token.subject == "billing" and token.client_id == "billing" and token.org == "acme"
    assert token.claims["perms"] == ("invoice.org.read",)
    assert token.scopes == ("invoices:read",)
    assert token.session_id.startswith("s_")
    assert client_credentials(h).status_code == 200  # a fresh assertion each time


def test_client_credentials_needs_private_key_jwt(h):
    code, _ = error(h.post("/token", {"grant_type": "client_credentials", "client_id": "billing", "resource": API}), 401)
    assert code == "invalid_client"
    code, _ = error(client_credentials(h, client_assertion=h.assertion("billing", key=generate_es256())), 401)
    assert code == "invalid_client"


def test_agents_and_public_clients_cant_use_client_credentials(h):
    code, _ = error(client_credentials(h, client_assertion=h.assertion("support-bot")), 401)
    assert code == "invalid_client"


# --- revocation ---------------------------------------------------------------------------------------


def test_revoking_a_refresh_token_ends_the_session(h):
    body = signed_in(h)
    response = h.post("/revoke", {"token": body["refresh_token"], "client_id": "web"})
    assert response.status_code == 200 and response.content == b""
    assert error(h.refresh(body["refresh_token"]))[0] == "invalid_grant"
    revoked = h.events("session_revoked")[-1]
    assert revoked["by"] == "client" and revoked["sub"] == "alice"


def test_revoking_an_access_token_ends_its_session(h):
    body = signed_in(h)
    assert h.post("/revoke", {"token": body["access_token"], "client_id": "web"}).status_code == 200
    assert error(h.refresh(body["refresh_token"]))[0] == "invalid_grant"


def test_unknown_tokens_revoke_silently(h):
    for token in ("nope", "gir_nope", "a.b.c"):
        assert h.post("/revoke", {"token": token, "client_id": "web"}).status_code == 200


def test_a_client_cant_revoke_another_clients_token(h):
    body = signed_in(h)
    form = {"token": body["refresh_token"], "client_assertion_type": ASSERTION,
            "client_assertion": h.assertion("billing")}
    code, _ = error(h.post("/revoke", form))
    assert code == "unauthorized_client"
    assert h.refresh(body["refresh_token"]).status_code == 200


def test_an_agent_can_revoke_its_own_token(h):
    user = signed_in(h)
    agent_token = h.agent_exchange(user["access_token"]).json()["access_token"]
    form = {"token": agent_token, "client_assertion_type": ASSERTION, "client_assertion": h.assertion()}
    assert h.post("/revoke", form).status_code == 200
    assert error(h.refresh(user["refresh_token"]))[0] == "invalid_grant"


def test_revocation_needs_a_known_client(h):
    code, _ = error(h.post("/revoke", {"token": "x", "client_id": "nobody"}), 401)
    assert code == "invalid_client"
    assert h.events("revoke_refused")


def test_a_client_cant_revoke_another_clients_access_token(h):
    body = signed_in(h)
    form = {"token": body["access_token"], "client_assertion_type": ASSERTION, "client_assertion": h.assertion("billing")}
    assert error(h.post("/revoke", form)) == ("unauthorized_client", "this token was issued to another client")
    (refused,) = h.events("revoke_refused")
    assert refused["reason"] == "unauthorized_client: this token was issued to another client"
    assert refused["client_id"] == "billing"
    assert h.refresh(body["refresh_token"]).status_code == 200, "the session lives on"


def test_a_service_revokes_its_own_token_and_nothing_else_happens(h):
    """A client_credentials token has no stored session, so there's nothing to end."""
    token = client_credentials(h).json()["access_token"]
    form = {"token": token, "client_assertion_type": ASSERTION, "client_assertion": h.assertion("billing")}
    assert h.post("/revoke", form).status_code == 200
    assert h.events("session_revoked") == [] and h.events("revoke_refused") == []


@pytest.mark.parametrize("form,description", [
    (lambda h: {"client_assertion": h.assertion("billing"), "client_assertion_type": "urn:example:other"},
     "client_assertion_type must be urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
    (lambda h: {"client_assertion": "not-a-jwt"}, "malformed client assertion"),
    (lambda h: {"client_assertion": h.assertion("web", key=h.agent_key)}, "unknown client"),
    (lambda h: {"client_assertion": h.assertion("ghost-bot", key=h.agent_key)}, "unknown client"),
])
def test_revocation_by_assertion_needs_a_confidential_client(h, form, description):
    """A public client sends client_id; an assertion is only for service
    clients and agents, and must be one."""
    sent = {"token": "x", "client_assertion_type": ASSERTION, **form(h)}
    assert error(h.post("/revoke", sent), 401) == ("invalid_client", description)
    (refused,) = h.events("revoke_refused")
    assert refused["reason"] == f"invalid_client: {description}"


def test_tokens_that_arent_the_issuers_access_tokens_revoke_silently(h, minter):
    """An ID token (typ JWT) and an access token signed by someone else's key
    are tokens the issuer doesn't recognise: 200, and nothing ends."""
    body = signed_in(h)
    for token in (h.idp.id_token(), minter.token()):
        assert h.post("/revoke", {"token": token, "client_id": "web"}).status_code == 200
    assert h.events("session_revoked") == []
    assert h.refresh(body["refresh_token"]).status_code == 200


# --- introspection: the issuer's side ------------------------------------------------------------


def resource_server(h):
    key = generate_es256()
    h.edit_config(lambda raw: raw["clients"].__setitem__(
        "orders-rs", {"type": "service", "introspects": [AGENT_AUD, API, MCP], "jwk": jwk_for(key)}))
    return key


def introspect(h, token, key, client_id="orders-rs"):
    from gatehouse_issuer.client import make_client_assertion

    return h.post("/introspect", {"token": token, "client_assertion_type": ASSERTION,
                                  "client_assertion": make_client_assertion(key, client_id, TOKEN)})


def test_a_token_whose_client_left_the_config_is_inactive(h):
    key = resource_server(h)
    token = signed_in(h)["access_token"]
    assert introspect(h, token, key).json()["active"] is True
    h.edit_config(lambda raw: raw["clients"].pop("web"))
    assert introspect(h, token, key).json() == {"active": False}


@pytest.mark.parametrize("client_id", ["web", "support-bot", "nobody"])
def test_only_a_service_client_may_introspect(h, client_id):
    token = signed_in(h)["access_token"]
    response = introspect(h, token, h.agent_key, client_id=client_id)
    assert error(response, 401) == ("invalid_client", "unknown client, or not a service client")
    (refused,) = h.events("introspection_refused")
    assert refused["client_id"] == client_id


def test_a_token_whose_permission_sets_are_gone_is_inactive(tmp_path):
    """A token naming its sets by reference (B36) allows nothing once no
    replica holds that version's document."""
    h = Harness(tmp_path, overrides={"audiences": [AGENT_AUD, MCP, {"url": API, "perms_by_reference": True}]})
    h.edit_config(lambda raw: (raw["permission_sets"].__setitem__("huge", [f"r{i}.own.read.f{i}" for i in range(450)]),
                               raw["groups"].__setitem__("bulk", ["huge"]),
                               raw["members"][0].__setitem__("groups", ["buyers", "bulk"])))
    key = resource_server(h)
    token = signed_in(h, resource=API)["access_token"]
    assert "perms_ref" in claims_of(token)
    assert introspect(h, token, key).json()["active"] is True
    h.edit_config(lambda raw: raw["permission_sets"].__setitem__("extra", ["order.own.read"]))  # a new version
    now = int(time.time())
    h.issuer.sessions.put_permission_sets("unused", b"{}", now=now, prune_before=now + 1)  # the old one ages out
    assert introspect(h, token, key).json() == {"active": False}


# --- the size budget, by reference ---------------------------------------------------------------


def test_a_token_too_big_even_by_reference_is_refused(tmp_path):
    """So many sets that naming them is still over the 8 KB budget."""
    h = Harness(tmp_path, overrides={"audiences": [{"url": AGENT_AUD, "perms_by_reference": True}, MCP, API]})
    names = [f"a-permission-set-with-a-long-name-{i:04}" for i in range(300)]

    def many(raw):
        for i, name in enumerate(names):
            raw["permission_sets"][name] = [f"resource{i}.own.read.field{i}"]
        raw["groups"]["bulk"] = names
        raw["members"][0]["groups"] = ["buyers", "bulk"]

    h.edit_config(many)
    code, description = error(h.sign_in(), 500)
    assert code == "server_error"
    assert description.endswith("over the 8192-byte budget; the member's permission sets need trimming")
    assert "perms_by_reference" not in description, "the audience already takes them by reference"
    assert h.events("token_refused")[-1]["sub"] == "alice"


# --- the HTTP surface ---------------------------------------------------------------------------------


def test_requests_must_be_form_encoded_with_params_in_the_body(h):
    assert error(h.http.post("/token", json={"grant_type": "refresh_token"}))[0] == "invalid_request"
    assert error(h.http.post("/token?refresh_token=gir_x", data={"grant_type": "refresh_token"}))[0] == "invalid_request"


def test_repeated_parameters_are_refused(h):
    code, description = error(h.post("/token", [("grant_type", "refresh_token"), ("client_id", "web"), ("client_id", "x")]))
    assert code == "invalid_request" and "more than once" in description


def test_oversized_bodies_are_refused(h):
    response = h.post("/token", {"grant_type": "refresh_token", "refresh_token": "x" * 70_000})
    assert response.status_code == 413


def test_unknown_and_missing_grant_types(h):
    assert error(h.post("/token", {"grant_type": "password"}))[0] == "unsupported_grant_type"
    assert error(h.post("/token", {"client_id": "web"}))[0] == "invalid_request"


def test_methods_and_paths(h):
    assert h.http.get("/token").status_code == 405
    assert h.http.get("/authorize").status_code == 404


def test_rate_limits(tmp_path):
    h = Harness(tmp_path, overrides={"rate_limits": {"per_ip": {"per_minute": 60, "burst": 3},
                                                     "per_client": {"per_minute": 60, "burst": 100}}})
    statuses = [h.refresh("gir_x").status_code for _ in range(5)]
    assert statuses[:3] == [400, 400, 400]
    assert statuses[3:] == [429, 429]
    response = h.refresh("gir_x")
    assert response.json()["error"] == "temporarily_unavailable"
    assert int(response.headers["retry-after"]) >= 1


def test_rate_limits_per_client(tmp_path):
    h = Harness(tmp_path, overrides={"rate_limits": {"per_ip": {"per_minute": 600, "burst": 100},
                                                     "per_client": {"per_minute": 60, "burst": 2}}})
    assert [h.refresh("gir_x").status_code for _ in range(3)] == [400, 400, 429]
    # Another client isn't held back by web's bucket.
    assert h.refresh("gir_x", client_id="other").status_code == 401


def test_the_size_budget_fails_at_issuance(tmp_path):
    huge = [f"resource_{i}.own.read.field_{i}" for i in range(400)]
    h = Harness(tmp_path, overrides={})
    h.edit_config(lambda raw: raw["permission_sets"].__setitem__("buyer-basic", huge))
    code, description = error(h.sign_in(), 500)
    assert code == "server_error" and "8192-byte budget" in description


# --- never a token in a log ------------------------------------------------------------------------------


def test_no_token_ever_reaches_the_audit_log_or_stderr(h, capsys):
    id_token = h.idp.id_token()
    body = h.post("/token", {"grant_type": EXCHANGE, "subject_token": id_token, "subject_token_type": ID_TOKEN,
                             "client_id": "web", "resource": AGENT_AUD}).json()
    assertion = h.assertion()
    agent = h.agent_exchange(body["access_token"], actor_token=assertion).json()
    rotated = h.refresh(body["refresh_token"]).json()
    h.refresh(body["refresh_token"])
    h.agent_exchange(body["access_token"], actor_token=assertion)  # a replay, refused
    h.post("/revoke", {"token": rotated["refresh_token"], "client_id": "web"})
    secrets_seen = [id_token, body["access_token"], body["refresh_token"], assertion, agent["access_token"],
                    rotated["access_token"], rotated["refresh_token"]]
    captured = capsys.readouterr()
    trail = json.dumps(h.audit) + captured.out + captured.err
    for secret in secrets_seen:
        assert secret not in trail
        # Not even a recognisable piece of one.
        assert secret.split(".")[-1][:24] not in trail
    assert len(h.audit) >= 6
