"""No member ID may be a service client's ID: a client_credentials token
carries its client ID as sub (B9), so a member with that ID would be the
same subject to every API (B74)."""

from __future__ import annotations

import copy
import time

import pytest
import yaml

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server import ConfigError, build_issuer, parse_config
from gatehouse_issuer.server.config import load_config
from gatehouse_issuer.server.membership import Member

from .admin_support import ADMIN, admin_overrides, seeded
from .server_support import API, Harness, base_config, jwk_for
from .test_admin import call

CLASH = "is a service client's ID, and both would get it as the sub in their tokens"


def test_a_member_in_the_yaml_with_a_service_clients_id_is_refused(tmp_path):
    raw = base_config(generate_es256(), generate_es256())
    raw["members"][0]["id"] = "billing"
    with pytest.raises(ConfigError, match=rf"members\[0\]: member ID 'billing' {CLASH}"):
        parse_config(raw, base_dir=tmp_path)


def test_a_public_clients_id_is_free_for_a_member(tmp_path):
    """Only a service client's tokens carry its ID as sub."""
    raw = base_config(generate_es256(), generate_es256())
    raw["members"][0]["id"] = "web"
    assert parse_config(raw, base_dir=tmp_path).directory.member("web") is not None


def test_a_reload_that_makes_the_clash_in_the_yaml_is_refused(tmp_path):
    h = Harness(tmp_path)
    h.edit_config(lambda raw: raw["members"][0].__setitem__("id", "billing"))
    assert h.issuer.directory.member("billing") is None, "the last good directory stays"
    assert CLASH in h.events("config_reload_failed")[-1]["reason"]


# --- membership: store -----------------------------------------------------------------------------


@pytest.fixture
def hs(tmp_path):
    return seeded(Harness(tmp_path, overrides=admin_overrides(store=True, ops_key=generate_es256())))


def test_the_admin_api_wont_make_a_member_with_a_service_clients_id(hs):
    r = call(hs, "PUT", "/admin/members/ops", "fb-root", body={"sub_from_upstream": "fb-ops", "groups": ["buyers"]})
    assert r.status_code == 409, r.text
    assert r.json()["error_description"] == "that member ID is taken", "the words don't name a client"
    assert hs.issuer.members.member("ops") is None and hs.events("member_saved") == []


def test_an_org_admin_without_rights_hears_403_not_that_the_id_is_taken(hs):
    r = call(hs, "PUT", "/admin/members/ops", "fb-olga", body={"sub_from_upstream": "fb-ops", "org": "beta"})
    assert r.status_code == 403, r.text


def test_members_import_refuses_a_service_clients_id(hs, tmp_path, capsys):
    from gatehouse_issuer.server.cli import main

    seed = tmp_path / "people.yaml"
    seed.write_text(yaml.safe_dump({"members": [{"id": "ops", "sub_from_upstream": "fb-ops", "groups": ["buyers"]}]}))
    assert main(["members", "import", str(seed), "--config", str(hs.config_path)]) == 1
    assert CLASH in capsys.readouterr().err
    assert hs.issuer.members.member("ops") is None


def ci_client(raw, key) -> None:
    raw["clients"]["ci"] = {"type": "service", "audiences": [ADMIN], "groups": ["admins"], "jwk": jwk_for(key)}


def test_a_service_client_added_with_a_stored_members_id_is_refused_at_reload(hs):
    hs.issuer.members.put_member(Member("ci", "fb-ci", ("buyers",), None), now=int(time.time()))
    hs.edit_config(lambda raw: ci_client(raw, generate_es256()))
    assert hs.issuer.directory.client("ci") is None, "the last good directory stays"
    reason = hs.events("config_reload_failed")[-1]["reason"]
    assert reason == ("clients.ci: 'ci' is also a member's ID in the store, and both would get it as the sub in "
                      "their tokens; give the client another ID")


def test_and_at_startup(hs):
    hs.issuer.members.put_member(Member("ci", "fb-ci", ("buyers",), None), now=int(time.time()))
    raw = copy.deepcopy(hs.raw)
    ci_client(raw, generate_es256())
    hs.write_config(raw)
    with pytest.raises(ConfigError, match="'ci' is also a member's ID in the store"):
        build_issuer(load_config(hs.config_path))


def test_a_new_members_random_id_never_lands_on_a_service_clients(tmp_path, monkeypatch):
    from gatehouse_issuer.server import joining

    raw = admin_overrides(store=True, ops_key=generate_es256())
    raw["new_members"] = {"groups": ["buyers"]}
    h = seeded(Harness(tmp_path, overrides=raw))
    ids = iter(["ops", "m-aaaaaaaaaaaa"])
    monkeypatch.setattr(joining, "new_member_id", lambda: next(ids))
    r = h.sign_in("fb-zoe", resource=API)
    assert r.status_code == 200, r.text
    assert h.validator(API).verify(r.json()["access_token"]).subject == "m-aaaaaaaaaaaa"
    assert h.issuer.members.member("ops") is None


def test_approving_an_access_request_wont_use_a_service_clients_id(tmp_path):
    from . import test_access_requests as ar
    from .test_admin_ui import ui_overrides

    raw = ui_overrides(store=True, access_requests=True)
    ci_client(raw, generate_es256())
    h = seeded(Harness(tmp_path, overrides=raw))
    ar.refused(h)
    (req,) = ar.requests_of(h)
    r = ar.call(h, "POST", f"/admin/access-requests/{req.id}/approve", body={"id": "ci", "groups": ["buyers"]})
    assert r.status_code == 409 and r.json()["error_description"] == "that member ID is taken", r.text
    assert h.issuer.members.member("ci") is None and ar.requests_of(h) == [req], "the request stays to approve"
