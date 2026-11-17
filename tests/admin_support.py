"""Shared setup for the admin API and admin UI tests: the admin audience, a
config with buyers, an org admin and a root admin, and those members for a
store."""

from __future__ import annotations

import time

from gatehouse_issuer.server.membership import Member

from .server_support import AGENT_AUD, API, ISSUER, MCP, Harness, jwk_for

ADMIN = ISSUER + "/admin"


def admin_overrides(*, store: bool = False, ops_key=None) -> dict:
    members = [
        {"id": "alice", "sub_from_upstream": "fb-alice", "groups": ["buyers"], "org": "acme"},
        {"id": "dana", "sub_from_upstream": "fb-dana", "groups": ["buyers"], "org": "acme"},
        {"id": "olga", "sub_from_upstream": "fb-olga", "groups": ["org-admins"], "org": "acme"},
        {"id": "evan", "sub_from_upstream": "fb-evan", "groups": ["buyers"], "org": "beta"},
        {"id": "root", "sub_from_upstream": "fb-root", "groups": ["admins"]},
    ]
    raw = {
        "audiences": [AGENT_AUD, MCP, API, ADMIN],
        "clients": {"web": {"type": "public", "audiences": [AGENT_AUD, API, ADMIN]}},
        "groups": {
            "buyers": {"sets": ["buyer-basic"], "assignable": True},
            "org-admins": ["org-admin"],
            "admins": ["everything"],
        },
        "permission_sets": {
            "buyer-basic": ["order.own.read"],
            "org-admin": ["member.org.*", "session.org.*", "consent.org.*", "member.own.read"],
            "everything": ["*"],
        },
        "members": [] if store else members,
    }
    if store:
        raw["membership"] = "store"
    if ops_key is not None:
        raw["clients"]["ops"] = {"type": "service", "audiences": [ADMIN], "groups": ["admins"], "jwk": jwk_for(ops_key)}
    return raw


SEED = [Member("alice", "fb-alice", ("buyers",), "acme"), Member("dana", "fb-dana", ("buyers",), "acme"),
        Member("olga", "fb-olga", ("org-admins",), "acme"), Member("evan", "fb-evan", ("buyers",), "beta"),
        Member("root", "fb-root", ("admins",), None)]


def seeded(h: Harness) -> Harness:
    """The harness, with SEED put in its member store."""
    for m in SEED:
        h.issuer.members.put_member(m, now=int(time.time()))
    return h
