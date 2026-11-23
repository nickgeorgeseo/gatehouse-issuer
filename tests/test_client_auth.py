"""Client authentication at the token endpoint: every way a
``private_key_jwt`` assertion is refused (RFC 7523, decision B6), and how a
client that signs users in says who it is."""

from __future__ import annotations

import functools
import json
import secrets
import time

import anyio
import pytest

from gatehouse_issuer.jwks import KeyUnavailable
from gatehouse_issuer.keys import b64url, es256_sign, generate_es256, jwk_thumbprint, public_jwk
from gatehouse_issuer.server.errors import OAuthError

from .server_support import API, ASSERTION, ISSUER, TOKEN, Harness


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def forge(key, *, header: dict | None = None, **claims) -> str:
    """An assertion from billing, signed with ``key``, with this header
    (merged over the usual one) and these claims (``...`` drops one)."""
    now = int(time.time())
    payload = {"iss": "billing", "sub": "billing", "aud": TOKEN, "iat": now, "exp": now + 60,
               "jti": secrets.token_urlsafe(8), **claims}
    payload = {k: v for k, v in payload.items() if v is not ...}
    head = {"alg": "ES256", "typ": "JWT", "kid": jwk_thumbprint(public_jwk(key)), **(header or {})}
    signing_input = b64url(json.dumps(head).encode()) + "." + b64url(json.dumps(payload).encode())
    return signing_input + "." + b64url(es256_sign(key, signing_input.encode()))


def client_credentials(h, assertion, **extra):
    form = {"grant_type": "client_credentials", "client_assertion_type": ASSERTION, "client_assertion": assertion,
            "resource": API, **extra}
    return h.post("/token", form)


def refused(h, response, status=401):
    """The error, its description, and the one audit line it wrote."""
    assert response.status_code == status, response.text
    body = response.json()
    (line,) = h.events("token_refused")
    assert line["reason"] == f"{body['error']}: {body['error_description']}"
    return body["error"], body["error_description"], line


# --- assertions that can't be read ------------------------------------------------------------


@pytest.mark.parametrize("assertion", [
    "not-a-jwt",
    "one.two.three.four",
    "a.!!!.c",
    b64url(b'{"alg":"ES256"}') + "." + b64url(b"[1, 2]") + ".c",
    b64url(b'{"alg":"ES256"}') + "." + b64url(b'"billing"') + ".c",
])
def test_an_assertion_that_isnt_a_jwt_is_malformed(h, assertion):
    code, description, line = refused(h, client_credentials(h, assertion))
    assert (code, description) == ("invalid_client", "malformed client assertion")
    assert line["grant"] == "client_credentials" and "client_id" not in line, "nobody was claimed"


def test_an_assertion_over_8_kb_is_malformed(h):
    padded = forge(h.service_key, pad="x" * 8192)
    code, description, _ = refused(h, client_credentials(h, padded))
    assert (code, description) == ("invalid_client", "malformed client assertion")


@pytest.mark.parametrize("iss", [..., "", 7, ["billing"]])
def test_an_assertion_must_name_its_issuer(h, iss):
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, iss=iss)))
    assert (code, description) == ("invalid_client", "client assertion names no issuer")


def test_a_header_that_isnt_an_object_is_malformed(h):
    good = forge(h.service_key)
    _, payload, signature = good.split(".")
    code, description, line = refused(h, client_credentials(h, ".".join([b64url(b"[]"), payload, signature])))
    assert (code, description) == ("invalid_client", "malformed client assertion")
    assert line["client_id"] == "billing", "the claim was read, then the header refused"


# --- the header --------------------------------------------------------------------------------


@pytest.mark.parametrize("alg", ["HS256", "none", "ES384", "PS256", None])
def test_only_es256_and_rs256_are_accepted(h, alg):
    code, description, line = refused(h, client_credentials(h, forge(h.service_key, header={"alg": alg})))
    assert (code, description) == ("invalid_client", "client assertion algorithm not allowed")
    assert line["client_id"] == "billing"


@pytest.mark.parametrize("param,value", [
    ("crit", ["exp"]),
    ("jwk", {"kty": "EC"}),
    ("jku", "https://evil.example.com/jwks.json"),
    ("x5u", "https://evil.example.com/cert.pem"),
    ("x5c", ["MIIB"]),
])
def test_a_header_that_brings_its_own_key_is_refused(h, param, value):
    """The key comes from the client's registration, never from the assertion."""
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, header={param: value})))
    assert (code, description) == ("invalid_client", "client assertion has a forbidden header parameter")


def test_an_assertion_signed_by_an_unregistered_key(h):
    code, description, _ = refused(h, client_credentials(h, forge(generate_es256())))
    assert (code, description) == ("invalid_client", "client assertion signed by an unknown key")


def test_a_client_whose_keys_cant_be_had_is_refused(h):
    """A client with a ``jwks_url`` that can't be fetched: no key, no token."""

    class Unreachable:
        def get(self, kid):
            raise KeyUnavailable("the client's JWKS couldn't be fetched")

        async def aget(self, kid):
            return self.get(kid)

    verify = functools.partial(h.issuer.verify_assertion, forge(h.service_key), client_id="billing",
                               keys=Unreachable(), audit={"grant": "client_credentials", "client_id": "billing"})
    with pytest.raises(OAuthError) as info:
        anyio.run(verify)
    assert info.value.error == "invalid_client" and info.value.status == 401
    assert info.value.description == "client keys unavailable"
    assert info.value.audit_fields == {"grant": "client_credentials", "client_id": "billing"}


# --- the signature and the claims --------------------------------------------------------------


def test_a_tampered_assertion_fails_its_signature(h):
    good = forge(h.service_key)
    header, _, signature = good.split(".")
    now = int(time.time())
    other = b64url(json.dumps({"iss": "billing", "sub": "billing", "aud": TOKEN, "iat": now, "exp": now + 60,
                               "jti": "swapped"}).encode())
    code, description, _ = refused(h, client_credentials(h, ".".join([header, other, signature])))
    assert (code, description) == ("invalid_client", "client assertion signature invalid")


def test_an_assertion_not_yet_valid(h):
    now = int(time.time())
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, nbf=now + 120, exp=now + 180)))
    assert (code, description) == ("invalid_client", "client assertion not yet valid")


def test_nbf_within_the_leeway_is_accepted(h):
    now = int(time.time())
    assert client_credentials(h, forge(h.service_key, nbf=now + 20)).status_code == 200


@pytest.mark.parametrize("claim", ["sub", "aud", "exp", "jti"])
def test_each_required_claim_must_be_there(h, claim):
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, **{claim: ...})))
    assert (code, description) == ("invalid_client", f"client assertion has no {claim}")


@pytest.mark.parametrize("claims", [
    {"exp": "soon"},
    {"jti": 12345},
    {"sub": 12345},
    {"nbf": "later"},
])
def test_claims_of_the_wrong_type_are_malformed(h, claims):
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, **claims)))
    assert (code, description) == ("invalid_client", "malformed client assertion")


def test_an_assertion_for_the_issuer_url_is_accepted(h):
    assert client_credentials(h, forge(h.service_key, aud=ISSUER)).status_code == 200


def test_an_assertion_issued_in_the_future_is_refused(h):
    now = int(time.time())
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, iat=now + 120)))
    assert (code, description) == ("invalid_client", "client assertion issued in the future")
    assert client_credentials(h, forge(h.service_key, iat=now + 20)).status_code == 200, "inside the leeway"
    assert client_credentials(h, forge(h.service_key, iat=...)).status_code == 200, "iat is optional"


def test_an_iat_that_isnt_a_time_is_refused(h):
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, iat="yesterday")))
    assert (code, description) == ("invalid_client", "client assertion issued in the future")


@pytest.mark.parametrize("jti", ["", "x" * 257])
def test_jti_must_be_a_non_empty_string_of_at_most_256(h, jti):
    code, description, _ = refused(h, client_credentials(h, forge(h.service_key, jti=jti)))
    assert (code, description) == ("invalid_client", "client assertion jti must be a non-empty string")
    assert client_credentials(h, forge(h.service_key, jti="x" * 256)).status_code == 200


def test_the_same_checks_guard_an_agents_actor_token(h):
    user = h.sign_in().json()["access_token"]
    now = int(time.time())
    actor = h.assertion(iat=now + 120)
    response = h.agent_exchange(user, actor_token=actor)
    assert response.status_code == 401
    assert response.json() == {"error": "invalid_client", "error_description": "client assertion issued in the future"}
    (line,) = h.events("token_refused")
    assert line["grant"] == "agent_exchange" and line["client_id"] == "support-bot"


# --- clients that sign users in (refresh, and the code swap) -----------------------------------


def refresh_form(**extra):
    return {"grant_type": "refresh_token", "refresh_token": "gir_whatever", **extra}


def test_a_user_client_must_name_itself(h):
    code, description, line = refused(h, h.post("/token", refresh_form()), 400)
    assert (code, description) == ("invalid_request", "client_id is required")
    assert line["grant"] == "refresh_token"


def test_a_user_clients_assertion_needs_the_jwt_bearer_type(h):
    for extra in ({}, {"client_assertion_type": "urn:example:other"}):
        h.audit.clear()
        response = h.post("/token", refresh_form(client_assertion=forge(h.service_key), **extra))
        code, description, _ = refused(h, response)
        assert (code, description) == ("invalid_client", f"client_assertion_type must be {ASSERTION}")


def test_client_id_must_agree_with_the_assertion(h):
    response = h.post("/token", refresh_form(client_id="web", client_assertion_type=ASSERTION,
                                             client_assertion=forge(h.service_key)))
    code, description, _ = refused(h, response)
    assert (code, description) == ("invalid_client", "client_id and the client assertion disagree")


@pytest.mark.parametrize("client_id", ["billing", "web", "support-bot", "nobody"])
def test_only_a_metadata_client_signs_users_in_with_private_key_jwt(h, client_id):
    """Service clients and agents never get a user's tokens this way, and a
    YAML public client has no key to sign with (B16)."""
    key = h.agent_key if client_id == "support-bot" else h.service_key
    response = h.post("/token", refresh_form(client_assertion_type=ASSERTION,
                                             client_assertion=forge(key, iss=client_id, sub=client_id)))
    code, description, line = refused(h, response)
    assert (code, description) == ("invalid_client", "this client doesn't authenticate with private_key_jwt")
    assert line["client_id"] == client_id


def test_a_metadata_client_is_refused_when_the_issuer_takes_none(h):
    url = "https://client.example.com/oauth/client.json"
    response = h.post("/token", refresh_form(client_id=url))
    assert response.status_code == 401
    assert response.json() == {"error": "invalid_client",
                               "error_description": "this issuer doesn't accept clients with metadata documents"}
    (line,) = h.events("token_refused")
    assert line["reason"] == "invalid_client: metadata document: this issuer doesn't accept clients with metadata documents"
    assert line["client_id"] == url and line["grant"] == "refresh_token"
