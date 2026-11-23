"""The token format and the validator. Every check fails closed."""

import asyncio
import hashlib
import hmac
import json
import time

import anyio
import pytest

from gatehouse_issuer import ConfigurationError, InvalidToken, TokenValidator
from gatehouse_issuer.claims import AccessTokenClaims, AuthorizationDetail, parse_authorization_details
from gatehouse_issuer.jwks import StaticKeys
from gatehouse_issuer.keys import b64url, generate_es256, jwk_thumbprint, public_jwk, sign_jwt

from .support import AUD, ISS


def refused(minter, token, reason, **kwargs):
    with pytest.raises(InvalidToken) as info:
        minter.validator(**kwargs).verify(token)
    assert info.value.reason == reason
    # A reason never echoes the token back.
    assert token not in str(info.value)


# --- configuration --------------------------------------------------------------------


@pytest.mark.parametrize("audience", [None, "", [], ["", "x"], "   "])
def test_a_validator_with_no_audience_refuses_to_start(audience):
    with pytest.raises(ConfigurationError, match="audience"):
        TokenValidator(ISS, audience, keys=StaticKeys({"keys": []}))


@pytest.mark.parametrize("issuer", [None, "", 5])
def test_a_validator_with_no_issuer_refuses_to_start(issuer):
    with pytest.raises(ConfigurationError, match="issuer URL is required"):
        TokenValidator(issuer, AUD, keys=StaticKeys({"keys": []}))


def test_the_issuer_must_be_https():
    with pytest.raises(ConfigurationError):
        TokenValidator("http://auth.example.com", AUD, keys=StaticKeys({"keys": []}))
    TokenValidator("http://localhost:8000", AUD, keys=StaticKeys({"keys": []}))
    TokenValidator("http://issuer:8000", AUD, keys=StaticKeys({"keys": []}), dev=True)


@pytest.mark.parametrize("kwargs", [{"max_stale": float("nan")}, {"ttl": float("inf")}, {"max_bytes": -1}])
def test_jwks_settings_that_would_switch_a_check_off_are_refused(kwargs):
    from gatehouse_issuer.jwks import JWKSCache

    with pytest.raises(ValueError):
        JWKSCache("https://auth.example.com/jwks", **kwargs)


@pytest.mark.parametrize("value", [float("nan"), 0, 1.5])
def test_max_token_bytes_is_a_positive_whole_number(value):
    with pytest.raises(ConfigurationError):
        TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []}), max_token_bytes=value)


def test_leeway_is_bounded():
    with pytest.raises(ConfigurationError):
        TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []}), leeway=3600)


@pytest.mark.parametrize("leeway", [True, False, 1.5, "30"])
def test_leeway_is_a_whole_number_of_seconds_not_a_bool(leeway):
    """As in JavaScript: True isn't 1 second (B75)."""
    with pytest.raises(ConfigurationError, match="leeway must be whole seconds between 0 and 300"):
        TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []}), leeway=leeway)


@pytest.mark.parametrize("dev", ["yes", "", 1, 0, None, "false"])
def test_dev_is_exactly_true_or_false(dev):
    """A truthy string mustn't switch dev mode on, nor a falsy one look like it's off (B75)."""
    with pytest.raises(ConfigurationError, match="dev must be True or False"):
        TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []}), dev=dev)
    assert TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []}), dev=True).dev is True
    assert TokenValidator(ISS, AUD, keys=StaticKeys({"keys": []})).dev is False


def test_the_default_key_source_is_the_issuers_jwks():
    v = TokenValidator(ISS, AUD)
    assert v.keys.url == ISS + "/.well-known/jwks.json"
    assert TokenValidator(ISS, AUD, jwks_url=None).keys.url == ISS + "/.well-known/jwks.json"
    assert TokenValidator(ISS, AUD, jwks_url="https://keys.example.com/jwks").keys.url == "https://keys.example.com/jwks"


@pytest.mark.parametrize("keys", [None, StaticKeys({"keys": []})])
def test_an_empty_jwks_url_is_refused_not_taken_for_the_default(keys):
    with pytest.raises(ConfigurationError, match="^jwks_url is empty$"):
        TokenValidator(ISS, AUD, keys=keys, jwks_url="")


# --- a good token -------------------------------------------------------------------------


def test_a_good_token_verifies(minter):
    token = minter.token(scope="orders:read orders:write", org="acme", act={"sub": "agent:support-bot"})
    verified = minter.validator().verify(token)
    assert verified.subject == "alice"
    assert verified.client_id == "web"
    assert verified.audience == AUD
    assert verified.issuer == ISS
    assert verified.session_id == "s-1"
    assert verified.scopes == ("orders:read", "orders:write")
    assert verified.org == "acme"
    assert verified.agent == "agent:support-bot"
    assert verified.perms.allows("order.own.read")
    assert verified.dev is False
    with pytest.raises(TypeError):
        verified.claims["sub"] = "mallory"  # read-only


def test_async_verify(minter):
    async def go():
        return await minter.validator().averify(minter.token())

    assert anyio.run(go).subject == "alice"


def test_an_audience_list_matches_one_of_ours(minter):
    token = minter.token(aud=["https://api.example.com", AUD])
    assert minter.validator().verify(token).audience == AUD


def test_minted_claims_round_trip(minter):
    now = int(time.time())
    claims = AccessTokenClaims(
        iss=ISS, sub="alice", aud=AUD, iat=now, exp=now + 300, jti="j", client_id="support-bot", sid="s",
        perms=["order.own.read"], org="acme", act={"sub": "agent:support-bot"},
        authorization_details=(AuthorizationDetail("order", "4417", ("cancel",)),),
    )
    token = sign_jwt({"typ": "at+jwt"}, claims.to_payload(), ring=minter.ring, now=now)
    verified = minter.validator().verify(token)
    assert verified.authorization_details == (AuthorizationDetail("order", "4417", ("cancel",)),)
    assert verified.claims["nbf"] == now


# --- the header ----------------------------------------------------------------------------


def test_alg_none_is_refused(minter):
    token = minter.raw({"alg": "none", "typ": "at+jwt", "kid": "x"}, minter.claims(), b"")
    refused(minter, token, "algorithm not allowed")


def test_algorithm_confusion_is_refused(minter):
    """HS256 signed with the public key as the secret: the classic confusion."""
    kid = minter.ring.signer(int(time.time())).kid
    jwk = json.dumps(minter.ring.jwks(int(time.time()))["keys"][0]).encode()
    header = {"alg": "HS256", "typ": "at+jwt", "kid": kid}
    unsigned = minter.raw(header, minter.claims()).rsplit(".", 1)[0]
    signature = hmac.new(jwk, unsigned.encode(), hashlib.sha256).digest()
    refused(minter, unsigned + "." + b64url(signature), "algorithm not allowed")


@pytest.mark.parametrize("alg", ["RS256", "ES384", "PS256", "EdDSA", "es256"])
def test_other_algorithms_are_refused(minter, alg):
    token = minter.raw({"alg": alg, "typ": "at+jwt", "kid": "x"}, minter.claims())
    refused(minter, token, "algorithm not allowed")


@pytest.mark.parametrize("typ", [None, "JWT", "jwt", "id_token", "at+jwt "])
def test_typ_must_be_at_jwt(minter, typ):
    header = {} if typ is None else {"typ": typ}
    token = minter.token(header=header)
    if typ is None:  # sign_jwt sets typ only when asked; build one without
        token = minter.raw({"alg": "ES256", "kid": "x"}, minter.claims())
    refused(minter, token, "not an access token (typ)")


def test_typ_media_type_form_is_accepted(minter):
    token = minter.token(header={"typ": "application/at+jwt"})
    assert minter.validator().verify(token)


@pytest.mark.parametrize("extra", [{"crit": ["exp"]}, {"jku": "https://evil.example/jwks"}, {"jwk": {"kty": "EC"}}, {"x5u": "https://evil"}, {"x5c": ["MII"]}])
def test_embedded_keys_and_crit_are_refused(minter, extra):
    refused(minter, minter.token(header=extra), "forbidden header parameter")


def test_a_missing_or_unknown_kid_is_refused(minter):
    refused(minter, minter.raw({"alg": "ES256", "typ": "at+jwt"}, minter.claims()), "no kid")
    refused(minter, minter.raw({"alg": "ES256", "typ": "at+jwt", "kid": "nope"}, minter.claims()), "unknown kid")


def test_a_signature_by_another_key_is_refused(minter):
    """Same kid, different key: a forged token."""
    impostor = generate_es256()
    from gatehouse_issuer.keys import es256_sign

    good = minter.token()
    signing_input = good.rsplit(".", 1)[0]
    forged = signing_input + "." + b64url(es256_sign(impostor, signing_input.encode()))
    refused(minter, forged, "bad signature")


def test_a_tampered_payload_is_refused(minter):
    header, _, signature = minter.token().split(".")
    payload = b64url(json.dumps(minter.claims(sub="mallory")).encode())
    refused(minter, f"{header}.{payload}.{signature}", "bad signature")


@pytest.mark.parametrize("token", ["", "abc", "a.b", "a.b.c.d", "é.é.é", "x" * 20_000])
def test_garbage_is_refused(minter, token):
    with pytest.raises(InvalidToken):
        minter.validator().verify(token)


# --- the standard claims ----------------------------------------------------------------------


def test_expiry_with_leeway(minter):
    now = int(time.time())
    assert minter.validator().verify(minter.token(iat=now - 400, nbf=now - 400, exp=now - 20))
    refused(minter, minter.token(iat=now - 400, nbf=now - 400, exp=now - 31), "expired")


def test_nbf_with_leeway(minter):
    now = int(time.time())
    assert minter.validator().verify(minter.token(nbf=now + 20, exp=now + 300))
    refused(minter, minter.token(nbf=now + 60, exp=now + 300), "not yet valid")


def test_iat_in_the_future_is_refused(minter):
    now = int(time.time())
    refused(minter, minter.token(iat=now + 120, nbf=now, exp=now + 400), "issued in the future")


def test_wrong_issuer_and_audience(minter):
    refused(minter, minter.token(iss="https://evil.example.com"), "wrong issuer")
    refused(minter, minter.token(aud="https://api.example.com"), "wrong audience")
    refused(minter, minter.token(aud=["https://api.example.com"]), "wrong audience")


@pytest.mark.parametrize("claim", ["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "perms", "perms_v"])
def test_every_required_claim_is_required(minter, claim):
    with pytest.raises(InvalidToken, match="missing claim"):
        minter.validator().verify(minter.token(**{claim: ...}))


def test_inconsistent_lifetimes_are_refused(minter):
    now = int(time.time())
    refused(minter, minter.token(iat=now, nbf=now, exp=now), "inconsistent lifetime")


def test_float_times_are_refused(minter):
    """A number with a fraction doesn't parse at all (B31); a string isn't an integer."""
    now = time.time()
    refused(minter, minter.token(exp=now + 300.5), "malformed token")
    refused(minter, minter.token(exp=str(int(now) + 300)), "claim exp must be an integer")
    refused(minter, minter.token(nbf=True), "claim nbf must be an integer")


# --- the format's own claims -------------------------------------------------------------------


def test_unknown_claims_are_refused(minter):
    refused(minter, minter.token(admin=True), "unknown claim")


@pytest.mark.parametrize("claim,value", [("sub", ""), ("sub", 7), ("client_id", None), ("sid", ["s"]), ("jti", "")])
def test_identity_claims_must_be_strings(minter, claim, value):
    with pytest.raises(InvalidToken, match=f"claim {claim}"):
        minter.validator().verify(minter.token(**{claim: value}))


@pytest.mark.parametrize("value", [2, 0, "1", True])
def test_perms_v_must_be_exactly_1(minter, value):
    refused(minter, minter.token(perms_v=value), "unsupported perms_v")
    refused(minter, minter.token(perms_v=1.0), "malformed token")  # no fractions anywhere (B31)


@pytest.mark.parametrize("perms", [["order.own.read", "order.own"], "order.own.read", [1], None])
def test_one_malformed_permission_rejects_the_token(minter, perms):
    refused(minter, minter.token(perms=perms), "malformed permission")


def test_empty_perms_are_valid(minter):
    assert len(minter.validator().verify(minter.token(perms=[])).perms) == 0


@pytest.mark.parametrize("act", [{"sub": "agent:a", "act": {"sub": "agent:b"}}, {"sub": ""}, {"client_id": "x"}, "agent:a", {"sub": 1}])
def test_act_must_be_one_flat_sub(minter, act):
    refused(minter, minter.token(act=act), "malformed act")


@pytest.mark.parametrize("scope", [" a", "a ", "a  b", 3, "", "a\tb", "a\u00a0b", 'a"b'])
def test_malformed_scope(minter, scope):
    refused(minter, minter.token(scope=scope), "malformed scope")


@pytest.mark.parametrize("org", ["", 5])
def test_malformed_org(minter, org):
    refused(minter, minter.token(org=org), "malformed org")


@pytest.mark.parametrize(
    "details",
    [
        [],
        {"type": "order"},
        [{"type": "Order"}],
        [{"type": "order", "locations": ["https://mcp.example.com"]}],
        [{"type": "order", "actions": []}],
        [{"type": "order", "actions": ["cancel", "cancel"]}],
        [{"type": "order", "identifier": ""}],
        [{"type": "order", "identifier": 4417}],
        [{"identifier": "4417"}],
    ],
)
def test_malformed_authorization_details(minter, details):
    refused(minter, minter.token(authorization_details=details), "malformed authorization_details")


def test_authorization_details_patterns():
    (detail,) = parse_authorization_details([{"type": "order", "identifier": "4417", "actions": ["cancel"]}])
    assert detail.patterns() == ["order.*.cancel"]
    (any_action,) = parse_authorization_details([{"type": "order"}])
    assert any_action.patterns() == ["order.*"]


# --- dev mode -----------------------------------------------------------------------------------------


def test_dev_tokens_are_refused_outside_dev_mode(minter):
    token = minter.token(dev=True)
    refused(minter, token, "dev-mode token refused outside dev mode")
    assert minter.validator(dev=True).verify(token).dev is True


@pytest.mark.parametrize("value", [False, "true", 1])
def test_the_dev_claim_is_only_ever_true(minter, value):
    refused(minter, minter.token(dev=value), "malformed dev claim", dev=True)


def test_dev_validators_still_accept_normal_tokens(minter):
    assert minter.validator(dev=True).verify(minter.token()).dev is False


# --- keys ------------------------------------------------------------------------------------------------


def test_a_token_signed_by_a_retired_key_verifies_until_the_key_leaves_the_jwks(minter):
    now = int(time.time())
    old_token = minter.token()
    minter.ring.rotate(now, immediate=True)
    keys = StaticKeys(minter.ring.jwks(now))
    v = TokenValidator(ISS, AUD, keys=keys)
    assert v.verify(old_token)
    assert v.verify(minter.token())  # signed by the new key
    gone = StaticKeys(minter.ring.jwks(now + 330))
    with pytest.raises(InvalidToken, match="unknown kid"):
        TokenValidator(ISS, AUD, keys=gone).verify(old_token)


def test_keys_unavailable_is_its_own_reason(minter):
    from gatehouse_issuer.jwks import JWKSCache

    def down(url, timeout, max_bytes):
        raise OSError("down")

    v = TokenValidator(ISS, AUD, keys=JWKSCache(ISS + "/jwks", fetch=down))
    with pytest.raises(InvalidToken) as info:
        v.verify(minter.token())
    assert info.value.reason == "issuer keys unavailable"


class _Broken(Exception):
    """An error of a key source's own: none of the ones this package defines."""


class _FailingKeys:
    def __init__(self, error):
        self.error = error

    def get(self, kid):
        raise self.error

    async def aget(self, kid):
        raise self.error


def test_a_key_source_failing_with_an_error_of_its_own_is_unknown_kid_chained(minter):
    """As in JavaScript (B75); the cause is kept, for whoever debugs the source."""
    token = minter.token()
    v = TokenValidator(ISS, AUD, keys=_FailingKeys(_Broken("fell over")))
    for verify in (v.verify, lambda t: anyio.run(v.averify, t)):
        with pytest.raises(InvalidToken) as info:
            verify(token)
        assert info.value.reason == "unknown kid"
        assert isinstance(info.value.__cause__, _Broken)


def test_a_key_sources_own_errors_keep_their_reasons_unchained(minter):
    from gatehouse_issuer.jwks import KeyUnavailable, UnknownKey

    for error, reason in ((UnknownKey("x"), "unknown kid"), (KeyUnavailable("x"), "issuer keys unavailable")):
        with pytest.raises(InvalidToken) as info:
            TokenValidator(ISS, AUD, keys=_FailingKeys(error)).verify(minter.token())
        assert info.value.reason == reason and info.value.__cause__ is None


@pytest.mark.parametrize("error", [KeyboardInterrupt(), asyncio.CancelledError()])
def test_an_interrupt_or_cancellation_in_a_key_source_is_never_turned_into_a_refusal(minter, error):
    with pytest.raises(type(error)):
        TokenValidator(ISS, AUD, keys=_FailingKeys(error)).verify(minter.token())


def test_a_jwks_fetcher_failing_with_an_error_of_its_own_is_keys_unavailable(minter):
    """The cache treats any failed fetch as an outage, as the JavaScript one does."""
    from gatehouse_issuer.jwks import JWKSCache

    def broken(url, timeout, max_bytes):
        raise _Broken("fell over")

    with pytest.raises(InvalidToken) as info:
        TokenValidator(ISS, AUD, keys=JWKSCache(ISS + "/jwks", fetch=broken)).verify(minter.token())
    assert info.value.reason == "issuer keys unavailable"


def test_the_thumbprint_is_the_kid(minter):
    record = minter.ring.signer(int(time.time()))
    assert record.kid == jwk_thumbprint(public_jwk(minter.ring.backend._private[record.kid]))


class _OneKey:
    """A key source of the deployer's own, handing out whatever key it holds."""

    def __init__(self, key):
        self.key = key

    def get(self, kid):
        return self.key

    async def aget(self, kid):
        return self.key


def test_a_key_source_handing_out_another_curve_or_type_is_a_bad_signature(minter):
    """The JWKS parser never lets these through; a key source of the
    deployer's own might, and ES256 is P-256 only (RFC 7518 §3.4)."""
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    token = minter.token()
    for key in (ec.generate_private_key(ec.SECP384R1()).public_key(),
                rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key(),
                b"secret"):
        with pytest.raises(InvalidToken) as info:
            TokenValidator(ISS, AUD, keys=_OneKey(key)).verify(token)
        assert info.value.reason == "bad signature"
    right = minter.ring.backend._private[minter.ring.signer(int(time.time())).kid].public_key()
    assert TokenValidator(ISS, AUD, keys=_OneKey(right)).verify(token).subject == "alice"
