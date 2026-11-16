"""Client authentication with ``private_key_jwt`` (RFC 7523, decision B6).

A confidential client (a service, or an agent) proves who it is with a
short JWT it signs with its own private key:

=========== ===========================================================
``iss``     its client ID
``sub``     its client ID again
``aud``     the issuer's token endpoint (or the issuer URL)
``exp``     at most five minutes ahead
``jti``     unique; each assertion is accepted once
=========== ===========================================================

The issuer holds only the public key, so nothing it stores can be used to
impersonate the client. Services send the JWT as ``client_assertion``
(``client_credentials``); agents send it as the ``actor_token`` of a token
exchange.

:class:`ClientAuthenticator` is the protocol, so phase 2 can add methods
(``client_secret_basic`` for clients that can't hold a key, mTLS) next to
this one.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable

import jwt
from jwt import exceptions as jwt_errors

from ..jwks import KeySource, KeyUnavailable, UnknownKey
from .membership import CLIENT_ASSERTION_ALGS
from .sessions import SessionStore

__all__ = ["ASSERTION_TYPE", "AssertionRejected", "ClientAuthenticator", "PrivateKeyJwtAuthenticator", "VerifiedAssertion"]

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
MAX_ASSERTION_SECONDS = 300


class AssertionRejected(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedAssertion:
    client_id: str
    jti: str
    expires_at: int


@runtime_checkable
class ClientAuthenticator(Protocol):
    def claimed_client(self, assertion: str) -> str: ...

    async def verify(self, assertion: str, *, client_id: str, keys: KeySource) -> VerifiedAssertion: ...


def _segment(token: str, index: int) -> dict[str, Any]:
    try:
        part = token.split(".")[index]
        value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, binascii.Error, IndexError):
        raise AssertionRejected("malformed client assertion") from None
    if not isinstance(value, dict):
        raise AssertionRejected("malformed client assertion")
    return value


class PrivateKeyJwtAuthenticator:
    def __init__(
        self,
        *,
        issuer: str,
        token_endpoint: str,
        sessions: SessionStore,
        leeway: int = 30,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._audiences = [token_endpoint, issuer]
        self._sessions = sessions
        self._leeway = leeway
        self._clock = clock

    def claimed_client(self, assertion: str) -> str:
        """The client ID an assertion claims, read before anything is
        verified, only to find which key to verify it with."""
        if not isinstance(assertion, str) or len(assertion) > 8192 or assertion.count(".") != 2:
            raise AssertionRejected("malformed client assertion")
        iss = _segment(assertion, 1).get("iss")
        if not isinstance(iss, str) or not iss:
            raise AssertionRejected("client assertion names no issuer")
        return iss

    async def verify(self, assertion: str, *, client_id: str, keys: KeySource) -> VerifiedAssertion:
        header = _segment(assertion, 0)
        alg = header.get("alg")
        if alg not in CLIENT_ASSERTION_ALGS:
            raise AssertionRejected("client assertion algorithm not allowed")
        if {"crit", "jwk", "jku", "x5u", "x5c"} & set(header):
            raise AssertionRejected("client assertion has a forbidden header parameter")
        try:
            key = await keys.aget(header.get("kid"))
        except UnknownKey:
            raise AssertionRejected("client assertion signed by an unknown key") from None
        except KeyUnavailable:
            raise AssertionRejected("client keys unavailable") from None
        now = int(self._clock())
        try:
            claims = jwt.decode(
                assertion,
                key,
                algorithms=[alg],
                audience=self._audiences,
                issuer=client_id,
                leeway=self._leeway,
                options={"require": ["iss", "sub", "aud", "exp", "jti"], "verify_iat": False},
            )
        except jwt_errors.ExpiredSignatureError:
            raise AssertionRejected("client assertion expired") from None
        except jwt_errors.ImmatureSignatureError:
            raise AssertionRejected("client assertion not yet valid") from None
        except jwt_errors.InvalidAudienceError:
            raise AssertionRejected("client assertion is for another audience (use the token endpoint)") from None
        except jwt_errors.InvalidSignatureError:
            raise AssertionRejected("client assertion signature invalid") from None
        except jwt_errors.MissingRequiredClaimError as exc:
            raise AssertionRejected(f"client assertion has no {exc.claim}") from None
        except jwt_errors.PyJWTError:
            raise AssertionRejected("malformed client assertion") from None
        if claims.get("sub") != client_id:
            raise AssertionRejected("client assertion sub must be the client ID")
        exp = claims["exp"]
        if not isinstance(exp, int) or exp - now > MAX_ASSERTION_SECONDS + self._leeway:
            raise AssertionRejected(f"client assertion lives longer than {MAX_ASSERTION_SECONDS} seconds")
        iat = claims.get("iat")
        if iat is not None and (not isinstance(iat, (int, float)) or iat > now + self._leeway):
            raise AssertionRejected("client assertion issued in the future")
        jti = claims["jti"]
        if not isinstance(jti, str) or not jti or len(jti) > 256:
            raise AssertionRejected("client assertion jti must be a non-empty string")
        if not self._sessions.spend_assertion(client_id, jti, expires_at=exp, now=now):
            raise AssertionRejected("client assertion replayed")
        return VerifiedAssertion(client_id=client_id, jti=jti, expires_at=exp)
