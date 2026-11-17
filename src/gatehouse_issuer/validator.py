"""Validate gatehouse-issuer access tokens, offline, from the public JWKS.

``TokenValidator`` checks, in order, and fails closed on each:

1. the token's size and shape;
2. the header: ``alg`` is exactly ES256 (no ``none``, no HMAC, no
   algorithm confusion), ``typ`` is ``at+jwt``, there's a ``kid``, and
   there's no ``crit`` or embedded key (``jwk``, ``jku``, ``x5u``, ``x5c``);
3. the signature, with the key the JWKS publishes under that ``kid``;
4. ``iss``, ``aud``, ``exp``, ``nbf`` and ``iat``, with leeway for clock skew;
5. the claim set: no claim outside the format, every required claim
   present with the right type, ``perms_v`` 1, every permission parsing;
6. ``dev``: a token a ``--dev`` issuer minted is refused unless this
   validator is in dev mode too.

A validator with no audience refuses to start: a token valid everywhere
is exactly what the audience is there to prevent.
"""

from __future__ import annotations

import base64
import binascii
import json
import time
import urllib.parse
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

import jwt
from jwt import exceptions as jwt_errors

from .claims import (
    ACCESS_TOKEN_TYP,
    KNOWN_CLAIMS,
    REQUIRED_CLAIMS,
    AuthorizationDetail,
    parse_authorization_details,
)
from .jwks import JWKSCache, KeySource, KeyUnavailable, UnknownKey, _is_loopback
from .permissions import PERMS_VERSION, MalformedPermission, PermissionSet

__all__ = ["ConfigurationError", "InvalidToken", "TokenValidator", "VerifiedToken"]

ALGORITHM = "ES256"
_FORBIDDEN_HEADERS = frozenset({"crit", "jwk", "jku", "x5u", "x5c"})
_MAX_LEEWAY = 300


class ConfigurationError(ValueError):
    """The validator was set up in a way that can't be safe; it won't start."""


class InvalidToken(Exception):
    """The token was refused. ``reason`` is specific and safe to log: it
    never contains the token or a claim value an attacker chose."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedToken:
    """A token that passed every check."""

    claims: Mapping[str, Any]
    issuer: str
    subject: str
    client_id: str
    audience: str
    """The configured audience the token matched."""
    session_id: str
    token_id: str
    expires_at: int
    scopes: tuple[str, ...]
    org: str | None
    act: Mapping[str, str] | None
    authorization_details: tuple[AuthorizationDetail, ...] | None
    perms: PermissionSet
    dev: bool

    @property
    def agent(self) -> str | None:
        """``act.sub`` when an agent is acting for the subject, else ``None``."""
        return None if self.act is None else self.act["sub"]


def _check_issuer(issuer: Any, *, dev: bool) -> str:
    if not isinstance(issuer, str) or not issuer:
        raise ConfigurationError("an issuer URL is required")
    parts = urllib.parse.urlsplit(issuer)
    if parts.scheme == "https" and parts.hostname:
        return issuer
    if parts.scheme == "http" and parts.hostname and (dev or _is_loopback(parts.hostname)):
        return issuer
    raise ConfigurationError(f"the issuer must be an https URL (http only to localhost, or in dev mode), not {issuer!r}")


def _check_audiences(audience: Any) -> tuple[str, ...]:
    values = (audience,) if isinstance(audience, str) else tuple(audience or ())
    if not values or not all(isinstance(a, str) and a.strip() for a in values):
        raise ConfigurationError(
            "a validator needs the audience it accepts tokens for (its own resource URL). "
            "Without one, a token minted for any service would be accepted here."
        )
    return values


class TokenValidator:
    """Validates access tokens for one service (one audience, or a few)."""

    def __init__(
        self,
        issuer: str,
        audience: str | Sequence[str],
        *,
        keys: KeySource | None = None,
        jwks_url: str | None = None,
        leeway: int = 30,
        dev: bool = False,
        max_token_bytes: int = 16 * 1024,
        clock: Callable[[], float] = time.time,
        introspect: Any = None,
    ) -> None:
        """``introspect``: an :class:`~gatehouse_issuer.Introspector` for
        strict mode, where the issuer also confirms each token is still live
        (RFC 7662, decision B22). Off by default: validation stays offline."""
        self.issuer = _check_issuer(issuer, dev=dev)
        self.introspect = introspect
        self.audiences = _check_audiences(audience)
        if not isinstance(leeway, int) or not 0 <= leeway <= _MAX_LEEWAY:
            raise ConfigurationError(f"leeway must be whole seconds between 0 and {_MAX_LEEWAY}")
        self.leeway = leeway
        self.dev = bool(dev)
        self.max_token_bytes = max_token_bytes
        self._clock = clock
        if keys is None:
            keys = JWKSCache(jwks_url or self.issuer.rstrip("/") + "/.well-known/jwks.json", allowed_algs=(ALGORITHM,))
        self.keys = keys

    # --- public --------------------------------------------------------------------

    def verify(self, token: str) -> VerifiedToken:
        header = self._check_shape_and_header(token)
        try:
            key = self.keys.get(header["kid"])
        except UnknownKey:
            raise InvalidToken("unknown kid") from None
        except KeyUnavailable:
            raise InvalidToken("issuer keys unavailable") from None
        verified = self._check_claims(token, key)
        self._strict(token, verified)
        return verified

    def _strict(self, token: str, verified: VerifiedToken) -> None:
        if self.introspect is None:
            return
        from .introspection import NotActive

        try:
            self.introspect.check(token, verified.token_id)
        except NotActive as exc:
            raise InvalidToken(exc.reason) from None

    async def averify(self, token: str) -> VerifiedToken:
        header = self._check_shape_and_header(token)
        try:
            key = await self.keys.aget(header["kid"])
        except UnknownKey:
            raise InvalidToken("unknown kid") from None
        except KeyUnavailable:
            raise InvalidToken("issuer keys unavailable") from None
        verified = self._check_claims(token, key)
        if self.introspect is not None:
            from .jwks import _to_thread

            await _to_thread(self._strict, token, verified)
        return verified

    # --- checks --------------------------------------------------------------------

    def _check_shape_and_header(self, token: Any) -> dict[str, Any]:
        if not isinstance(token, str) or not token:
            raise InvalidToken("not a token")
        if len(token) > self.max_token_bytes:
            raise InvalidToken("token too large")
        if not token.isascii() or token.count(".") != 2:
            raise InvalidToken("malformed token")
        header = _decode_header(token.split(".", 1)[0])
        if header.get("alg") != ALGORITHM:
            raise InvalidToken("algorithm not allowed")
        typ = header.get("typ")
        if not isinstance(typ, str) or typ.lower() not in (ACCESS_TOKEN_TYP, "application/" + ACCESS_TOKEN_TYP):
            raise InvalidToken("not an access token (typ)")
        if _FORBIDDEN_HEADERS & set(header):
            raise InvalidToken("forbidden header parameter")
        if not isinstance(header.get("kid"), str) or not header["kid"]:
            raise InvalidToken("no kid")
        return header

    def _check_claims(self, token: str, key: Any) -> VerifiedToken:
        now = int(self._clock())
        try:
            claims = jwt.decode(
                token,
                key,
                algorithms=[ALGORITHM],
                audience=list(self.audiences),
                issuer=self.issuer,
                leeway=self.leeway,
                # iat is checked below, so a token from the future gets its own reason.
                options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub", "jti"], "verify_iat": False},
            )
        except jwt_errors.InvalidSubjectError:
            raise InvalidToken("claim sub must be a non-empty string") from None
        except jwt_errors.InvalidJTIError:
            raise InvalidToken("claim jti must be a non-empty string") from None
        except jwt_errors.ExpiredSignatureError:
            raise InvalidToken("expired") from None
        except jwt_errors.ImmatureSignatureError:
            raise InvalidToken("not yet valid") from None
        except jwt_errors.InvalidAudienceError:
            raise InvalidToken("wrong audience") from None
        except jwt_errors.InvalidIssuerError:
            raise InvalidToken("wrong issuer") from None
        except jwt_errors.MissingRequiredClaimError as exc:
            raise InvalidToken(f"missing claim {exc.claim}") from None
        except jwt_errors.InvalidSignatureError:
            raise InvalidToken("bad signature") from None
        except jwt_errors.PyJWTError:
            raise InvalidToken("malformed token") from None

        unknown = set(claims) - KNOWN_CLAIMS
        if unknown:
            raise InvalidToken("unknown claim")
        for name in REQUIRED_CLAIMS:
            if name not in claims:
                raise InvalidToken(f"missing claim {name}")

        for name in ("exp", "iat", "nbf"):
            if type(claims[name]) is not int:
                raise InvalidToken(f"claim {name} must be an integer")
        # PyJWT checks exp and nbf; iat in the future is checked here, and a
        # token that expires before it was issued is malformed.
        if claims["iat"] > now + self.leeway:
            raise InvalidToken("issued in the future")
        if claims["exp"] <= claims["iat"] or claims["nbf"] > claims["exp"]:
            raise InvalidToken("inconsistent lifetime")

        for name in ("sub", "jti", "client_id", "sid"):
            if not isinstance(claims[name], str) or not claims[name]:
                raise InvalidToken(f"claim {name} must be a non-empty string")

        if type(claims["perms_v"]) is not int or claims["perms_v"] != PERMS_VERSION:
            raise InvalidToken("unsupported perms_v")
        try:
            perms = PermissionSet.from_claim(claims["perms"])
        except MalformedPermission:
            raise InvalidToken("malformed permission") from None

        scope = claims.get("scope")
        if scope is not None and (not isinstance(scope, str) or scope != scope.strip() or "  " in scope):
            raise InvalidToken("malformed scope")
        org = claims.get("org")
        if org is not None and (not isinstance(org, str) or not org):
            raise InvalidToken("malformed org")
        act = claims.get("act")
        if act is not None:
            if not isinstance(act, dict) or set(act) != {"sub"} or not isinstance(act["sub"], str) or not act["sub"]:
                # Only {"sub": ...}: a nested act (a delegation chain) is refused.
                raise InvalidToken("malformed act")
        details = None
        if "authorization_details" in claims:
            try:
                details = parse_authorization_details(claims["authorization_details"])
            except ValueError:
                raise InvalidToken("malformed authorization_details") from None
        if "dev" in claims:
            if claims["dev"] is not True:
                raise InvalidToken("malformed dev claim")
            if not self.dev:
                raise InvalidToken("dev-mode token refused outside dev mode")

        aud = claims["aud"]
        token_audiences = [aud] if isinstance(aud, str) else list(aud)
        matched = next(a for a in self.audiences if a in token_audiences)
        frozen = _freeze(claims)
        return VerifiedToken(
            claims=frozen,
            issuer=claims["iss"],
            subject=claims["sub"],
            client_id=claims["client_id"],
            audience=matched,
            session_id=claims["sid"],
            token_id=claims["jti"],
            expires_at=claims["exp"],
            scopes=tuple(scope.split()) if scope else (),
            org=org,
            act=frozen.get("act"),
            authorization_details=details,
            perms=perms,
            dev="dev" in claims,
        )


def _decode_header(segment: str) -> dict[str, Any]:
    """The JOSE header, parsed here rather than by the JWT library, so every
    refusal (``crit`` included) gets its own reason."""
    try:
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        header = json.loads(raw)
    except (ValueError, binascii.Error):
        raise InvalidToken("malformed header") from None
    if not isinstance(header, dict):
        raise InvalidToken("malformed header")
    return header


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value
