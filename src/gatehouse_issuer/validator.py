"""Validate gatehouse-issuer access tokens, offline, from the public JWKS.

``TokenValidator`` makes the checks ``spec/tokens.md`` lists, in its order,
and fails closed on each. In short:

1. the token's shape and size;
2. the header: ``alg`` is exactly ES256 (no ``none``, no HMAC, no
   algorithm confusion), ``typ`` is ``at+jwt``, there's a ``kid``, and
   there's no ``crit`` or embedded key (``jwk``, ``jku``, ``x5u``, ``x5c``);
3. the signature, with the key the JWKS publishes under that ``kid``;
4. the claim set: no claim outside the format, every required claim
   present with the right type;
5. ``iss``, ``aud``, ``exp``, ``nbf`` and ``iat``, with leeway for clock skew;
6. ``perms_v`` 1, every permission parsing, and the optional claims;
7. ``dev``: a token a ``--dev`` issuer minted is refused unless this
   validator is in dev mode too.

Everything is parsed strictly (:mod:`gatehouse_issuer._jose`), so this
validator and the JavaScript one agree on every token; both pass
``spec/token-vectors.json``, reasons included.

A validator with no audience refuses to start: a token valid everywhere
is exactly what the audience is there to prevent.
"""

from __future__ import annotations

import re
import time
import urllib.parse
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Mapping, Sequence

from ._jose import Malformed, ascii_lower, b64url_decode, es256_ok, loads_object
from .claims import (
    ACCESS_TOKEN_TYP,
    KNOWN_CLAIMS,
    REQUIRED_CLAIMS,
    AuthorizationDetail,
    parse_authorization_details,
)
from .jwks import JWKSCache, KeySource, KeyUnavailable, UnknownKey, _is_loopback
from .permissions import PERMS_VERSION, MalformedPermission, PermissionSet
from .permsets import PermissionSetCache, PermissionSetSource, PermsRef, SetsUnavailable, parse_perms_ref, resolve

__all__ = ["ConfigurationError", "InvalidToken", "TokenValidator", "VerifiedToken"]

ALGORITHM = "ES256"
_FORBIDDEN_HEADERS = ("crit", "jwk", "jku", "x5u", "x5c")
_TYPS = (ACCESS_TOKEN_TYP, "application/" + ACCESS_TOKEN_TYP)
_MAX_LEEWAY = 300
_SCOPE_TOKEN = r"[\x21\x23-\x5b\x5d-\x7e]+"  # RFC 6749 §3.3
_SCOPE = re.compile(f"{_SCOPE_TOKEN}(?: {_SCOPE_TOKEN})*")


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
    """What the token allows: its ``perms``, or with ``perms_ref`` the named
    sets ∩ ``perms`` (decision B36)."""
    dev: bool
    perms_ref: PermsRef | None = None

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
        permission_sets: PermissionSetSource | None = None,
        revocations: Any = None,
    ) -> None:
        """``introspect``: an :class:`~gatehouse_issuer.Introspector` for
        strict mode, where the issuer also confirms each token is still live
        (RFC 7662, decision B22). Off by default: validation stays offline.

        ``permission_sets``: where to get the sets a token names in
        ``perms_ref`` (B37). By default they're fetched from the issuer's
        ``/permission-sets/<v>`` the first time a version is seen, checked
        against the version's hash, and kept.

        ``revocations``: a :class:`~gatehouse_issuer.RevocationList` for
        strict mode without a key (B32 to B35): tokens whose session was
        revoked, or whose client was removed, are refused within seconds.
        Off by default. It may be combined with ``introspect``, and is
        checked first."""
        self.issuer = _check_issuer(issuer, dev=dev)
        self.introspect = introspect
        if revocations is not None and getattr(revocations, "issuer", self.issuer).rstrip("/") != self.issuer.rstrip("/"):
            raise ConfigurationError("the revocation list is another issuer's")
        self.revocations = revocations
        self.audiences = _check_audiences(audience)
        if not isinstance(leeway, int) or not 0 <= leeway <= _MAX_LEEWAY:
            raise ConfigurationError(f"leeway must be whole seconds between 0 and {_MAX_LEEWAY}")
        self.leeway = leeway
        self.dev = bool(dev)
        if type(max_token_bytes) is not int or max_token_bytes <= 0:
            raise ConfigurationError("max_token_bytes must be a positive whole number")
        self.max_token_bytes = max_token_bytes
        self._clock = clock
        if keys is None:
            keys = JWKSCache(jwks_url or self.issuer.rstrip("/") + "/.well-known/jwks.json", allowed_algs=(ALGORITHM,), strict=True)
        self.keys = keys
        self._permission_sets = permission_sets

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
        if verified.perms_ref is not None:
            try:
                sets = self.permission_sets.get(verified.perms_ref.v)
            except SetsUnavailable:
                raise InvalidToken("permission sets unavailable") from None
            verified = self._resolved(verified, sets)
        if self.revocations is not None:
            from .revocations import Refused

            try:
                self.revocations.check(verified)
            except Refused as exc:
                raise InvalidToken(exc.reason) from None
        self._strict(token, verified)
        return verified

    @property
    def permission_sets(self) -> PermissionSetSource:
        """Made the first time a token needs it, so a validator that never
        meets ``perms_ref`` never needs an https issuer URL to fetch from."""
        if self._permission_sets is None:
            try:
                self._permission_sets = PermissionSetCache(self.issuer)
            except ValueError:
                raise InvalidToken("permission sets unavailable") from None
        return self._permission_sets

    @staticmethod
    def _resolved(verified: VerifiedToken, sets: Mapping[str, PermissionSet]) -> VerifiedToken:
        import dataclasses

        assert verified.perms_ref is not None
        try:
            perms = resolve(sets, verified.perms_ref, verified.perms)
        except KeyError:
            raise InvalidToken("unknown permission set") from None
        return dataclasses.replace(verified, perms=perms)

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
        if verified.perms_ref is not None:
            try:
                sets = await self.permission_sets.aget(verified.perms_ref.v)
            except SetsUnavailable:
                raise InvalidToken("permission sets unavailable") from None
            verified = self._resolved(verified, sets)
        if self.revocations is not None:
            from .revocations import Refused

            try:
                await self.revocations.acheck(verified)
            except Refused as exc:
                raise InvalidToken(exc.reason) from None
        if self.introspect is not None:
            from .jwks import _to_thread

            await _to_thread(self._strict, token, verified)
        return verified

    # --- checks --------------------------------------------------------------------

    def _check_shape_and_header(self, token: Any) -> dict[str, Any]:
        if not isinstance(token, str) or not token:
            raise InvalidToken("not a token")
        if not token.isascii():
            raise InvalidToken("malformed token")
        if len(token) > self.max_token_bytes:
            raise InvalidToken("token too large")
        if token.count(".") != 2:
            raise InvalidToken("malformed token")
        try:
            header = loads_object(b64url_decode(token.split(".", 1)[0]))
        except Malformed:
            raise InvalidToken("malformed header") from None
        if header.get("alg") != ALGORITHM:
            raise InvalidToken("algorithm not allowed")
        typ = header.get("typ")
        if not isinstance(typ, str) or ascii_lower(typ) not in _TYPS:
            raise InvalidToken("not an access token (typ)")
        if any(name in header for name in _FORBIDDEN_HEADERS):
            raise InvalidToken("forbidden header parameter")
        if not isinstance(header.get("kid"), str) or not header["kid"]:
            raise InvalidToken("no kid")
        return header

    def _check_claims(self, token: str, key: Any) -> VerifiedToken:
        now = int(self._clock())
        signing_input, _, signature_segment = token.rpartition(".")
        try:
            signature = b64url_decode(signature_segment)
        except Malformed:
            raise InvalidToken("bad signature") from None
        if not es256_ok(key, signing_input.encode("ascii"), signature):
            raise InvalidToken("bad signature")
        try:
            claims = loads_object(b64url_decode(signing_input.split(".")[1]))
        except Malformed:
            raise InvalidToken("malformed token") from None

        if any(name not in KNOWN_CLAIMS for name in claims):
            raise InvalidToken("unknown claim")
        for name in REQUIRED_CLAIMS:
            if name not in claims:
                raise InvalidToken(f"missing claim {name}")
        for name in ("exp", "iat", "nbf"):
            if type(claims[name]) is not int:
                raise InvalidToken(f"claim {name} must be an integer")
        for name in ("sub", "jti", "client_id", "sid"):
            if not isinstance(claims[name], str) or not claims[name]:
                raise InvalidToken(f"claim {name} must be a non-empty string")

        if claims["iss"] != self.issuer:
            raise InvalidToken("wrong issuer")
        aud = claims["aud"]
        token_audiences = [aud] if isinstance(aud, str) else aud
        if not isinstance(token_audiences, list) or not all(isinstance(a, str) for a in token_audiences):
            raise InvalidToken("wrong audience")
        matched = next((a for a in self.audiences if a in token_audiences), None)
        if matched is None:
            raise InvalidToken("wrong audience")

        if claims["nbf"] > now + self.leeway:
            raise InvalidToken("not yet valid")
        if claims["exp"] <= now - self.leeway:
            raise InvalidToken("expired")
        if claims["iat"] > now + self.leeway:
            raise InvalidToken("issued in the future")
        if claims["exp"] <= claims["iat"] or claims["nbf"] > claims["exp"]:
            raise InvalidToken("inconsistent lifetime")

        if type(claims["perms_v"]) is not int or claims["perms_v"] != PERMS_VERSION:
            raise InvalidToken("unsupported perms_v")
        try:
            perms = PermissionSet.from_claim(claims["perms"])
        except MalformedPermission:
            raise InvalidToken("malformed permission") from None
        perms_ref = None
        if "perms_ref" in claims:
            try:
                perms_ref = parse_perms_ref(claims["perms_ref"])
            except ValueError:
                raise InvalidToken("malformed perms_ref") from None

        scope = claims.get("scope")
        if scope is not None and (not isinstance(scope, str) or not _SCOPE.fullmatch(scope)):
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
            scopes=tuple(scope.split(" ")) if scope else (),
            org=org,
            act=frozen.get("act"),
            authorization_details=details,
            perms=perms,
            dev="dev" in claims,
            perms_ref=perms_ref,
        )


def _freeze(value: Any) -> Any:
    if isinstance(value, dict):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    return value
