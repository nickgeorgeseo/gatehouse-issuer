"""Public keys for validators: fetch a JWKS, cache it, and keep working when
the issuer can't be reached.

- A fresh cache (younger than ``ttl``) answers without a request.
- An unknown ``kid`` triggers a refetch, at most once per
  ``refetch_interval``, so a flood of tokens with made-up ``kid``s can't
  turn into a flood of requests to the issuer.
- When a refresh fails, the last good keys keep working for up to
  ``max_stale`` seconds after they were fetched. Validation stays offline
  through an issuer outage; logins and refreshes don't.

Keys are fetched over HTTPS only (plain HTTP to localhost is allowed for
development), redirects are refused, and the response size is capped
(:mod:`gatehouse_issuer._http`).
"""

from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.error
from typing import Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

from jwt import PyJWK
from jwt.exceptions import InvalidKeyError, PyJWKError

from ._http import Fetch, check_fetch_url, check_positive, to_thread
from ._http import fetch as fetch_url
from ._jose import Malformed, b64url_decode
from ._jose import loads as strict_loads

__all__ = [
    "JWKS_PATH",
    "JWKSCache",
    "KeySource",
    "KeyUnavailable",
    "StaticKeys",
    "UnknownKey",
    "check_fetch_url",
    "parse_jwks",
]

JWKS_PATH = "/.well-known/jwks.json"

#: What each algorithm needs a JWK to be.
_ALG_KTY = {"ES256": ("EC", "P-256"), "RS256": ("RSA", None), "PS256": ("RSA", None)}


class UnknownKey(LookupError):
    """No published key has this ``kid``."""


class KeyUnavailable(RuntimeError):
    """The keys couldn't be fetched, and the cached ones are too old to trust."""


@runtime_checkable
class KeySource(Protocol):
    def get(self, kid: str | None) -> PyJWK: ...

    async def aget(self, kid: str | None) -> PyJWK: ...


def parse_jwks(document: Any, allowed_algs: Iterable[str]) -> dict[str, PyJWK]:
    """The usable keys in a JWKS, by ``kid``.

    A key without a ``kid``, of a type no allowed algorithm uses, marked
    for something other than signing, or carrying private material is left
    out, and so is an EC key whose ``x`` or ``y`` isn't exactly 32 bytes of
    strict base64url (RFC 7518 §6.2.1). Two keys with the same ``kid`` are
    both left out: which one a token meant would be a guess.
    """
    allowed = tuple(allowed_algs)
    if not isinstance(document, Mapping) or not isinstance(document.get("keys"), list):
        raise ValueError("a JWKS is an object with a keys array")
    found: dict[str, PyJWK] = {}
    duplicates: set[str] = set()
    for entry in document["keys"]:
        if not isinstance(entry, Mapping):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        if "d" in entry or entry.get("use", "sig") != "sig":
            continue
        chosen = _algorithm_for(entry, allowed)
        if chosen is None:
            continue
        if entry.get("kty") == "EC" and not all(_coordinate_ok(entry.get(c)) for c in ("x", "y")):
            continue
        try:
            key = PyJWK(dict(entry), algorithm=chosen)
        except (PyJWKError, InvalidKeyError, ValueError, TypeError):
            # InvalidKeyError: a point that isn't on the curve, for one.
            continue
        if kid in found:
            duplicates.add(kid)
        found[kid] = key
    for kid in duplicates:
        del found[kid]
    return found


def _algorithm_for(entry: Mapping[str, Any], allowed: tuple[str, ...]) -> str | None:
    """The allowed algorithm this key is for: its ``alg``, or with none the
    first allowed one whose key type (and curve) it has."""
    alg = entry.get("alg")
    for candidate in [alg] if alg is not None else allowed:
        if candidate in allowed and candidate in _ALG_KTY:
            kty, crv = _ALG_KTY[candidate]
            if entry.get("kty") == kty and (crv is None or entry.get("crv") == crv):
                return candidate
    return None


#: The prime of P-256's field. A coordinate at or above it names a point only after
#: reduction; WebCrypto refuses such a key, so the Python validator does too.
_P256_PRIME = 2**256 - 2**224 + 2**192 + 2**96 - 1


def _coordinate_ok(value: Any) -> bool:
    try:
        raw = b64url_decode(value)
    except Malformed:
        return False
    return len(raw) == 32 and int.from_bytes(raw, "big") < _P256_PRIME


class StaticKeys:
    """Keys known ahead of time: an inline JWKS in config, or tests."""

    def __init__(self, document: Mapping[str, Any], *, allowed_algs: Iterable[str] = ("ES256",)) -> None:
        self._keys = parse_jwks(document, allowed_algs)

    def get(self, kid: str | None) -> PyJWK:
        return _pick(self._keys, kid)

    async def aget(self, kid: str | None) -> PyJWK:
        return self.get(kid)


def _pick(keys: Mapping[str, PyJWK], kid: str | None) -> PyJWK:
    if kid is None:
        # Only unambiguous: a key set of one.
        if len(keys) == 1:
            return next(iter(keys.values()))
        raise UnknownKey("the token names no kid, and there is more than one key")
    try:
        return keys[kid]
    except KeyError:
        raise UnknownKey(f"no published key has kid {kid[:64]!r}") from None


class JWKSCache:
    """Keys fetched from a JWKS URL. One instance per URL; safe across threads."""

    def __init__(
        self,
        url: str,
        *,
        allowed_algs: Iterable[str] = ("ES256",),
        ttl: float = 300,
        refetch_interval: float = 30,
        max_stale: float = 86_400,
        timeout: float = 5,
        max_bytes: int = 64 * 1024,
        fetch: Fetch | None = None,
        clock: Callable[[], float] = time.time,
        strict: bool = False,
    ) -> None:
        """``strict``: parse the document as strict JSON (decision B31), as
        validators of this issuer's tokens do. Off for other parties' key
        sets, such as an upstream identity provider's."""
        self.url = check_fetch_url(url)
        for name, value, zero in (("ttl", ttl, False), ("refetch_interval", refetch_interval, True),
                                  ("max_stale", max_stale, False), ("timeout", timeout, False),
                                  ("max_bytes", max_bytes, False)):
            check_positive(name, value, zero=zero)
        self._loads = strict_loads if strict else json.loads
        self._allowed = tuple(allowed_algs)
        self._ttl = ttl
        self._refetch_interval = refetch_interval
        self._max_stale = max_stale
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._fetch = fetch or fetch_url
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None

    def _refresh(self, now: float) -> None:
        """Fetch once, under the lock. A failure keeps the old keys."""
        self._last_attempt = now
        try:
            document = self._loads(self._fetch(self.url, self._timeout, self._max_bytes))
            keys = parse_jwks(document, self._allowed)
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
            return
        self._keys, self._fetched_at = keys, now

    def get(self, kid: str | None) -> PyJWK:
        with self._lock:
            now = self._clock()
            fresh = self._fetched_at is not None and now - self._fetched_at < self._ttl
            may_try = self._last_attempt is None or now - self._last_attempt >= self._refetch_interval
            if may_try and (not fresh or (kid is not None and kid not in self._keys)):
                self._refresh(now)
            if self._fetched_at is None or now - self._fetched_at >= self._max_stale:
                raise KeyUnavailable("the issuer's keys couldn't be fetched")
            return _pick(self._keys, kid)

    async def aget(self, kid: str | None) -> PyJWK:
        return await to_thread(self.get, kid)
