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
development), redirects are refused, and the response size is capped.
Standard library only: no HTTP client dependency.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

from jwt import PyJWK
from jwt.exceptions import InvalidKeyError, PyJWKError

from ._jose import Malformed, b64url_decode
from ._jose import loads as strict_loads

__all__ = [
    "JWKSCache",
    "KeySource",
    "KeyUnavailable",
    "StaticKeys",
    "UnknownKey",
    "check_fetch_url",
    "parse_jwks",
]

Fetcher = Callable[[str, float, int], bytes]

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


def check_positive(name: str, value: Any, *, zero: bool = False) -> None:
    """A finite, positive number (or zero, with ``zero``): NaN or infinity
    would switch a staleness or size check off."""
    import math

    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0 \
            or (value == 0 and not zero):
        raise ValueError(f"{name} must be a finite{'' if zero else ', positive'} number")


def check_fetch_url(url: str) -> str:
    """HTTPS, or HTTP to a loopback host for development. Anything else raises."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and parts.hostname and _is_loopback(parts.hostname):
        return url
    raise ValueError(f"key URLs must be https (or http to localhost), not {url!r}")


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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
        alg = entry.get("alg")
        candidates = [alg] if alg is not None else list(allowed)
        chosen = None
        for candidate in candidates:
            if candidate not in allowed or candidate not in _ALG_KTY:
                continue
            kty, crv = _ALG_KTY[candidate]
            if entry.get("kty") == kty and (crv is None or entry.get("crv") == crv):
                chosen = candidate
                break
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _fetch(url: str, timeout: float, max_bytes: int) -> bytes:
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "gatehouse-issuer"})
    with _OPENER.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise OSError(f"JWKS fetch returned {response.status}")
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise OSError("JWKS response too large")
    return body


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
        fetch: Fetcher | None = None,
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
        self._fetch = fetch or _fetch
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
            if not fresh and may_try:
                self._refresh(now)
            elif fresh and kid is not None and kid not in self._keys and may_try:
                self._refresh(now)
            if self._fetched_at is None or now - self._fetched_at >= self._max_stale:
                raise KeyUnavailable("the issuer's keys couldn't be fetched")
            return _pick(self._keys, kid)

    async def aget(self, kid: str | None) -> PyJWK:
        return await _to_thread(self.get, kid)


async def _to_thread(fn: Callable[..., Any], *args: Any) -> Any:
    try:
        import anyio.to_thread
    except ImportError:  # pragma: no cover - anyio comes with every ASGI stack we target
        import asyncio

        return await asyncio.to_thread(fn, *args)
    return await anyio.to_thread.run_sync(fn, *args)
