"""Strict mode by revocation list (decisions B32 to B35).

Offline validation can't see a revoked session until the token expires (at
most five minutes). A validator that can't wait passes a
:class:`RevocationList`, which polls the issuer's signed list of what was
revoked recently and refuses any token on it::

    from gatehouse_issuer import RevocationList, TokenValidator

    validator = TokenValidator("https://auth.example.com", "https://mcp.example.com",
                               revocations=RevocationList("https://auth.example.com"))

Unlike introspection, the validator holds no key: the list is public and
signed with the issuer's own key, checked against the JWKS. It names:

- every session revoked within the longest token lifetime plus leeway
  (``/revoke``, the CLI, the admin API, reuse detection, a removed member);
- every client and agent removed from the config in that time, with when,
  so a token issued to one before then is refused.

It fails closed: once the newest good list is older than ``max_stale``
seconds (30 by default, 60 at most), every token is refused until the
issuer answers again. ``spec/tokens.md`` section 4.6 is the format.
"""

from __future__ import annotations

import functools
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Mapping

from ._http import Fetch, check_fetch_url, check_positive, issuer_url, to_thread
from ._http import fetch as fetch_list
from ._jose import ES256, FORBIDDEN_HEADERS, Malformed, b64url_decode, es256_ok, loads_object
from .claims import MAX_LEEWAY
from .jwks import JWKS_PATH, JWKSCache, KeySource, KeyUnavailable, UnknownKey

if TYPE_CHECKING:
    from .validator import VerifiedToken

__all__ = ["REVOCATIONS_PATH", "REVOCATIONS_TYP", "Refused", "RevocationList", "Revocations", "parse_revocation_list"]

REVOCATIONS_PATH = "/revocations"
REVOCATIONS_TYP = "revocations+jwt"
_MAX_LIST = 2 * 1024 * 1024
_MAX_STALE = 60


class Refused(Exception):
    """A token the list refuses, or a list too stale to trust. ``reason``
    is one of spec/tokens.md section 4.2's."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Revocations:
    """One list that checked out."""

    issued_at: int
    since: int
    """Everything revoked at or after this is listed; a token issued before it is refused."""
    sids: frozenset[str]
    clients: Mapping[str, int]
    """Client or agent ID → when it was removed."""


def parse_revocation_list(text: str, *, issuer: str, keys: KeySource, now: int, leeway: int = 30) -> Revocations:
    """Check a list as spec/tokens.md section 4.6 says. Anything that
    doesn't check out raises ``ValueError``: the caller treats it as a list
    it never got."""
    if not isinstance(text, str) or not text.isascii() or text.count(".") != 2:
        raise ValueError("not a compact JWS")
    head, body, sig = text.split(".")
    try:
        header = loads_object(b64url_decode(head))
        signature = b64url_decode(sig)
        payload_bytes = b64url_decode(body)
    except Malformed:
        raise ValueError("not strict base64url or JSON") from None
    if header.get("alg") != ES256 or header.get("typ") != REVOCATIONS_TYP:
        raise ValueError("not a revocation list")
    if any(name in header for name in FORBIDDEN_HEADERS):
        raise ValueError("forbidden header parameter")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise ValueError("no kid")
    try:
        key = keys.get(kid)
    except (UnknownKey, KeyUnavailable):
        raise ValueError("unknown kid") from None
    except Exception as exc:  # a key source of the deployer's own, failing: no key either (as in JavaScript)
        raise ValueError("unknown kid") from exc
    if not es256_ok(key, f"{head}.{body}".encode("ascii"), signature):
        raise ValueError("bad signature")
    try:
        claims = loads_object(payload_bytes)
    except Malformed:
        raise ValueError("not strict JSON") from None
    if set(claims) != {"iss", "iat", "since", "sids", "clients"} or claims["iss"] != issuer:
        raise ValueError("not this issuer's list")
    iat, since, sids, clients = claims["iat"], claims["since"], claims["sids"], claims["clients"]
    if type(iat) is not int or iat > now + leeway:
        raise ValueError("issued in the future")
    if type(since) is not int or since > iat:
        raise ValueError("since is when the list begins, no later than iat")
    if not isinstance(sids, list) or not all(isinstance(s, str) and s for s in sids) or len(set(sids)) != len(sids):
        raise ValueError("sids is an array of distinct session IDs")
    if not isinstance(clients, dict) or not all(isinstance(c, str) and c and type(at) is int
                                                 for c, at in clients.items()):
        raise ValueError("clients maps IDs to when they were removed")
    return Revocations(iat, since, frozenset(sids), dict(clients))


class RevocationList:
    """The issuer's revocation list, polled. One instance per issuer; it can
    be shared by every validator of that issuer. Safe across threads.

    A list is fetched when the one in hand is older than ``poll_seconds``
    (lazily, during a check, like the JWKS cache), by one thread at a time
    while the one in hand is still fresh enough to use."""

    def __init__(
        self,
        issuer: str,
        *,
        keys: KeySource | None = None,
        url: str | None = None,
        max_stale: float = 30,
        poll_seconds: float = 5,
        leeway: int = 30,
        timeout: float = 5,
        max_bytes: int = _MAX_LIST,
        fetch: Fetch | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """``keys``: what the list's signature is checked with. Left out, a
        :class:`~gatehouse_issuer.TokenValidator` given this list lends it
        its own keys, so the two share one JWKS cache; a list that never
        meets a validator fetches the issuer's JWKS itself."""
        if not 0 < max_stale <= _MAX_STALE:
            raise ValueError(f"max_stale must be more than 0 and at most {_MAX_STALE} seconds: a list older than that "
                             "defeats strict mode")
        if not 0 < poll_seconds < max_stale:
            raise ValueError("poll_seconds must be more than 0 and less than max_stale")
        if type(leeway) is not int or not 0 <= leeway <= MAX_LEEWAY:
            raise ValueError(f"leeway must be whole seconds between 0 and {MAX_LEEWAY}")
        check_positive("timeout", timeout)
        check_positive("max_bytes", max_bytes)
        if url == "":
            # Left out (None) means the issuer's own /revocations; an empty string is a mistake, not that.
            raise ValueError("url is empty")
        self.issuer = issuer
        self.url = check_fetch_url(issuer_url(issuer, REVOCATIONS_PATH) if url is None else url)
        self._keys: KeySource | None = keys
        self._max_stale = max_stale
        self._poll = poll_seconds
        self._leeway = leeway
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._fetch = fetch or functools.partial(fetch_list, accept="application/jwt")
        self._clock = clock
        self._cond = threading.Condition()
        self._current: Revocations | None = None
        self._last_attempt: float | None = None
        self._fetching = False

    @property
    def keys(self) -> KeySource:
        if self._keys is None:
            self._keys = JWKSCache(issuer_url(self.issuer, JWKS_PATH), strict=True)
        return self._keys

    def lend_keys(self, keys: KeySource) -> None:
        """Check the list with ``keys`` (a validator's), unless it already has its own."""
        if self._keys is None:
            self._keys = keys

    def _usable(self, now: float) -> bool:
        return self._current is not None and now - self._current.issued_at <= self._max_stale

    def _refresh(self) -> Exception | None:
        """Fetch and check one list. A list that doesn't check out, or a
        fetch that fails in any way (a fetcher of the deployer's own
        included), is one never received: returned, not raised, so the
        refusal it leads to can name it as its cause."""
        now = self._clock()
        try:
            text = self._fetch(self.url, self._timeout, self._max_bytes).decode("ascii")
            fetched = parse_revocation_list(text.strip(" \t\r\n"), issuer=self.issuer, keys=self.keys, now=int(now),
                                            leeway=self._leeway)
        except Exception as exc:  # not BaseException: an interrupt or a cancellation still gets through
            return exc
        with self._cond:
            if self._current is None or fetched.issued_at >= self._current.issued_at:
                self._current = fetched
        return None

    def current(self) -> Revocations:
        """The newest good list, fetching one when it's due: every
        ``poll_seconds`` while the list in hand is usable, at most once a
        second while it isn't. While one thread fetches, the others carry on
        with the list in hand, or wait for the fetch if it's too old to use.
        Raises :class:`Refused` when there's no list fresh enough to trust."""
        with self._cond:
            while True:
                now = self._clock()
                usable = self._usable(now)
                if self._fetching:
                    if usable:
                        return self._current  # type: ignore[return-value]
                    self._cond.wait(self._timeout + 1)
                    continue
                since_attempt = None if self._last_attempt is None else now - self._last_attempt
                if since_attempt is not None and since_attempt < (self._poll if usable else 1.0):
                    if usable:
                        return self._current  # type: ignore[return-value]
                    raise Refused("revocation list unavailable")
                self._fetching = True
                self._last_attempt = now
                break
        try:
            failure = self._refresh()
        finally:
            with self._cond:
                self._fetching = False
                self._cond.notify_all()
        with self._cond:
            if self._usable(self._clock()):
                return self._current  # type: ignore[return-value]
        raise Refused("revocation list unavailable") from failure

    def check(self, verified: VerifiedToken) -> None:
        """Refuse ``verified`` if the list names its session, or its client
        as removed since it was issued."""
        revocations = self.current()
        if verified.claims["iat"] < revocations.since:
            # Revoked before the list begins would no longer be named: the token can't be cleared.
            raise Refused("older than the revocation list")
        if verified.session_id in revocations.sids:
            raise Refused("session revoked")
        removed = revocations.clients.get(verified.client_id)
        if removed is not None and verified.claims["iat"] <= removed:
            raise Refused("client removed")

    async def acheck(self, verified: VerifiedToken) -> None:
        await to_thread(self.check, verified)
