"""Strict mode for a validator: ask the issuer whether a token is still live
(RFC 7662 introspection, decision B22).

Offline validation can't see a revoked session until the token expires (at
most five minutes). A validator that can't wait that long passes an
:class:`Introspector` and, after its own checks pass, asks the issuer too::

    from gatehouse_issuer import Introspector, TokenValidator

    strict = Introspector("https://auth.example.com", client_id="orders-mcp",
                          private_key=load_private_key("orders-mcp.pem"))
    validator = TokenValidator("https://auth.example.com", "https://mcp.example.com", introspect=strict)

The price: this validator holds a key (it signs
a ``private_key_jwt`` assertion for each call, as a ``type: service`` client
with ``introspects:`` in the issuer's config), and every token costs a
round trip, cached for ``cache_seconds``. It fails closed: an issuer that
can't be reached, or answers anything but ``active: true``, refuses the
token.
"""

from __future__ import annotations

import functools
import http.client
import json
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Mapping

from ._http import check_fetch_url, issuer_url, post_form
from .client import ASSERTION_TYPE, make_client_assertion

__all__ = ["Introspector", "NotActive"]

Post = Callable[[str, Mapping[str, str]], tuple[int, bytes]]

_MAX_ANSWER = 64 * 1024


class NotActive(Exception):
    """The issuer didn't confirm the token. ``reason`` never echoes it."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Introspector:
    def __init__(
        self,
        issuer: str,
        *,
        client_id: str,
        private_key: Any,
        endpoint: str | None = None,
        cache_seconds: float = 10,
        max_entries: int = 4096,
        post: Post | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not 0 <= cache_seconds <= 60:
            raise ValueError("cache_seconds must be between 0 and 60: strict mode exists to see revocations soon")
        self.issuer = issuer.rstrip("/")
        self.endpoint = check_fetch_url(endpoint or issuer_url(self.issuer, "/introspect"))
        self.client_id = client_id
        self._key = private_key
        self._cache_seconds = cache_seconds
        self._max = max_entries
        self._post = post or functools.partial(post_form, timeout=5, max_bytes=_MAX_ANSWER)
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: OrderedDict[str, float] = OrderedDict()

    def check(self, token: str, jti: str) -> None:
        """Return if the issuer says ``token`` is active, else ``NotActive``.
        Only active answers are cached, so a revoked token is never
        accepted from the cache once the issuer has said no."""
        now = self._clock()
        with self._lock:
            until = self._cache.get(jti)
            if until is not None and now < until:
                return
            self._cache.pop(jti, None)
        form = {
            "token": token, "token_type_hint": "access_token", "client_id": self.client_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": make_client_assertion(self._key, self.client_id, issuer_url(self.issuer, "/token")),
        }
        try:
            status, body = self._post(self.endpoint, form)
        except (OSError, http.client.HTTPException):
            raise NotActive("the issuer couldn't be reached to confirm the token") from None
        try:
            answer = json.loads(body) if len(body) <= _MAX_ANSWER else None
        except ValueError:
            answer = None
        if status != 200 or not isinstance(answer, dict):
            raise NotActive(f"the issuer didn't confirm the token (HTTP {status})")
        if answer.get("active") is not True or answer.get("jti") != jti:
            raise NotActive("the issuer says the token is no longer active")
        if self._cache_seconds:
            with self._lock:
                self._cache[jti] = now + self._cache_seconds
                while len(self._cache) > self._max:
                    self._cache.popitem(last=False)
