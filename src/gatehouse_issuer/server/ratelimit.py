"""Token buckets, per client and per IP, for every endpoint that takes a
form: ``/token``, ``/revoke``, ``/introspect``, cookie mode, ``/authorize``
and the admin UI.

Counted in this process. Replicas each keep their own counts, so the
effective limit is the per-replica limit times the replica count.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable, Iterable

__all__ = ["Limit", "RateLimiter", "client_ip"]


@dataclass(frozen=True)
class Limit:
    per_minute: float
    burst: int

    def __post_init__(self) -> None:
        if self.per_minute <= 0 or self.burst < 1:
            raise ValueError("a rate limit needs a positive rate and a burst of at least 1")


class RateLimiter:
    """``allow(key)`` takes one token from ``key``'s bucket. Memory is
    bounded: the least recently seen keys are forgotten first."""

    def __init__(self, limit: Limit, *, max_keys: int = 50_000, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self._rate = limit.per_minute / 60.0
        self._max_keys = max_keys
        self._clock = clock
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> float | None:
        """``None`` if allowed, else the seconds until a token is available."""
        now = self._clock()
        with self._lock:
            tokens, last = self._buckets.pop(key, (float(self.limit.burst), now))
            tokens = min(float(self.limit.burst), tokens + (now - last) * self._rate)
            if tokens >= 1:
                self._buckets[key] = (tokens - 1, now)
                wait = None
            else:
                self._buckets[key] = (tokens, now)
                wait = (1 - tokens) / self._rate
            while len(self._buckets) > self._max_keys:
                self._buckets.popitem(last=False)
            return wait


def client_ip(peer: str | None, forwarded_for: str | None, trusted: Iterable[ipaddress._BaseNetwork]) -> str:
    """The caller's address. ``X-Forwarded-For`` counts only when the peer is
    a trusted proxy, and then only up to the first untrusted hop from the
    right: anything left of that the client wrote itself."""
    networks = list(trusted)
    if peer is None:
        return "unknown"
    if not forwarded_for or not _in(peer, networks):
        return peer
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _in(hop, networks):
            return hop
    return hops[0] if hops else peer


def _in(address: str, networks: list) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    # A dual-stack listener sees an IPv4 proxy as ::ffff:a.b.c.d.
    mapped = getattr(ip, "ipv4_mapped", None)
    return any(ip in net or (mapped is not None and mapped in net) for net in networks)
