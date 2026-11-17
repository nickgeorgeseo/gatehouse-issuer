"""Permission sets carried by reference (decisions B36 to B40).

A token whose permissions won't fit carries ``perms_ref`` instead:

    "perms_ref": {"sets": ["buyer-basic", "ops"], "v": "<version>"},
    "perms": ["*"]

The token allows a request only when the named sets (the union of their
patterns, at version ``v``) **and** ``perms`` both allow it: ``perms`` is a
ceiling, ``["*"]`` for a first-party token, and the agent's or client's
ceiling otherwise. ``v`` is the SHA-256 of the permission-set document,
base64url, so the signed token pins the document's exact bytes, and a
validator checks what it fetched with no other signature.

The document is public, like the JWKS (B37), at
``<issuer>/permission-sets/<v>``, and never changes once published::

    {"perms_v":1,"permission_sets":{"buyer-basic":["order.own.read"],"ops":["*"]}}

:class:`PermissionSetCache` fetches and keeps documents for a validator;
:class:`StaticPermissionSets` holds documents known ahead of time.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

from ._jose import Malformed, loads_object
from .permissions import PERMS_VERSION, MalformedPermission, PermissionSet

__all__ = [
    "PERMISSION_SETS_PATH",
    "PermissionSetCache",
    "PermissionSetSource",
    "PermsRef",
    "SetsUnavailable",
    "StaticPermissionSets",
    "document_version",
    "encode_document",
    "parse_document",
    "parse_perms_ref",
]

PERMISSION_SETS_PATH = "/permission-sets/"
_VERSION = re.compile(r"[A-Za-z0-9_-]{43}")
_MAX_SETS = 256
_MAX_NAME = 128
_MAX_DOCUMENT = 512 * 1024

Fetcher = Callable[[str, float, int], bytes]


class SetsUnavailable(Exception):
    """The document for a version couldn't be had, or didn't check out."""


@dataclass(frozen=True)
class PermsRef:
    """A parsed ``perms_ref`` claim."""

    sets: tuple[str, ...]
    v: str

    def to_claim(self) -> dict[str, Any]:
        return {"sets": list(self.sets), "v": self.v}


def parse_perms_ref(value: Any) -> PermsRef:
    """Validate ``perms_ref``: an object with only ``sets``, a non-empty array
    of distinct non-empty strings, and ``v``, a SHA-256 in base64url."""
    if not isinstance(value, dict) or set(value) != {"sets", "v"}:
        raise ValueError("perms_ref is an object with sets and v")
    sets, version = value["sets"], value["v"]
    if (
        not isinstance(sets, list)
        or not 0 < len(sets) <= _MAX_SETS
        or not all(isinstance(s, str) and 0 < len(s) <= _MAX_NAME for s in sets)
        or len(set(sets)) != len(sets)
    ):
        raise ValueError("perms_ref.sets is a non-empty array of distinct set names")
    if not isinstance(version, str) or not _VERSION.fullmatch(version) or not _canonical(version):
        raise ValueError("perms_ref.v is a SHA-256 in base64url")
    return PermsRef(tuple(sets), version)


def _canonical(version: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode(version + "=")
    except ValueError:  # pragma: no cover - the pattern already rules this out
        return False
    return len(raw) == 32 and _b64(raw) == version


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def encode_document(sets: Mapping[str, PermissionSet]) -> bytes:
    """The document for these sets, in its one canonical form."""
    body = {"perms_v": PERMS_VERSION, "permission_sets": {name: sets[name].to_claim() for name in sorted(sets)}}
    return json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def document_version(body: bytes) -> str:
    return _b64(hashlib.sha256(body).digest())


def parse_document(body: bytes, version: str) -> Mapping[str, PermissionSet]:
    """The sets in a document, after checking it hashes to ``version``.
    Raises :class:`SetsUnavailable` for anything that doesn't check out."""
    if document_version(body) != version:
        raise SetsUnavailable("the document doesn't match its version")
    try:
        document = loads_object(body)
    except Malformed:
        raise SetsUnavailable("the document isn't strict JSON") from None
    if set(document) != {"perms_v", "permission_sets"} or document["perms_v"] != PERMS_VERSION \
            or type(document["perms_v"]) is not int or not isinstance(document["permission_sets"], dict):
        raise SetsUnavailable("the document isn't a permission-set document")
    out = {}
    for name, patterns in document["permission_sets"].items():
        try:
            out[name] = PermissionSet.from_claim(patterns)
        except MalformedPermission:
            raise SetsUnavailable("a set in the document doesn't parse") from None
    return MappingProxyType(out)


def resolve(sets: Mapping[str, PermissionSet], ref: PermsRef, ceiling: PermissionSet) -> PermissionSet:
    """What a token with ``perms_ref`` allows: the named sets ∩ the ceiling.
    Raises ``KeyError`` with the first name the document doesn't have."""
    named = []
    for name in ref.sets:
        if name not in sets:
            raise KeyError(name)
        named.append(sets[name])
    return PermissionSet.merge(named).intersect(ceiling)


@runtime_checkable
class PermissionSetSource(Protocol):
    """Where a validator gets the sets for a version."""

    def get(self, version: str) -> Mapping[str, PermissionSet]: ...

    async def aget(self, version: str) -> Mapping[str, PermissionSet]: ...


class StaticPermissionSets:
    """Documents known ahead of time, by version: tests, the token vectors."""

    def __init__(self, documents: Mapping[str, bytes | str] | Iterable[bytes | str] = ()) -> None:
        self._sets: dict[str, Mapping[str, PermissionSet]] = {}
        items = documents.items() if isinstance(documents, Mapping) else ((None, d) for d in documents)
        for version, body in items:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            version = version or document_version(raw)
            try:
                self._sets[version] = parse_document(raw, version)
            except SetsUnavailable:
                continue  # as if it had never been published

    def get(self, version: str) -> Mapping[str, PermissionSet]:
        try:
            return self._sets[version]
        except KeyError:
            raise SetsUnavailable("no document has that version") from None

    async def aget(self, version: str) -> Mapping[str, PermissionSet]:
        return self.get(version)


def _fetch(url: str, timeout: float, max_bytes: int) -> bytes:
    from .jwks import _OPENER

    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "gatehouse-issuer"})
    with _OPENER.open(request, timeout=timeout) as response:
        if response.status != 200:
            raise OSError(f"permission-set fetch returned {response.status}")
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise OSError("permission-set document too large")
    return body


class PermissionSetCache:
    """Documents fetched from ``<issuer>/permission-sets/<v>`` and kept: a
    version never changes, so a good one is kept until it's the least
    recently used of ``max_entries``. A failed fetch is retried for that
    version at most every ``retry_seconds``. Safe across threads."""

    def __init__(
        self,
        issuer: str,
        *,
        base_url: str | None = None,
        timeout: float = 5,
        max_bytes: int = _MAX_DOCUMENT,
        max_entries: int = 64,
        retry_seconds: float = 5,
        fetch: Fetcher | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        from .jwks import check_fetch_url, check_positive

        for name, value, zero in (("timeout", timeout, False), ("max_bytes", max_bytes, False),
                                  ("max_entries", max_entries, False), ("retry_seconds", retry_seconds, True)):
            check_positive(name, value, zero=zero)
        self.base_url = check_fetch_url(base_url or issuer.rstrip("/") + PERMISSION_SETS_PATH)
        if not self.base_url.endswith("/"):
            self.base_url += "/"
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._max_entries = max_entries
        self._retry = retry_seconds
        self._fetch = fetch or _fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._sets: OrderedDict[str, Mapping[str, PermissionSet]] = OrderedDict()
        self._failed: dict[str, float] = {}

    def get(self, version: str) -> Mapping[str, PermissionSet]:
        if not _VERSION.fullmatch(version):
            raise SetsUnavailable("not a version")
        with self._lock:
            if version in self._sets:
                self._sets.move_to_end(version)
                return self._sets[version]
            now = self._clock()
            failed = self._failed.get(version)
            if failed is not None and now - failed < self._retry:
                raise SetsUnavailable("the document couldn't be fetched")
        # Fetched outside the lock, so a slow issuer doesn't hold up versions already kept.
        try:
            sets = parse_document(self._fetch(self.base_url + version, self._timeout, self._max_bytes), version)
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException, SetsUnavailable):
            with self._lock:
                # Timed from when it failed, so a fetch that hung for its whole timeout still waits out the retry.
                self._failed[version] = self._clock()
                while len(self._failed) > self._max_entries:
                    self._failed.pop(next(iter(self._failed)))
            raise SetsUnavailable("the document couldn't be fetched") from None
        with self._lock:
            self._failed.pop(version, None)
            self._sets[version] = sets
            while len(self._sets) > self._max_entries:
                self._sets.popitem(last=False)
        return sets

    async def aget(self, version: str) -> Mapping[str, PermissionSet]:
        from .jwks import _to_thread

        return await _to_thread(self.get, version)
