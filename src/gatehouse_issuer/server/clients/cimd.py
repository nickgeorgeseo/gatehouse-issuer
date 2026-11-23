"""Client ID Metadata Documents (decision B16).

A client the issuer has never heard of signs in with an https URL as its
``client_id``. The URL serves a JSON document naming the client and its
redirect URIs; the issuer fetches it, checks it, and caches it. Nothing is
stored, so there's no registration endpoint to abuse.

The fetch is a server-side request to a URL an untrusted party chose, so
it's guarded (SSRF):

- https only, to a URL with a path and no fragment, user info or dot
  segments;
- DNS is resolved here, every address must be public (no private,
  loopback, link-local, shared, reserved or multicast address, IPv4-mapped
  or NAT64 forms included), and the connection goes to the address that
  was checked, so a second lookup can't rebind it;
- TLS is verified against the URL's host name;
- no redirects, 5 KB at most, ``application/json`` only;
- 5 seconds for the whole fetch, connection, TLS handshake, headers and
  body together: a watchdog shuts the socket down at the deadline, so a
  server that drips a byte at a time can't hold the fetch longer;
- at most 8 fetches at once, and a second request for a URL already being
  fetched is told to try again rather than wait, so no worker thread (the
  store's calls share them) is ever held waiting on a slow client's site.

Documents are cached per ``Cache-Control``, clamped to between 5 minutes and
24 hours. A failed refetch keeps a document fetched in the last 24 hours.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from ...jwks import JWKSCache, KeySource, StaticKeys, parse_jwks
from ..membership import CLIENT_ASSERTION_ALGS, ClientTokens, MetadataPolicy
from .redirects import check_redirect_uri

__all__ = [
    "DocumentRejected",
    "GuardedFetcher",
    "MetadataClient",
    "MetadataDocument",
    "MetadataDocuments",
    "address_is_public",
    "check_client_id_url",
    "is_client_id_url",
    "parse_document",
]

MAX_DOCUMENT_BYTES = 5 * 1024
TIMEOUT_SECONDS = 5.0
MIN_CACHE_SECONDS = 300
MAX_CACHE_SECONDS = 86400
FAILURE_CACHE_SECONDS = 60
MAX_IN_FLIGHT = 8
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_MAX_AGE = re.compile(r"(?:^|,)\s*(?:s-maxage|max-age)\s*=\s*\"?(\d+)\"?\s*(?:,|$)", re.I)


class DocumentRejected(Exception):
    """The document couldn't be fetched or isn't acceptable. ``reason`` is
    specific and safe to show the user."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# --- the URL and the addresses ---------------------------------------------------------------


def is_client_id_url(client_id: str) -> bool:
    """Whether a ``client_id`` claims to be a metadata document URL. YAML
    client IDs can't contain ``/``, so the two never collide."""
    return isinstance(client_id, str) and client_id.startswith("https://")


def check_client_id_url(url: str) -> urllib.parse.SplitResult:
    if not isinstance(url, str) or len(url) > 2048 or any(c.isspace() or not 0x21 <= ord(c) <= 0x7E for c in url):
        raise DocumentRejected("the client_id isn't a usable URL")
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # noqa: B018 - raises on a bad port
    except ValueError:
        raise DocumentRejected("the client_id isn't a usable URL") from None
    if parts.scheme != "https" or not parts.hostname:
        raise DocumentRejected("a client_id URL must be https")
    if "#" in url or parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise DocumentRejected("a client_id URL can't have a fragment or user info")
    if parts.path in ("", "/"):
        raise DocumentRejected("a client_id URL must have a path")
    if any(segment in (".", "..") for segment in parts.path.split("/")):
        raise DocumentRejected("a client_id URL can't have . or .. segments")
    return parts


def address_is_public(address: str) -> bool:
    """Whether the issuer may connect to ``address`` for a metadata document."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return address_is_public(str(ip.ipv4_mapped))
        if ip in _NAT64:
            return address_is_public(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
        if ip.sixtofour is not None or ip.teredo is not None:
            return False
    return ip.is_global and not ip.is_multicast


Resolver = Callable[[str, int], Iterable[str]]


def _resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    return list(dict.fromkeys(info[4][0] for info in infos))


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to one address checked in advance, while TLS and ``Host``
    still use the URL's host name. :meth:`kill` ends it from another thread."""

    def __init__(self, host: str, port: int, address: str, *, context: ssl.SSLContext, timeout: float) -> None:
        super().__init__(host, port, context=context, timeout=timeout)
        self._address = address
        self._raw: socket.socket | None = None
        self.killed = False

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self._raw = sock
        if self.killed:
            sock.close()
            raise OSError("deadline passed")
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

    def kill(self) -> None:
        self.killed = True
        for sock in (self._raw, self.sock):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except (OSError, ValueError):
                    pass


@dataclass(frozen=True)
class Fetched:
    body: bytes
    cache_seconds: int


class GuardedFetcher:
    """GET a metadata document (or the JWKS it names) with the SSRF guards.

    ``resolve``, ``address_allowed`` and ``context`` are there for tests;
    leave them alone in production.
    """

    def __init__(
        self,
        *,
        resolve: Resolver = _resolve,
        address_allowed: Callable[[str], bool] = address_is_public,
        context: ssl.SSLContext | None = None,
        timeout: float = TIMEOUT_SECONDS,
        max_bytes: int = MAX_DOCUMENT_BYTES,
    ) -> None:
        self._resolve = resolve
        self._allowed = address_allowed
        self._context = context or ssl.create_default_context()
        self._timeout = timeout
        self._max_bytes = max_bytes

    def __call__(self, url: str, *, max_bytes: int | None = None) -> Fetched:
        parts = check_client_id_url(url) if url.startswith("https://") else None
        if parts is None:
            raise DocumentRejected("only https URLs are fetched")
        host, port = parts.hostname, parts.port or 443
        assert host is not None
        try:
            addresses = list(self._resolve(host, port))
        except (OSError, UnicodeError):
            raise DocumentRejected(f"{host} doesn't resolve") from None
        if not addresses:
            raise DocumentRejected(f"{host} doesn't resolve")
        refused = [a for a in addresses if not self._allowed(a)]
        if refused:
            raise DocumentRejected(f"{host} resolves to an address the issuer won't fetch from")
        limit = max_bytes or self._max_bytes
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        deadline = time.monotonic() + self._timeout
        conn = _PinnedHTTPSConnection(host, port, addresses[0], context=self._context, timeout=self._timeout)
        watchdog = threading.Timer(self._timeout, conn.kill)
        watchdog.daemon = True
        watchdog.start()
        try:
            conn.request("GET", target, headers={"Accept": "application/json", "User-Agent": "gatehouse-issuer"})
            response = conn.getresponse()
            if response.status != 200:
                raise DocumentRejected(f"fetching the client's metadata document returned HTTP {response.status}")
            content_type = (response.getheader("Content-Type") or "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                raise DocumentRejected("the client's metadata document isn't application/json")
            body = bytearray()
            while len(body) <= limit:
                if time.monotonic() > deadline:
                    raise DocumentRejected("fetching the client's metadata document timed out")
                chunk = response.read(min(4096, limit + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
            if conn.killed or time.monotonic() > deadline:
                # Cut short: never parse what arrived before the deadline.
                raise DocumentRejected("fetching the client's metadata document timed out")
            if len(body) > limit:
                raise DocumentRejected(f"the client's metadata document is over {limit} bytes")
            return Fetched(bytes(body), _cache_seconds(response.getheader("Cache-Control")))
        except DocumentRejected:
            raise
        except ssl.SSLError:
            if conn.killed:
                raise DocumentRejected("fetching the client's metadata document timed out") from None
            raise DocumentRejected(f"TLS to {host} failed") from None
        except (OSError, http.client.HTTPException) as exc:
            if conn.killed or isinstance(exc, TimeoutError):
                raise DocumentRejected("fetching the client's metadata document timed out") from None
            raise DocumentRejected(f"couldn't fetch the client's metadata document from {host}") from None
        finally:
            watchdog.cancel()
            conn.close()

    def for_jwks(self) -> Callable[[str, float, int], bytes]:
        """The same guards, shaped as :class:`JWKSCache` wants a fetcher."""

        def fetch(url: str, timeout: float, max_bytes: int) -> bytes:
            try:
                return self(url, max_bytes=min(max_bytes, 64 * 1024)).body
            except DocumentRejected as exc:
                raise OSError(exc.reason) from None

        return fetch


def _cache_seconds(header: str | None) -> int:
    if header:
        lowered = header.lower()
        if "no-store" in lowered or "no-cache" in lowered:
            return MIN_CACHE_SECONDS
        match = _MAX_AGE.search(header)
        if match:
            return max(MIN_CACHE_SECONDS, min(MAX_CACHE_SECONDS, int(match.group(1))))
    return MIN_CACHE_SECONDS


# --- the document ----------------------------------------------------------------------------


@dataclass(frozen=True)
class MetadataDocument:
    client_id: str
    name: str
    redirect_uris: tuple[str, ...]
    auth_method: str  # "none" or "private_key_jwt"
    jwks: Mapping[str, Any] | None = None
    jwks_uri: str | None = None


def parse_document(url: str, body: bytes) -> MetadataDocument:
    """Check a fetched document against the CIMD draft and the MCP spec."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise DocumentRejected("the client's metadata document isn't JSON") from None
    if not isinstance(doc, dict):
        raise DocumentRejected("the client's metadata document isn't a JSON object")
    if doc.get("client_id") != url:
        raise DocumentRejected("the metadata document's client_id isn't its own URL")
    name = doc.get("client_name")
    if not isinstance(name, str) or not name.strip() or len(name) > 100 or not name.isprintable():
        raise DocumentRejected("the metadata document needs a short printable client_name")
    uris = doc.get("redirect_uris")
    if not isinstance(uris, list) or not uris or len(uris) > 20:
        raise DocumentRejected("the metadata document needs redirect_uris (1 to 20)")
    for uri in uris:
        try:
            check_redirect_uri(uri)
        except ValueError as exc:
            raise DocumentRejected(f"the metadata document has a bad redirect URI: {exc}") from None
    for secret in ("client_secret", "client_secret_expires_at"):
        if secret in doc:
            raise DocumentRejected("a metadata document can't carry a client secret")
    # RFC 7591 would default to client_secret_basic, which a public document
    # can't use; an absent method is read as the weaker "none" (public).
    method = doc.get("token_endpoint_auth_method", "none")
    if method not in ("none", "private_key_jwt"):
        raise DocumentRejected("token_endpoint_auth_method must be none or private_key_jwt")
    for key, needed in (("grant_types", "authorization_code"), ("response_types", "code")):
        if key in doc:
            value = doc[key]
            if not isinstance(value, list) or needed not in value:
                raise DocumentRejected(f"the metadata document's {key} must include {needed}")
    jwks = jwks_uri = None
    if method == "private_key_jwt":
        given = [k for k in ("jwks", "jwks_uri") if k in doc]
        if len(given) != 1:
            raise DocumentRejected("a private_key_jwt client's document needs exactly one of jwks or jwks_uri")
        if "jwks" in doc:
            jwks = doc["jwks"]
            try:
                if not parse_jwks(jwks, CLIENT_ASSERTION_ALGS):
                    raise ValueError
            except ValueError:
                raise DocumentRejected("the metadata document's jwks has no usable public key") from None
        else:
            jwks_uri = doc["jwks_uri"]
            if not isinstance(jwks_uri, str):
                raise DocumentRejected("jwks_uri must be a URL")
            check_client_id_url(jwks_uri)
    return MetadataDocument(url, name, tuple(uris), method, jwks, jwks_uri)


@dataclass(frozen=True)
class MetadataClient:
    """A client known only from its metadata document, under the current
    ``client_metadata`` policy. Never first-party, no ceiling of its own."""

    id: str
    name: str
    redirect_uris: tuple[str, ...]
    auth_method: str
    audiences: frozenset[str]
    scopes: frozenset[str]
    tokens: ClientTokens
    keys: KeySource | None = field(default=None, repr=False, compare=False)
    first_party: bool = False
    ceiling: None = None

    @property
    def display_name(self) -> str:
        return self.name

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.id).hostname or ""


@dataclass
class _Entry:
    document: MetadataDocument | None
    keys: KeySource | None
    fetched_at: float
    fresh_until: float
    reason: str | None = None


class MetadataDocuments:
    """Fetches, checks and caches metadata documents. One per issuer."""

    def __init__(
        self,
        *,
        fetch: Callable[[str], Fetched] | None = None,
        clock: Callable[[], float] = time.time,
        max_entries: int = 1024,
        max_in_flight: int = MAX_IN_FLIGHT,
    ) -> None:
        self._fetch = fetch or GuardedFetcher()
        self._clock = clock
        self._max = max_entries
        self._max_in_flight = max_in_flight
        self._in_flight = 0
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = threading.Lock()
        self._url_locks: dict[str, threading.Lock] = {}

    def client(self, url: str, policy: MetadataPolicy) -> MetadataClient:
        """The client behind ``url`` under ``policy``, or ``DocumentRejected``."""
        if not policy.enabled:
            raise DocumentRejected("this issuer doesn't accept clients with metadata documents")
        parts = check_client_id_url(url)
        if not policy.host_allowed(parts.hostname or ""):
            raise DocumentRejected(f"clients from {parts.hostname} aren't accepted here")
        entry = self._entry(url)
        assert entry.document is not None
        doc = entry.document
        return MetadataClient(
            id=url, name=doc.name, redirect_uris=doc.redirect_uris, auth_method=doc.auth_method,
            audiences=policy.audiences, scopes=policy.scopes, tokens=policy.tokens, keys=entry.keys,
        )

    def _entry(self, url: str) -> _Entry:
        now = self._clock()
        with self._lock:
            cached = self._entries.get(url)
            if cached is not None and now < cached.fresh_until:
                self._entries.move_to_end(url)
                if cached.document is None:
                    raise DocumentRejected(cached.reason or "the client's metadata document was refused")
                return cached
            if self._in_flight >= self._max_in_flight:
                raise DocumentRejected("the issuer is busy fetching other clients' documents; try again shortly")
            # A lock exists only for a URL being fetched or cached, so refused
            # requests leave nothing behind.
            url_lock = self._url_locks.setdefault(url, threading.Lock())
            # Never wait for another fetch of the same URL: that would hold a thread.
            if not url_lock.acquire(blocking=False):
                raise DocumentRejected("the client's metadata document is being fetched; try again shortly")
            self._in_flight += 1
        try:
            with self._lock:
                cached = self._entries.get(url)
                if cached is not None and self._clock() < cached.fresh_until:
                    if cached.document is None:
                        raise DocumentRejected(cached.reason or "the client's metadata document was refused")
                    return cached
            try:
                fetched = self._fetch(url)
                document = parse_document(url, fetched.body)
                entry = _Entry(document, self._keys(document), now, now + fetched.cache_seconds)
            except DocumentRejected as exc:
                stale = cached is not None and cached.document is not None and now - cached.fetched_at < MAX_CACHE_SECONDS
                if stale:
                    assert cached is not None
                    # Keep serving it, and try again in a minute, not on every request.
                    cached.fresh_until = now + FAILURE_CACHE_SECONDS
                    return cached
                entry = _Entry(None, None, now, now + FAILURE_CACHE_SECONDS, exc.reason)
            with self._lock:
                self._entries[url] = entry
                self._entries.move_to_end(url)
                while len(self._entries) > self._max:
                    old, _ = self._entries.popitem(last=False)
                    self._url_locks.pop(old, None)
            if entry.document is None:
                raise DocumentRejected(entry.reason or "the client's metadata document was refused")
            return entry
        finally:
            with self._lock:
                self._in_flight -= 1
                if url not in self._entries:
                    self._url_locks.pop(url, None)
            url_lock.release()

    def _keys(self, document: MetadataDocument) -> KeySource | None:
        if document.jwks is not None:
            return StaticKeys(document.jwks, allowed_algs=CLIENT_ASSERTION_ALGS)
        if document.jwks_uri is not None:
            # The client's keys come through the same guarded fetch as its document.
            if isinstance(self._fetch, GuardedFetcher):
                fetcher = self._fetch.for_jwks()
            else:
                def fetcher(url: str, timeout: float, max_bytes: int, _fetch=self._fetch) -> bytes:
                    try:
                        return _fetch(url).body
                    except DocumentRejected as exc:
                        raise OSError(exc.reason) from None
            return JWKSCache(document.jwks_uri, allowed_algs=CLIENT_ASSERTION_ALGS, fetch=fetcher)
        return None
