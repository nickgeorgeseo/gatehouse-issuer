"""Phase 2, step 2: Client ID Metadata Documents (B16). The fetch is guarded
against SSRF, the document is checked against the CIMD draft and the MCP
spec, and the cache respects Cache-Control within 5 minutes and 24 hours."""

from __future__ import annotations

import datetime
import http.server
import json
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from gatehouse_issuer.keys import generate_es256
from gatehouse_issuer.server.clients.cimd import (
    DocumentRejected,
    Fetched,
    GuardedFetcher,
    MetadataDocuments,
    address_is_public,
    check_client_id_url,
    is_client_id_url,
    parse_document,
)
from gatehouse_issuer.server.membership import ClientTokens, MetadataPolicy

from .server_support import MCP, jwk_for

URL = "https://client.example.com/oauth/client.json"


def document(**overrides):
    doc = {"client_id": URL, "client_name": "Example MCP Client",
           "redirect_uris": ["http://127.0.0.1/callback", "https://client.example.com/cb"],
           "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
           "token_endpoint_auth_method": "none"}
    doc.update(overrides)
    return {k: v for k, v in doc.items() if v is not ...}


def body(**overrides) -> bytes:
    return json.dumps(document(**overrides)).encode()


POLICY = MetadataPolicy(audiences=frozenset({MCP}), scopes=frozenset({"orders:read"}))


# --- addresses and URLs ------------------------------------------------------------------------


@pytest.mark.parametrize("address", ["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c", "1.1.1.1"])
def test_public_addresses(address):
    assert address_is_public(address)


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "255.255.255.255", "192.0.2.1", "198.18.0.1", "::1", "::", "fe80::1%eth0", "fc00::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a00:1", "2002:7f00:1::1",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2", "not-an-ip",
])
def test_addresses_the_issuer_wont_fetch_from(address):
    assert not address_is_public(address)


def test_nat64_of_a_public_address_is_public():
    assert address_is_public("64:ff9b::5db8:d70e")  # 93.184.215.14


@pytest.mark.parametrize("url", [URL, "https://client.example.com:8443/c.json", "https://client.example.com/c?v=2"])
def test_client_id_urls(url):
    assert check_client_id_url(url).hostname
    assert is_client_id_url(url)


@pytest.mark.parametrize("url,why", [
    ("http://client.example.com/c.json", "must be https"),
    ("https://client.example.com", "must have a path"),
    ("https://client.example.com/", "must have a path"),
    ("https://client.example.com/a/../c.json", r"\. or \.\. segments"),
    ("https://client.example.com/./c.json", r"\. or \.\. segments"),
    ("https://client.example.com/c.json#x", "fragment"),
    ("https://u:p@client.example.com/c.json", "user info"),
    ("https://client.example.com/c json", "usable URL"),
    ("https://client.example.com:99999/c.json", "usable URL"),
])
def test_bad_client_id_urls(url, why):
    with pytest.raises(DocumentRejected, match=why):
        check_client_id_url(url)


def test_yaml_ids_are_never_client_id_urls():
    assert not is_client_id_url("web") and not is_client_id_url("http://x.example/c")


def test_the_guard_refuses_private_addresses_before_connecting():
    connected = []

    def resolve(host, port):
        connected.append(host)
        return ["93.184.215.14", "10.0.0.5"]  # one bad address is enough to refuse

    with pytest.raises(DocumentRejected, match="won't fetch from"):
        GuardedFetcher(resolve=resolve)(URL)
    assert connected == ["client.example.com"]


def test_the_guard_refuses_names_that_dont_resolve():
    def resolve(host, port):
        raise OSError("nxdomain")

    with pytest.raises(DocumentRejected, match="doesn't resolve"):
        GuardedFetcher(resolve=resolve)(URL)


def test_the_guard_fetches_https_only():
    with pytest.raises(DocumentRejected, match="https"):
        GuardedFetcher()("http://client.example.com/c.json")


# --- the document ----------------------------------------------------------------------------


def test_a_good_document():
    doc = parse_document(URL, body())
    assert doc.name == "Example MCP Client" and doc.auth_method == "none"
    assert doc.redirect_uris == ("http://127.0.0.1/callback", "https://client.example.com/cb")


def test_no_auth_method_means_a_public_client():
    assert parse_document(URL, body(token_endpoint_auth_method=...)).auth_method == "none"


def test_a_private_key_jwt_document():
    jwks = {"keys": [jwk_for(generate_es256())]}
    doc = parse_document(URL, body(token_endpoint_auth_method="private_key_jwt", jwks=jwks))
    assert doc.auth_method == "private_key_jwt" and doc.jwks == jwks
    doc = parse_document(URL, body(token_endpoint_auth_method="private_key_jwt",
                                   jwks_uri="https://client.example.com/jwks.json"))
    assert doc.jwks_uri == "https://client.example.com/jwks.json"


@pytest.mark.parametrize("raw,why", [
    (b"not json", "isn't JSON"),
    (b"\xff\xfe", "isn't JSON"),
    (b"[]", "isn't a JSON object"),
    (body(client_id="https://other.example.com/c.json"), "isn't its own URL"),
    (body(client_id=...), "isn't its own URL"),
    (body(client_name=...), "client_name"),
    (body(client_name=""), "client_name"),
    (body(client_name="x" * 101), "client_name"),
    (body(client_name="Fake\nName"), "client_name"),
    (body(redirect_uris=[]), "redirect_uris"),
    (body(redirect_uris=["cursor://x/cb"]), "bad redirect URI"),
    (body(redirect_uris=["https://a.example/cb"] * 21), "redirect_uris"),
    (body(client_secret="shh"), "client secret"),
    (body(token_endpoint_auth_method="client_secret_basic"), "none or private_key_jwt"),
    (body(grant_types=["client_credentials"]), "grant_types"),
    (body(response_types=["token"]), "response_types"),
    (body(token_endpoint_auth_method="private_key_jwt"), "exactly one of jwks"),
    (body(token_endpoint_auth_method="private_key_jwt", jwks={"keys": [{"kty": "oct", "k": "x", "kid": "a"}]}),
     "no usable public key"),
    (body(token_endpoint_auth_method="private_key_jwt", jwks_uri="http://client.example.com/jwks"), "https"),
])
def test_bad_documents(raw, why):
    with pytest.raises(DocumentRejected, match=why):
        parse_document(URL, raw)


# --- the cache ---------------------------------------------------------------------------------


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


class FakeFetch:
    def __init__(self, raw=None, cache_seconds=300):
        self.raw = raw or body()
        self.cache_seconds = cache_seconds
        self.calls = 0
        self.fail = None

    def __call__(self, url):
        self.calls += 1
        if self.fail:
            raise DocumentRejected(self.fail)
        return Fetched(self.raw, self.cache_seconds)


def test_a_client_under_the_policy():
    docs = MetadataDocuments(fetch=FakeFetch())
    client = docs.client(URL, POLICY)
    assert client.id == URL and client.display_name == "Example MCP Client" and client.host == "client.example.com"
    assert client.audiences == {MCP} and client.scopes == {"orders:read"}
    assert not client.first_party and client.ceiling is None
    assert client.tokens == ClientTokens(refresh_idle_seconds=86400)


def test_the_policy_is_read_every_time():
    docs = MetadataDocuments(fetch=FakeFetch())
    docs.client(URL, POLICY)
    narrower = MetadataPolicy(audiences=frozenset({MCP}), scopes=frozenset())
    assert docs.client(URL, narrower).scopes == frozenset()


def test_off_unless_the_policy_lists_audiences():
    with pytest.raises(DocumentRejected, match="doesn't accept"):
        MetadataDocuments(fetch=FakeFetch()).client(URL, MetadataPolicy())


def test_hosts_outside_the_allow_list_are_never_fetched():
    fetch = FakeFetch()
    policy = MetadataPolicy(audiences=frozenset({MCP}), scopes=frozenset({"x"}), allow_hosts=("claude.ai",))
    with pytest.raises(DocumentRejected, match="aren't accepted"):
        MetadataDocuments(fetch=fetch).client(URL, policy)
    assert fetch.calls == 0


def test_documents_are_cached_for_their_max_age():
    clock, fetch = Clock(), FakeFetch(cache_seconds=600)
    docs = MetadataDocuments(fetch=fetch, clock=clock)
    docs.client(URL, POLICY)
    clock.now += 599
    docs.client(URL, POLICY)
    assert fetch.calls == 1
    clock.now += 2
    docs.client(URL, POLICY)
    assert fetch.calls == 2


def test_a_refused_document_is_remembered_for_a_minute():
    clock, fetch = Clock(), FakeFetch(raw=body(client_id="https://evil.example/c.json"))
    docs = MetadataDocuments(fetch=fetch, clock=clock)
    for _ in range(3):
        with pytest.raises(DocumentRejected, match="isn't its own URL"):
            docs.client(URL, POLICY)
    assert fetch.calls == 1
    clock.now += 61
    with pytest.raises(DocumentRejected):
        docs.client(URL, POLICY)
    assert fetch.calls == 2


def test_a_failed_refetch_keeps_a_recent_document():
    clock, fetch = Clock(), FakeFetch(cache_seconds=300)
    docs = MetadataDocuments(fetch=fetch, clock=clock)
    docs.client(URL, POLICY)
    fetch.fail = "the client's site is down"
    clock.now += 301
    assert docs.client(URL, POLICY).name == "Example MCP Client"
    calls = fetch.calls
    docs.client(URL, POLICY)
    assert fetch.calls == calls, "and doesn't refetch on every request while it's down"
    clock.now += 86400
    with pytest.raises(DocumentRejected, match="site is down"):
        docs.client(URL, POLICY)


def test_the_cache_is_bounded():
    docs = MetadataDocuments(fetch=lambda url: Fetched(json.dumps(document(client_id=url)).encode(), 300),
                             max_entries=3)
    for i in range(5):
        docs.client(f"https://client.example.com/c{i}.json", POLICY)
    assert list(docs._entries) == [f"https://client.example.com/c{i}.json" for i in (2, 3, 4)]


def test_a_jwks_uri_is_fetched_through_the_same_fetcher():
    key = generate_es256()
    jwks_url = "https://client.example.com/jwks.json"
    seen = []

    def fetch(url):
        seen.append(url)
        if url == jwks_url:
            return Fetched(json.dumps({"keys": [jwk_for(key)]}).encode(), 300)
        return Fetched(body(token_endpoint_auth_method="private_key_jwt", jwks_uri=jwks_url), 300)

    client = MetadataDocuments(fetch=fetch).client(URL, POLICY)
    assert client.auth_method == "private_key_jwt"
    assert client.keys.get(jwk_for(key)["kid"]) is not None
    assert seen == [URL, jwks_url]


# --- the real fetch, over TLS ------------------------------------------------------------------


def _certificate(tmp_path, name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


@pytest.fixture
def tls_server(tmp_path):
    routes = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers, payload = routes.get(self.path, (404, {}, b""))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            pass

    cert, key = _certificate(tmp_path, "cimd.test")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    client_context = ssl.create_default_context(cafile=str(cert))
    port = server.server_address[1]
    fetcher = GuardedFetcher(resolve=lambda host, p: ["127.0.0.1"], address_allowed=lambda a: True,
                             context=client_context)
    yield routes, fetcher, f"https://cimd.test:{port}", tmp_path
    server.shutdown()
    server.server_close()


def test_the_fetch_over_tls(tls_server):
    routes, fetch, base, _ = tls_server
    routes["/c.json"] = (200, {"Content-Type": "application/json; charset=utf-8", "Cache-Control": "max-age=3600"},
                         b'{"ok": true}')
    got = fetch(base + "/c.json")
    assert got.body == b'{"ok": true}' and got.cache_seconds == 3600


@pytest.mark.parametrize("cache_control,seconds", [
    (None, 300), ("max-age=10", 300), ("max-age=999999", 86400), ("no-store", 300), ("public, max-age=7200", 7200),
    ('max-age="600"', 600),
])
def test_cache_control_is_clamped(tls_server, cache_control, seconds):
    routes, fetch, base, _ = tls_server
    headers = {"Content-Type": "application/json"}
    if cache_control:
        headers["Cache-Control"] = cache_control
    routes["/c.json"] = (200, headers, b"{}")
    assert fetch(base + "/c.json").cache_seconds == seconds


def test_redirects_are_not_followed(tls_server):
    routes, fetch, base, _ = tls_server
    routes["/c.json"] = (302, {"Location": "https://169.254.169.254/latest/meta-data/"}, b"")
    with pytest.raises(DocumentRejected, match="HTTP 302"):
        fetch(base + "/c.json")


def test_only_json_is_accepted(tls_server):
    routes, fetch, base, _ = tls_server
    routes["/c.json"] = (200, {"Content-Type": "text/html"}, b"<html>")
    with pytest.raises(DocumentRejected, match="application/json"):
        fetch(base + "/c.json")


def test_documents_over_5_kb_are_refused(tls_server):
    routes, fetch, base, _ = tls_server
    routes["/c.json"] = (200, {"Content-Type": "application/json"}, b"[" + b"0," * 3000 + b"0]")
    with pytest.raises(DocumentRejected, match="over 5120 bytes"):
        fetch(base + "/c.json")


def test_tls_is_verified_against_the_url_host(tls_server):
    routes, _, base, tmp_path = tls_server
    other_cert, _ = _certificate(tmp_path, "other.test")
    fetch = GuardedFetcher(resolve=lambda host, p: ["127.0.0.1"], address_allowed=lambda a: True,
                           context=ssl.create_default_context(cafile=str(other_cert)))
    routes["/c.json"] = (200, {"Content-Type": "application/json"}, b"{}")
    with pytest.raises(DocumentRejected, match="TLS"):
        fetch(base + "/c.json")


def test_loopback_is_refused_by_default(tls_server):
    _, _, base, _ = tls_server
    fetch = GuardedFetcher(resolve=lambda host, p: ["127.0.0.1"])
    with pytest.raises(DocumentRejected, match="won't fetch from"):
        fetch(base + "/c.json")


# --- found in review: the whole fetch has one deadline ---------------------------------------


@pytest.fixture
def slow_tls_server(tmp_path):
    """A TLS server that answers one byte every 0.25 s, or nothing at all."""
    import socket as _socket

    cert, key = _certificate(tmp_path, "cimd.test")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = _socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    mode = {"kind": "drip"}
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                raw, _ = listener.accept()
            except OSError:
                return
            try:
                conn = context.wrap_socket(raw, server_side=True)
                conn.recv(4096)
                if mode["kind"] == "silent":
                    stop.wait(10)
                else:
                    body = b'{"client_id": "https://cimd.test/c.json", "padding": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}'
                    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body)
                    for chunk in (head + body):
                        if stop.is_set():
                            break
                        conn.sendall(bytes([chunk]))
                        time.sleep(0.25)
                conn.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    fetch = GuardedFetcher(resolve=lambda h, p: ["127.0.0.1"], address_allowed=lambda a: True,
                           context=ssl.create_default_context(cafile=str(cert)), timeout=1.0)
    yield mode, fetch, f"https://cimd.test:{listener.getsockname()[1]}/c.json"
    stop.set()
    listener.close()


@pytest.mark.parametrize("kind", ["drip", "silent"])
def test_a_slow_server_cant_hold_the_fetch_past_its_deadline(slow_tls_server, kind):
    mode, fetch, url = slow_tls_server
    mode["kind"] = kind
    started = time.monotonic()
    with pytest.raises(DocumentRejected, match="timed out"):
        fetch(url)
    assert time.monotonic() - started < 1.6


def test_no_thread_waits_for_another_fetch_of_the_same_url():
    gate, entered = threading.Event(), threading.Event()

    def slow(url):
        entered.set()
        gate.wait(5)
        return Fetched(body(), 300)

    docs = MetadataDocuments(fetch=slow)
    first = threading.Thread(target=lambda: docs.client(URL, POLICY))
    first.start()
    entered.wait(5)
    with pytest.raises(DocumentRejected, match="being fetched"):
        docs.client(URL, POLICY)
    gate.set()
    first.join()
    assert docs.client(URL, POLICY).name == "Example MCP Client", "and from the cache once it's in"


def test_at_most_a_few_fetches_at_once():
    gate, started = threading.Event(), threading.Semaphore(0)

    def slow(url):
        started.release()
        gate.wait(5)
        return Fetched(json.dumps(document(client_id=url)).encode(), 300)

    docs = MetadataDocuments(fetch=slow, max_in_flight=2)
    threads = [threading.Thread(target=lambda i=i: docs.client(f"https://client.example.com/c{i}.json", POLICY))
               for i in range(2)]
    for t in threads:
        t.start()
    started.acquire(timeout=5)
    started.acquire(timeout=5)
    with pytest.raises(DocumentRejected, match="busy"):
        docs.client("https://client.example.com/c9.json", POLICY)
    gate.set()
    for t in threads:
        t.join()
