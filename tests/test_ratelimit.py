"""Rate limits: token buckets per client and per IP, and whose address
counts. ``X-Forwarded-For`` is read only from ``trusted_proxies``, and then
only up to the first hop a trusted proxy didn't write, so a client can't
pick its own bucket by writing the header itself (design.md, phase 1)."""

from __future__ import annotations

import ipaddress
import urllib.parse

import pytest
from starlette.testclient import TestClient

from gatehouse_issuer.server import ConfigError, create_app, parse_config
from gatehouse_issuer.server.ratelimit import Limit, RateLimiter, client_ip

from .authorize_support import authorize_overrides
from .server_support import Harness, base_config


def nets(*values):
    return [ipaddress.ip_network(v) for v in values]


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# --- Limit ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("per_minute,burst", [(0, 1), (-1, 5), (60, 0), (60, -3)])
def test_a_limit_needs_a_positive_rate_and_a_burst(per_minute, burst):
    with pytest.raises(ValueError, match="positive rate and a burst of at least 1"):
        Limit(per_minute, burst)


@pytest.mark.parametrize("entry,match", [
    ({"burst": 5}, r"rate_limits\.per_ip\.per_minute is required"),
    ({"per_minute": 60}, r"rate_limits\.per_ip\.burst is required"),
    ({"per_minute": 0, "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": -1, "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": "5", "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": True, "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": float("nan"), "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": float("inf"), "burst": 5}, r"rate_limits\.per_ip\.per_minute must be a positive number"),
    ({"per_minute": 60, "burst": None}, r"rate_limits\.per_ip\.burst must be a whole number"),
    ({"per_minute": 60, "burst": 2.7}, r"rate_limits\.per_ip\.burst must be a whole number"),
    ({"per_minute": 60, "burst": 2.0}, r"rate_limits\.per_ip\.burst must be a whole number"),
    ({"per_minute": 60, "burst": "5"}, r"rate_limits\.per_ip\.burst must be a whole number"),
    ({"per_minute": 60, "burst": True}, r"rate_limits\.per_ip\.burst must be a whole number"),
    ({"per_minute": 60, "burst": 0}, r"rate_limits\.per_ip\.burst must be a whole number, at least 1"),
    ({"per_minute": 60, "burst": 5, "brust": 1}, "unknown key 'brust'"),
    ([60, 5], "rate_limits.per_ip must be a mapping"),
])
def test_a_bad_rate_limit_stops_the_load(tmp_path, entry, match):
    raw = _raw()
    raw["rate_limits"] = {"per_ip": entry}
    with pytest.raises(ConfigError, match=match):
        parse_config(raw, base_dir=tmp_path)


def test_rate_limit_defaults_and_overrides(tmp_path):
    raw = _raw()
    raw.pop("rate_limits")
    limits = parse_config(raw, base_dir=tmp_path).rate_limits
    assert (limits.per_ip, limits.per_client) == (Limit(60, 30), Limit(120, 60)), "docs/reference.md: 60 and 120 a minute"
    raw["rate_limits"] = {"per_client": {"per_minute": 10, "burst": 2}}
    limits = parse_config(raw, base_dir=tmp_path).rate_limits
    assert limits.per_client == Limit(10, 2) and limits.per_ip == Limit(60, 30), "one key overridden, the other default"
    raw["rate_limits"] = {"per_ip": {"per_minute": 0.5, "burst": 1}}
    assert parse_config(raw, base_dir=tmp_path).rate_limits.per_ip == Limit(0.5, 1), "a rate below one a minute"


def _raw():
    from gatehouse_issuer.keys import generate_es256

    return base_config(generate_es256(), generate_es256())


# --- RateLimiter -----------------------------------------------------------------------------------


def test_a_bucket_allows_its_burst_then_says_how_long_to_wait():
    clock = Clock()
    limiter = RateLimiter(Limit(per_minute=60, burst=3), clock=clock)
    assert [limiter.allow("a") for _ in range(3)] == [None, None, None]
    assert limiter.allow("a") == pytest.approx(1.0), "one token a second at 60 a minute"
    clock.now += 0.25
    assert limiter.allow("a") == pytest.approx(0.75), "a refused request doesn't spend what refilled"


def test_a_bucket_refills_at_the_rate_and_never_past_the_burst():
    clock = Clock()
    limiter = RateLimiter(Limit(per_minute=30, burst=2), clock=clock)
    assert limiter.allow("a") is None and limiter.allow("a") is None
    assert limiter.allow("a") is not None
    clock.now += 2  # one token at 30 a minute
    assert limiter.allow("a") is None
    assert limiter.allow("a") is not None
    clock.now += 3600  # an hour idle refills to the burst, no more
    assert [limiter.allow("a") is None for _ in range(3)] == [True, True, False]


def test_keys_have_their_own_buckets():
    limiter = RateLimiter(Limit(per_minute=60, burst=1), clock=Clock())
    assert limiter.allow("ip:1") is None
    assert limiter.allow("ip:1") is not None
    assert limiter.allow("ip:2") is None


def test_memory_is_bounded_and_the_least_recently_seen_key_goes_first():
    clock = Clock()
    limiter = RateLimiter(Limit(per_minute=60, burst=1), max_keys=2, clock=clock)
    assert limiter.allow("a") is None
    assert limiter.allow("b") is None
    assert limiter.allow("a") is not None  # a is now the most recently seen
    assert limiter.allow("c") is None      # over max_keys: b, the oldest, is forgotten
    assert len(limiter._buckets) == 2
    assert limiter.allow("a") is not None, "a was kept, empty bucket and all"
    assert limiter.allow("b") is None, "b was forgotten, so it starts with a full bucket"


# --- client_ip ---------------------------------------------------------------------------------------

PROXY = "10.0.0.0/8"


@pytest.mark.parametrize("peer,forwarded,trusted,expected", [
    # No proxies trusted: the header is the client's own, and ignored.
    ("203.0.113.7", "198.51.100.1", [], "203.0.113.7"),
    # A peer that isn't a trusted proxy can't speak for anyone else.
    ("203.0.113.7", "198.51.100.1", [PROXY], "203.0.113.7"),
    ("203.0.113.7", "10.0.0.5, 198.51.100.1", [PROXY], "203.0.113.7"),
    # From a trusted proxy: the hop it saw.
    ("10.0.0.1", "198.51.100.1", [PROXY], "198.51.100.1"),
    ("10.0.0.1", " 198.51.100.1 ", [PROXY], "198.51.100.1"),
    # Through two trusted proxies: the first untrusted hop from the right.
    ("10.0.0.1", "198.51.100.1, 10.0.0.2", [PROXY], "198.51.100.1"),
    # Hops left of that are whatever the client wrote, and don't count.
    ("10.0.0.1", "1.1.1.1, 2.2.2.2, 198.51.100.1", [PROXY], "198.51.100.1"),
    ("10.0.0.1", "10.0.0.9, 198.51.100.1, 10.0.0.2", [PROXY], "198.51.100.1"),
    # A hop that isn't an address is never trusted, so it stops the walk.
    ("10.0.0.1", "1.1.1.1, garbage, 10.0.0.2", [PROXY], "garbage"),
    ("10.0.0.1", "1.1.1.1, 198.51.100.1:4711", [PROXY], "198.51.100.1:4711"),
    # Every hop trusted: the leftmost.
    ("10.0.0.1", "10.0.0.3, 10.0.0.2", [PROXY], "10.0.0.3"),
    # An empty or blank header from a trusted proxy: the proxy itself.
    ("10.0.0.1", "", [PROXY], "10.0.0.1"),
    ("10.0.0.1", None, [PROXY], "10.0.0.1"),
    ("10.0.0.1", " , ,", [PROXY], "10.0.0.1"),
    # IPv6, and several networks.
    ("2001:db8::1", "198.51.100.1", ["2001:db8::/32"], "198.51.100.1"),
    ("192.168.1.1", "2001:db8:ffff::7, 10.0.0.2", [PROXY, "192.168.0.0/16"], "2001:db8:ffff::7"),
    # A peer that isn't an address (a test client's name) is never a trusted proxy.
    ("testclient", "198.51.100.1", [PROXY], "testclient"),
])
def test_whose_address_counts(peer, forwarded, trusted, expected):
    assert client_ip(peer, forwarded, nets(*trusted)) == expected


def test_no_peer_is_unknown():
    assert client_ip(None, "198.51.100.1", nets(PROXY)) == "unknown"
    assert client_ip(None, None, []) == "unknown"


def test_trusted_networks_may_be_any_iterable():
    assert client_ip("10.0.0.1", "198.51.100.1", (n for n in nets(PROXY))) == "198.51.100.1"


# --- through the app ----------------------------------------------------------------------------------


def from_address(app, address: str, **kwargs) -> TestClient:
    """A test client whose requests come from ``address``. Starlette 0.40,
    the floor, has no ``TestClient(client=...)``, so the app is wrapped."""

    async def wrapped(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = {**scope, "client": (address, 50000)}
        await app(scope, receive, send)

    return TestClient(wrapped, **kwargs)


def limited_harness(tmp_path, *, proxies=(), burst=2, **overrides):
    raw = {"rate_limits": {"per_ip": {"per_minute": 1, "burst": burst},
                           "per_client": {"per_minute": 6000, "burst": 1000}}, **overrides}
    if proxies:
        raw["trusted_proxies"] = list(proxies)
    return Harness(tmp_path, overrides=raw)


def post(http, headers=None):
    """A refresh with a garbage token: 400 when let through, 429 when limited."""
    body = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": "gir_x", "client_id": "web"})
    return http.post("/token", content=body, headers={"Content-Type": "application/x-www-form-urlencoded",
                                                      **(headers or {})})


def statuses(http, n, forwarded=None):
    return [post(http, {"X-Forwarded-For": forwarded} if forwarded else None).status_code for _ in range(n)]


def test_trusted_proxies_parse_addresses_and_networks(tmp_path):
    raw = _raw()
    raw["trusted_proxies"] = ["10.0.0.1", "10.1.0.0/16", "2001:db8::/32", "192.168.1.7/24"]
    config = parse_config(raw, base_dir=tmp_path)
    assert [str(n) for n in config.trusted_proxies] == ["10.0.0.1/32", "10.1.0.0/16", "2001:db8::/32", "192.168.1.0/24"]
    raw["trusted_proxies"] = "10.0.0.1"
    with pytest.raises(ConfigError, match="trusted_proxies must be a list"):
        parse_config(raw, base_dir=tmp_path)


def test_without_trusted_proxies_a_forwarded_header_buys_no_new_bucket(tmp_path):
    h = limited_harness(tmp_path)
    app = create_app(h.issuer)
    http = from_address(app, "203.0.113.7")
    codes = [post(http, {"X-Forwarded-For": f"198.51.100.{i}"}).status_code for i in range(4)]
    assert codes == [400, 400, 429, 429]


def test_behind_a_trusted_proxy_each_client_has_its_own_bucket(tmp_path):
    h = limited_harness(tmp_path, proxies=["10.0.0.0/8"])
    app = create_app(h.issuer)
    proxy = from_address(app, "10.0.0.1")
    assert statuses(proxy, 3, "198.51.100.1") == [400, 400, 429]
    assert statuses(proxy, 3, "198.51.100.2") == [400, 400, 429], "another client behind the same proxy"
    assert statuses(proxy, 1, "198.51.100.1") == [429]
    assert statuses(proxy, 3) == [400, 400, 429], "no header: the proxy's own bucket"


def test_a_client_cant_spoof_its_way_past_a_trusted_proxy(tmp_path):
    """The proxy appends the address it saw; anything left of it the client wrote."""
    h = limited_harness(tmp_path, proxies=["10.0.0.0/8"])
    proxy = from_address(create_app(h.issuer), "10.0.0.1")
    codes = [post(proxy, {"X-Forwarded-For": f"192.0.2.{i}, 10.9.9.9, 198.51.100.1, 10.0.0.2"}).status_code
             for i in range(4)]
    assert codes == [400, 400, 429, 429]


def test_a_direct_caller_cant_pose_as_a_trusted_proxy(tmp_path):
    h = limited_harness(tmp_path, proxies=["10.0.0.0/8"])
    app = create_app(h.issuer)
    direct = from_address(app, "203.0.113.7")
    codes = [post(direct, {"X-Forwarded-For": f"198.51.100.{i}, 10.0.0.2"}).status_code for i in range(4)]
    assert codes == [400, 400, 429, 429]
    behind = from_address(app, "10.0.0.1")
    assert statuses(behind, 1, "203.0.113.7") == [429], "the same caller through the proxy: the same bucket"


def test_a_forwarded_header_the_client_sent_as_its_own_line_doesnt_count(tmp_path):
    """Repeated header lines are one list, in order (RFC 9110 §5.3), so a proxy
    that adds its own line, as HAProxy's option forwardfor does, is still the
    hop that counts."""
    h = limited_harness(tmp_path, proxies=["10.0.0.0/8"])
    proxy = from_address(create_app(h.issuer), "10.0.0.1")
    form = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": "gir_x", "client_id": "web"})
    codes = []
    for i in range(4):
        headers = [("Content-Type", "application/x-www-form-urlencoded"),
                   ("X-Forwarded-For", f"192.0.2.{i}"),       # the client's own
                   ("X-Forwarded-For", "198.51.100.1")]      # the proxy's
        codes.append(proxy.post("/token", content=form, headers=headers).status_code)
    assert codes == [400, 400, 429, 429]


def test_an_ipv4_proxy_seen_on_a_dual_stack_listener_is_still_trusted():
    trusted = [ipaddress.ip_network("10.0.0.0/8")]
    assert client_ip("::ffff:10.0.0.5", "192.0.2.9", trusted) == "192.0.2.9"
    assert client_ip("::ffff:192.0.2.1", "198.51.100.7", trusted) == "::ffff:192.0.2.1"
    assert client_ip("::ffff:10.0.0.5", "192.0.2.9, ::ffff:10.0.0.6", trusted) == "192.0.2.9"


def test_the_limit_is_per_endpoint_family_not_per_path(tmp_path):
    """/token, /revoke and /introspect share the IP's bucket."""
    h = limited_harness(tmp_path, burst=3)
    http = from_address(create_app(h.issuer), "203.0.113.7")
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert http.post("/revoke", content="token=x&client_id=web", headers=form).status_code == 200
    assert http.post("/introspect", content="token=x", headers=form).status_code == 401
    assert post(http).status_code == 400
    assert post(http).status_code == 429
    refused = http.post("/revoke", content="token=x&client_id=web", headers=form)
    assert refused.status_code == 429 and refused.json()["error"] == "temporarily_unavailable"
    assert refused.headers["cache-control"] == "no-store" and int(refused.headers["retry-after"]) >= 1


def test_the_client_a_signed_assertion_claims_has_a_bucket(tmp_path):
    """A form with no client_id is counted against the client its assertion names."""
    h = Harness(tmp_path, overrides={"rate_limits": {"per_ip": {"per_minute": 6000, "burst": 1000},
                                                     "per_client": {"per_minute": 1, "burst": 2}}})
    from .server_support import ASSERTION

    def call(assertion):
        return h.post("/token", {"grant_type": "client_credentials", "client_assertion_type": ASSERTION,
                                 "client_assertion": assertion, "resource": "https://api.example.com"})

    assert [call(h.assertion("billing")).status_code for _ in range(3)] == [200, 200, 429]
    # A malformed assertion names no client, so it is only counted per IP, and refused as it would be.
    assert [call("not.a-jwt").status_code for _ in range(3)] == [401, 401, 401]


def test_an_agent_is_counted_by_the_client_its_actor_token_names(tmp_path):
    h = Harness(tmp_path, overrides={"rate_limits": {"per_ip": {"per_minute": 6000, "burst": 1000},
                                                     "per_client": {"per_minute": 1, "burst": 2}}})
    from .server_support import MCP

    access = h.sign_in().json()["access_token"]
    codes = [h.agent_exchange(access, resource=MCP).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_the_sign_in_pages_are_limited_per_ip_with_an_html_page(tmp_path):
    raw = authorize_overrides(rate_limits={"per_ip": {"per_minute": 1, "burst": 2},
                                           "per_client": {"per_minute": 6000, "burst": 1000}},
                              trusted_proxies=["10.0.0.0/8"])
    h = Harness(tmp_path, overrides=raw)
    app = create_app(h.issuer)
    proxy = from_address(app, "10.0.0.1", base_url="https://localhost:9100")
    codes = [proxy.get("/authorize", headers={"X-Forwarded-For": "198.51.100.1"}).status_code for _ in range(3)]
    assert codes == [400, 400, 429]
    refused = proxy.get("/authorize", headers={"X-Forwarded-For": "198.51.100.1"})
    assert refused.status_code == 429 and "text/html" in refused.headers["content-type"]
    assert "Too many requests" in refused.text and int(refused.headers["retry-after"]) >= 1
    other = proxy.get("/authorize", headers={"X-Forwarded-For": "198.51.100.2"})
    assert other.status_code != 429, "another client behind the proxy isn't held back"
