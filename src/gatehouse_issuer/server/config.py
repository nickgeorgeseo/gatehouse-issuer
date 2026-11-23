"""The issuer's YAML config.

```yaml
issuer: https://auth.example.com
upstream:
  firebase: my-firebase-project      # or  oidc: <issuer URL> + client_id: ...,  or  dev: true
  session_claims: [agreement_version]
audiences: [https://agent.example.com, https://mcp.example.com]
clients:   {web: {type: public, audiences: [https://agent.example.com]}}
agents:    {support-bot: {audience: ..., resources: [...], ceiling: [...], needs_user_pin: [...], jwk: {...}}}
groups:    {buyers: [buyer-basic]}
permission_sets: {buyer-basic: ["order.own.read", "-order.own.read.cost", "order.own.cancel"]}
members:   [{id: alice, sub_from_upstream: firebase-uid-123, groups: [buyers], org: acme}]
```

With ``membership: store``, ``new_members: {groups: [...], email_domains:
[...], org_from_claim: ...}`` lets users join at their first sign-in.

Everything else has a secure default. Relative paths are relative to the
config file. With ``--dev``, the default key file and SQLite store live in
``<data_dir>/dev/``, so nothing dev mode generated (its signing key, sessions
begun with the fake identity provider's tokens) is used outside it. The
directory sections (``audiences``, ``clients``,
``agents``, ``groups``, ``permission_sets``, ``members``, ``new_members``) reload when the
file changes; the rest needs a restart.
"""

from __future__ import annotations

import importlib
import ipaddress
import os
import re
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Mapping

import yaml

from .._http import is_secure_url
from ..claims import MAX_TOKEN_BYTES
from .membership import Directory, parse_directory
from .schema_import import SchemaSource, parse_schema_sources
from .values import ConfigError, mapping, only, strings, whole_number
from .ratelimit import Limit

__all__ = [
    "ConfigError",
    "ConfigSource",
    "CookieSettings",
    "IssuerConfig",
    "LoginSettings",
    "RateLimits",
    "RevocationSettings",
    "TokenSettings",
    "UpstreamSettings",
    "load_config",
    "parse_config",
]

DIRECTORY_KEYS = (
    "audiences", "clients", "agents", "groups", "permission_sets", "members", "scopes", "client_metadata", "authorize",
    "membership", "policy", "resources", "new_members",
)
TOP_KEYS = (
    "issuer", "data_dir", "keys", "store", "tokens", "upstream", "admission", "audit",
    "rate_limits", "trusted_proxies", "cookies", "revocations", "admin_ui", "access_requests", "schema_sources",
    *DIRECTORY_KEYS,
)


@dataclass(frozen=True)
class TokenSettings:
    access_seconds: int = 300
    agent_seconds: int = 300
    refresh_idle_seconds: int = 3600
    session_max_seconds: int = 30 * 86400
    refresh_grace_seconds: int = 5
    leeway_seconds: int = 30
    max_bytes: int = MAX_TOKEN_BYTES

    @property
    def longest_valid_seconds(self) -> int:
        """The longest an access token can still pass a validator: the longest lifetime, plus leeway."""
        return max(self.access_seconds, self.agent_seconds) + self.leeway_seconds

    def check(self) -> None:
        if not 60 <= self.access_seconds <= 3600:
            raise ConfigError("tokens.access_seconds must be between 60 and 3600")
        if not 30 <= self.agent_seconds <= self.access_seconds:
            raise ConfigError("tokens.agent_seconds must be between 30 and access_seconds")
        if not 60 <= self.refresh_idle_seconds <= self.session_max_seconds:
            raise ConfigError("tokens.refresh_idle_seconds must be at least 60 and at most session_max_seconds")
        if not 0 <= self.refresh_grace_seconds <= 60:
            raise ConfigError("tokens.refresh_grace_seconds must be between 0 and 60")
        if not 0 <= self.leeway_seconds <= 300:
            raise ConfigError("tokens.leeway_seconds must be between 0 and 300")
        if not 1024 <= self.max_bytes <= 16 * 1024:
            raise ConfigError("tokens.max_bytes must be between 1024 and 16384")


@dataclass(frozen=True)
class LoginSettings:
    """How ``/authorize`` signs a user in at the upstream (decision B14).

    - ``oidc``: the issuer is the provider's OIDC client and sends the
      browser there. It authenticates with ``private_key_file``
      (``private_key_jwt``) or ``client_secret_file``.
    - ``handoff``: a sign-in page you host (``handoff_url``) signs the user
      in, Firebase for example, and posts the ID token back.
    - ``dev``: the ``--dev`` sign-in form.

    Only file paths are kept here, never the secrets themselves.
    """

    kind: str
    client_id: str | None = None
    private_key_file: Path | None = None
    client_secret_file: Path | None = None
    scopes: tuple[str, ...] = ("openid",)
    handoff_url: str | None = None


@dataclass(frozen=True)
class UpstreamSettings:
    kind: str  # "oidc", "firebase" or "dev"
    issuer: str | None = None
    client_id: str | None = None
    algorithms: tuple[str, ...] = ("RS256", "ES256", "PS256")
    session_claims: tuple[str, ...] = ()
    key_file: Path | None = None
    login: LoginSettings | None = None
    """``None``: no sign-in at ``/authorize``, which is then off."""


@dataclass(frozen=True)
class CookieSettings:
    """Cookie mode (decisions B18, B25): the public clients that may use
    ``/cookie/*``, and the origins accepted when a browser sends no
    ``Sec-Fetch-Site``. Empty ``clients``: cookie mode is off."""

    clients: frozenset[str] = frozenset()
    origins: tuple[str, ...] = ()

    @property
    def enabled(self) -> bool:
        return bool(self.clients)


@dataclass(frozen=True)
class RevocationSettings:
    """The revocation list at ``/revocations`` (decisions B32 to B35), for
    validators in strict mode. Off by default."""

    enabled: bool = False


@dataclass(frozen=True)
class RateLimits:
    per_ip: Limit = Limit(per_minute=60, burst=30)
    per_client: Limit = Limit(per_minute=120, burst=60)


@dataclass(frozen=True)
class IssuerConfig:
    issuer: str
    data_dir: Path
    keys_file: Path
    jwks_cache_seconds: int
    sqlite_path: Path
    tokens: TokenSettings
    upstream: UpstreamSettings
    admission: tuple[Callable[..., Any], ...]
    admission_names: tuple[str, ...]
    audit_jsonl: str
    rate_limits: RateLimits
    trusted_proxies: tuple[Any, ...]
    directory: Directory
    dev: bool
    source: Path | None = None
    cookies: CookieSettings = CookieSettings()
    revocations: RevocationSettings = RevocationSettings()
    admin_ui: bool = False
    """The admin UI at ``/admin/ui/`` (decisions B41 to B43, B48, B49)."""
    access_requests: bool = False
    """Keep sign-ins refused for having no member entry, for an admin to
    approve (decisions B58 to B64)."""
    kms_key: str | None = None
    """``keys.gcp_kms``: signing keys are Cloud KMS key versions (B20)."""
    postgres_dsn: str | None = None
    """``store.postgres``: the store is Postgres, not SQLite (B20)."""
    store_schema: str | None = None
    schema_sources: Mapping[str, SchemaSource] = field(default_factory=lambda: MappingProxyType({}))
    """Databases whose schemas the admin portal may read into the catalog (B56)."""

    @property
    def token_endpoint(self) -> str:
        return self.issuer.rstrip("/") + "/token"

    @property
    def retain_seconds(self) -> int:
        """How long a superseded signing key stays published."""
        return self.tokens.longest_valid_seconds


def _check_issuer(value: Any, dev: bool) -> str:
    if not isinstance(value, str) or not value:
        raise ConfigError("issuer: the issuer's public URL is required, e.g. https://auth.example.com")
    parts = urllib.parse.urlsplit(value)
    if parts.query or parts.fragment or value.endswith("/"):
        raise ConfigError("issuer: no query, fragment or trailing slash")
    if is_secure_url(value, dev=dev):
        return value
    raise ConfigError("issuer must be https (http only to localhost, or with --dev)")


def _secret_file(value: Any, base: Path, where: str) -> Path:
    import stat

    if not isinstance(value, str) or not value:
        raise ConfigError(f"{where} must be a path")
    path = Path(value).expanduser()
    path = path if path.is_absolute() else base / path
    try:
        mode = path.stat().st_mode
    except OSError:
        raise ConfigError(f"{where}: no file at {path}") from None
    if not stat.S_ISREG(mode):
        raise ConfigError(f"{where}: {path} isn't a file")
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ConfigError(f"{where}: {path} is readable by others (mode {stat.S_IMODE(mode):o}); chmod 600 it")
    return path


def _handoff_url(value: Any, dev: bool, where: str) -> str:
    if isinstance(value, str) and not urllib.parse.urlsplit(value).fragment and is_secure_url(value, dev=dev):
        return value
    raise ConfigError(f"{where} must be the https URL of your sign-in page (http only to localhost, or with --dev)")


def _login(raw: Any, kind: str, client_id: str | None, base: Path, dev: bool) -> LoginSettings | None:
    if kind == "dev":
        if raw is not None:
            raise ConfigError("upstream.login: the dev upstream signs in with its own form; leave login out")
        return LoginSettings("dev")
    if raw is None:
        return None
    where = "upstream.login"
    section = mapping(raw, where)
    if "handoff" in section:
        only(section, {"handoff"}, where)
        return LoginSettings("handoff", handoff_url=_handoff_url(section["handoff"], dev, f"{where}.handoff"))
    if kind == "firebase":
        raise ConfigError(
            f"{where}: Firebase has no authorize endpoint for other servers; use handoff: <your sign-in page>"
        )
    only(section, {"client_id", "private_key_file", "client_secret_file", "scopes"}, where)
    login_client = section.get("client_id", client_id)
    if not isinstance(login_client, str) or not login_client:
        raise ConfigError(f"{where}.client_id must be the issuer's client ID at the provider")
    given = [k for k in ("private_key_file", "client_secret_file") if k in section]
    if len(given) != 1:
        raise ConfigError(
            f"{where}: give exactly one of private_key_file (private_key_jwt, preferred) or client_secret_file"
        )
    scopes = tuple(dict.fromkeys(strings(section.get("scopes"), f"{where}.scopes"))) or ("openid",)
    if "openid" not in scopes:
        raise ConfigError(f"{where}.scopes must include openid")
    return LoginSettings(
        "oidc", client_id=login_client,
        private_key_file=_secret_file(section["private_key_file"], base, f"{where}.private_key_file")
        if "private_key_file" in section else None,
        client_secret_file=_secret_file(section["client_secret_file"], base, f"{where}.client_secret_file")
        if "client_secret_file" in section else None,
        scopes=scopes,
    )


def _upstream(raw: Any, base: Path, data_dir: Path, dev: bool) -> UpstreamSettings:
    section = mapping(raw, "upstream")
    only(section, {"oidc", "client_id", "firebase", "dev", "algorithms", "session_claims", "login"}, "upstream")
    kinds = [k for k in ("oidc", "firebase", "dev") if k in section]
    if len(kinds) != 1:
        raise ConfigError("upstream: give exactly one of oidc, firebase or dev")
    session_claims = tuple(strings(section.get("session_claims"), "upstream.session_claims"))
    kind = kinds[0]
    if kind == "dev":
        if section["dev"] is not True and not isinstance(section["dev"], dict):
            raise ConfigError("upstream.dev must be true")
        if not dev:
            raise ConfigError("upstream.dev is the fake identity provider: it only runs with --dev (dev=True in code)")
        return UpstreamSettings("dev", session_claims=session_claims, key_file=data_dir / "dev-upstream-keys.json",
                                login=_login(section.get("login"), "dev", None, base, dev))
    if kind == "firebase":
        project = section["firebase"]
        if not isinstance(project, str) or not project:
            raise ConfigError("upstream.firebase must be the Firebase project ID")
        return UpstreamSettings(
            "firebase", issuer=f"https://securetoken.google.com/{project}", client_id=project,
            algorithms=("RS256",), session_claims=session_claims,
            login=_login(section.get("login"), "firebase", project, base, dev),
        )
    issuer = section["oidc"]
    if not isinstance(issuer, str) or not is_secure_url(issuer):
        raise ConfigError("upstream.oidc must be the identity provider's https issuer URL")
    client_id = section.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise ConfigError("upstream.client_id is required: the audience the provider puts in its ID tokens")
    algorithms = tuple(strings(section.get("algorithms"), "upstream.algorithms")) or ("RS256", "ES256", "PS256")
    for alg in algorithms:
        if alg not in ("RS256", "ES256", "PS256"):
            raise ConfigError(f"upstream.algorithms: {alg!r} isn't allowed (RS256, ES256 or PS256 only)")
    return UpstreamSettings("oidc", issuer=issuer.rstrip("/"), client_id=client_id, algorithms=algorithms,
                            session_claims=session_claims,
                            login=_login(section.get("login"), "oidc", client_id, base, dev))


def _origin_of(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


def _revocations(raw: Any) -> RevocationSettings:
    section = mapping(raw, "revocations")
    only(section, {"enabled"}, "revocations")
    enabled = section.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("revocations.enabled must be true or false")
    return RevocationSettings(enabled)


def _admin_ui(raw: Any, issuer: str, directory: Directory, upstream: UpstreamSettings) -> tuple[bool, Directory]:
    """``admin_ui: true`` turns on the admin UI. It needs the admin API's
    audience, Secure cookies, and a way to sign admins in at ``/authorize``.
    Its client is built in, first-party, and lives 30 minutes idle and 12
    hours at most (B49)."""
    if raw is None or raw is False:
        return False, directory
    if raw is not True:
        raise ConfigError("admin_ui must be true or false")
    from .admin import admin_audience
    from .membership import ADMIN_UI_CLIENT, ClientTokens, PublicClient

    audience = admin_audience(issuer)
    if audience not in directory.audiences:
        raise ConfigError(f"admin_ui: add {audience} to audiences (the admin API the UI signs in to)")
    if upstream.login is None:
        raise ConfigError("admin_ui: set upstream.login, so admins can sign in at /authorize")
    client = PublicClient(
        ADMIN_UI_CLIENT, audiences=frozenset({audience}), scopes=frozenset(),
        redirect_uris=(issuer.rstrip("/") + "/admin/ui/callback",), first_party=True, name="gatehouse-issuer admin",
        tokens=ClientTokens(refresh_idle_seconds=30 * 60, session_max_seconds=12 * 3600),
    )
    import dataclasses
    from types import MappingProxyType

    return True, dataclasses.replace(directory, clients=MappingProxyType({**directory.clients, ADMIN_UI_CLIENT: client}))


def _access_requests(raw: Any, admin_ui: bool) -> bool:
    """``access_requests: true`` keeps the sign-ins B3 refuses (an upstream
    identity no member entry matches) for an admin to approve in the portal
    or the admin API (B58 to B64). Off by default: it keeps personal data
    about people who aren't members."""
    if raw is None or raw is False:
        return False
    if raw is not True:
        raise ConfigError("access_requests must be true or false")
    if not admin_ui:
        raise ConfigError("access_requests: needs admin_ui: true, where admins approve them")
    return True


def _cookies(raw: Any, issuer: str, directory: Directory) -> CookieSettings:
    from .membership import PublicClient

    section = mapping(raw, "cookies")
    only(section, {"clients", "origins"}, "cookies")
    clients = strings(section.get("clients"), "cookies.clients")
    from .membership import RESERVED_CLIENT_IDS

    for client_id in clients:
        if client_id in RESERVED_CLIENT_IDS:
            raise ConfigError(f"cookies.clients: {client_id!r} is the admin UI's own client")
        if not isinstance(directory.client(client_id), PublicClient):
            raise ConfigError(f"cookies.clients: {client_id!r} isn't a public client in clients:")
    origins = []
    for origin in strings(section.get("origins"), "cookies.origins"):
        parts = urllib.parse.urlsplit(origin)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.path or parts.query or parts.fragment:
            raise ConfigError(f"cookies.origins: {origin!r} must be an origin, scheme://host[:port], with no path")
        origins.append(origin.lower())
    if clients:
        origins = list(dict.fromkeys([_origin_of(issuer), *origins]))
    return CookieSettings(frozenset(clients), tuple(origins))


def _hooks(raw: Any) -> tuple[tuple[Callable[..., Any], ...], tuple[str, ...]]:
    names = strings(raw, "admission")
    hooks = []
    for name in names:
        module_name, _, attr = name.partition(":")
        if not module_name or not attr:
            raise ConfigError(f"admission: {name!r} must be module:function")
        try:
            hook = getattr(importlib.import_module(module_name), attr)
        except (ImportError, AttributeError) as exc:
            raise ConfigError(f"admission: can't load {name!r} ({type(exc).__name__})") from None
        if not callable(hook):
            raise ConfigError(f"admission: {name!r} isn't callable")
        hooks.append(hook)
    return tuple(hooks), tuple(names)


def parse_config(raw: Any, *, base_dir: Path, dev: bool = False, source: Path | None = None) -> IssuerConfig:
    raw = mapping(raw, "the config")
    only(raw, TOP_KEYS, "the config")
    issuer = _check_issuer(raw.get("issuer"), dev)

    def path(value: Any, default: Path) -> Path:
        if value is None:
            return default
        if not isinstance(value, str) or not value:
            raise ConfigError("paths must be strings")
        p = Path(value).expanduser()
        return p if p.is_absolute() else base_dir / p

    # The container sets GATEHOUSE_ISSUER_DATA_DIR, so a read-only mounted
    # config still has somewhere writable for keys and the session store.
    default_data = os.environ.get("GATEHOUSE_ISSUER_DATA_DIR")
    data_dir = path(raw.get("data_dir"), Path(default_data) if default_data else base_dir / ".gatehouse-issuer")
    if dev:
        data_dir = data_dir / "dev"

    keys = mapping(raw.get("keys"), "keys")
    only(keys, {"file", "jwks_cache_seconds", "gcp_kms"}, "keys")
    kms_key = keys.get("gcp_kms")
    if kms_key is not None:
        from ..keys.gcpkms import KMS_KEY_NAME

        if "file" in keys:
            raise ConfigError("keys: give file or gcp_kms, not both")
        if not isinstance(kms_key, str) or not KMS_KEY_NAME.fullmatch(kms_key):
            raise ConfigError("keys.gcp_kms must be projects/P/locations/L/keyRings/R/cryptoKeys/K")
    jwks_cache = whole_number(keys, "jwks_cache_seconds", 300, "keys")
    if not 60 <= jwks_cache <= 3600:
        raise ConfigError("keys.jwks_cache_seconds must be between 60 and 3600")

    store = mapping(raw.get("store"), "store")
    only(store, {"sqlite", "postgres", "schema"}, "store")
    postgres = store.get("postgres")
    if postgres is not None:
        from .postgres import dsn_has_password

        if "sqlite" in store:
            raise ConfigError("store: give sqlite or postgres, not both")
        if not isinstance(postgres, str) or not postgres:
            raise ConfigError("store.postgres must be a Postgres connection string")
        if dsn_has_password(postgres):
            raise ConfigError("store.postgres: keep the password out of the config; use PGPASSWORD, ~/.pgpass or IAM")
    schema = store.get("schema")
    if schema is not None:
        if postgres is None:
            raise ConfigError("store.schema is for the Postgres store")
        if not isinstance(schema, str) or not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", schema):
            raise ConfigError("store.schema must be a lower-case SQL identifier")

    t = mapping(raw.get("tokens"), "tokens")
    only(t, TokenSettings.__dataclass_fields__, "tokens")
    tokens = TokenSettings(**{k: whole_number(t, k, getattr(TokenSettings, k), "tokens") for k in TokenSettings.__dataclass_fields__})
    tokens.check()

    audit = mapping(raw.get("audit"), "audit")
    only(audit, {"jsonl"}, "audit")
    audit_jsonl = audit.get("jsonl", "-")
    if not isinstance(audit_jsonl, str) or not audit_jsonl:
        raise ConfigError("audit.jsonl must be a path, or - for stdout")
    if audit_jsonl != "-":
        audit_jsonl = str(path(audit_jsonl, base_dir))

    limits = mapping(raw.get("rate_limits"), "rate_limits")
    only(limits, {"per_ip", "per_client"}, "rate_limits")
    parsed_limits = {}
    for key in ("per_ip", "per_client"):
        if key in limits:
            where = f"rate_limits.{key}"
            entry = mapping(limits[key], where)
            only(entry, {"per_minute", "burst"}, where)
            for field in ("per_minute", "burst"):
                if field not in entry:
                    raise ConfigError(f"{where}.{field} is required")
            per_minute, burst = entry["per_minute"], entry["burst"]
            # As strict as the rest of the config: no "5", no 2.7, no true (B78).
            if type(per_minute) not in (int, float) or not per_minute > 0 or per_minute == float("inf"):
                raise ConfigError(f"{where}.per_minute must be a positive number of requests a minute")
            if type(burst) is not int or burst < 1:
                raise ConfigError(f"{where}.burst must be a whole number, at least 1")
            parsed_limits[key] = Limit(float(per_minute), burst)
    rate_limits = RateLimits(**parsed_limits)

    proxies = []
    for value in strings(raw.get("trusted_proxies"), "trusted_proxies"):
        try:
            proxies.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ConfigError(f"trusted_proxies: {value!r} is not an address or network") from None

    hooks, hook_names = _hooks(raw.get("admission"))
    directory = parse_directory(raw, issuer=issuer)
    upstream = _upstream(raw.get("upstream"), base_dir, data_dir, dev)
    admin_ui, directory = _admin_ui(raw.get("admin_ui"), issuer, directory, upstream)

    return IssuerConfig(
        issuer=issuer,
        data_dir=data_dir,
        keys_file=path(keys.get("file"), data_dir / "keys.json"),
        jwks_cache_seconds=jwks_cache,
        sqlite_path=path(store.get("sqlite"), data_dir / "issuer.db"),
        tokens=tokens,
        upstream=upstream,
        admission=hooks,
        admission_names=hook_names,
        audit_jsonl=audit_jsonl,
        rate_limits=rate_limits,
        trusted_proxies=tuple(proxies),
        directory=directory,
        dev=dev,
        source=source,
        cookies=_cookies(raw.get("cookies"), issuer, directory),
        revocations=_revocations(raw.get("revocations")),
        admin_ui=admin_ui,
        access_requests=_access_requests(raw.get("access_requests"), admin_ui),
        postgres_dsn=postgres,
        store_schema=schema,
        kms_key=kms_key,
        schema_sources=MappingProxyType(dict(parse_schema_sources(raw.get("schema_sources"), base_dir))),
    )


def read_yaml(path: Path) -> Any:
    """A YAML file's contents; ``ConfigError`` if it can't be read or parsed."""
    try:
        with open(path, encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except OSError as exc:
        raise ConfigError(f"can't read {path} ({type(exc).__name__})") from None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ConfigError(f"{path} isn't valid YAML{where}") from None


def load_config(path: str | os.PathLike[str], *, dev: bool = False) -> IssuerConfig:
    source = Path(path).expanduser().resolve()
    return parse_config(read_yaml(source), base_dir=source.parent, dev=dev, source=source)


class ConfigSource:
    """The live directory. Re-reads the file when it changes (checked at
    most every ``check_interval`` seconds). A file that no longer parses
    keeps the last good directory in force, and ``on_error`` hears why."""

    def __init__(
        self,
        config: IssuerConfig,
        *,
        check_interval: float = 2.0,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self.config = config
        self._directory = config.directory
        self._check_interval = check_interval
        self._on_error = on_error
        self._lock = threading.Lock()
        self._last_check = time.monotonic()
        self._stamp = self._stat()
        self.check: Callable[[Directory], str | None] | None = None
        """Run on each reloaded directory: a reason refuses the reload (B74)."""

    def _stat(self) -> tuple[int, int] | None:
        if self.config.source is None:
            return None
        try:
            st = self.config.source.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def directory(self) -> Directory:
        if self.config.source is None:
            return self._directory
        now = time.monotonic()
        if now - self._last_check < self._check_interval:
            return self._directory
        with self._lock:
            self._last_check = now
            stamp = self._stat()
            if stamp is None or stamp == self._stamp:
                return self._directory
            self._stamp = stamp
            try:
                fresh = load_config(self.config.source, dev=self.config.dev)
            except ConfigError as exc:
                message = f"config reload failed, keeping the last good directory: {exc}"
                sys.stderr.write(f"gatehouse-issuer: {message}\n")
                if self._on_error:
                    self._on_error(str(exc))
                return self._directory
            switched = [key for key, attr in (("membership", "members_in_store"), ("policy", "policy_in_store"))
                        if getattr(fresh.directory, attr) != getattr(self.config.directory, attr)]
            if switched:
                # Where members and policy live is chosen when the issuer starts; a
                # directory that says otherwise would mix the two (B54).
                reason = f"{' and '.join(switched)}: changed; restart the issuer to apply it"
                sys.stderr.write(f"gatehouse-issuer: config reload refused, keeping the last good directory: "
                                 f"{reason}\n")
                if self._on_error:
                    self._on_error(reason)
                return self._directory
            problem = self.check(fresh.directory) if self.check else None
            if problem:
                sys.stderr.write(f"gatehouse-issuer: config reload refused, keeping the last good directory: "
                                 f"{problem}\n")
                if self._on_error:
                    self._on_error(problem)
                return self._directory
            changed = [k for k in TOP_KEYS if k not in DIRECTORY_KEYS and _settings(fresh, k) != _settings(self.config, k)]
            if changed:
                sys.stderr.write(
                    "gatehouse-issuer: reloaded the directory; restart to apply changes to "
                    + ", ".join(changed) + "\n"
                )
            self._directory = fresh.directory
            return self._directory


#: The parsed settings each top-level key that needs a restart becomes.
_SETTINGS = {
    "keys": ("keys_file", "kms_key", "jwks_cache_seconds"),
    "store": ("sqlite_path", "postgres_dsn", "store_schema"),
    "audit": ("audit_jsonl",),
    "admission": ("admission_names",),
    "schema_sources": ("schema_sources",),
}


def _settings(config: IssuerConfig, key: str) -> tuple[Any, ...]:
    return tuple(getattr(config, name, None) for name in _SETTINGS.get(key, (key,)))
