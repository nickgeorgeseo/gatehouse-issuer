"""The issuer server. ``pip install gatehouse-issuer[server]``.

From the command line: ``gatehouse-issuer serve --config issuer.yaml``. In
your own ASGI app::

    from gatehouse_issuer.server import CallableSink, build_issuer, create_app, load_config

    issuer = build_issuer(
        load_config("issuer.yaml"),            # dev=True for the fake identity provider
        audit=CallableSink(my_logger.info),    # default: JSON lines on stdout
        hooks=[agreement_v3],                  # admission hooks, as well as the config's
    )
    app = create_app(issuer)

Every piece :func:`build_issuer` wires from the config can be passed in
instead: ``store=`` (a :class:`SessionStore` and :class:`AuthorizationStore`,
see :mod:`.store`), ``upstream=`` (an :class:`Upstream`), ``audit=`` (an
:class:`AuditSink`). Nothing is a module-level singleton, so one process can
run several issuers.
"""

from __future__ import annotations

import sys
from typing import Any, Sequence

from ..keys import KeyBackend, KeyRing
from ..keys.localfile import KeyFileError, LocalFileKeyBackend
from .admission import Admit, Hook, Reject
from .app import create_app
from .audit import AuditSink, CallableSink, JsonlSink
from .config import ConfigError, IssuerConfig, load_config, parse_config
from .issuer import Issuer
from .store import AuthorizationStore, SessionStore, SqliteStore, SqlStore
from .upstream import Upstream
from .upstream.dev import DevUpstream
from .upstream.firebase import FirebaseUpstream
from .upstream.oidc import OidcUpstream

__all__ = [
    "Admit",
    "AuditSink",
    "AuthorizationStore",
    "CallableSink",
    "ConfigError",
    "Hook",
    "Issuer",
    "IssuerConfig",
    "JsonlSink",
    "Reject",
    "SessionStore",
    "SqliteStore",
    "Upstream",
    "build_issuer",
    "create_app",
    "key_ring",
    "load_config",
    "parse_config",
    "store_for",
    "upstream_for",
]


def key_ring(config: IssuerConfig, *, store: Any = None) -> KeyRing:
    """The config's signing keys: Cloud KMS key versions with ``keys.gcp_kms``
    (their timestamps in ``store``, decision B20), else the key file. In dev
    mode a missing key file is generated; otherwise it must exist
    (``gatehouse-issuer keys init``)."""
    backend: KeyBackend
    if config.kms_key is not None:
        from ..keys.gcpkms import GcpKmsKeyBackend  # an optional extra

        backend = GcpKmsKeyBackend.connect(config.kms_key, records=store if store is not None else store_for(config))
    elif config.keys_file.exists():
        backend = LocalFileKeyBackend(config.keys_file)
    elif config.dev:
        backend = LocalFileKeyBackend.initialise(config.keys_file)
    else:
        raise KeyFileError(f"no key file at {config.keys_file}; run `gatehouse-issuer keys init --config ...` first")
    return KeyRing(backend, retain_seconds=config.retain_seconds, publish_lead_seconds=config.jwks_cache_seconds)


def store_for(config: IssuerConfig) -> SqlStore:
    """The store the config names: SQLite by default, or Postgres (B20)."""
    if config.postgres_dsn is not None:
        from .postgres import PostgresStore  # an optional extra

        return PostgresStore(config.postgres_dsn, schema=config.store_schema)
    return SqliteStore(config.sqlite_path)


def upstream_for(config: IssuerConfig) -> Upstream:
    """The identity provider the config names: OIDC, Firebase, or the dev fake."""
    settings = config.upstream
    leeway = config.tokens.leeway_seconds
    if settings.kind == "dev":
        assert config.dev and settings.key_file is not None
        return DevUpstream(settings.key_file, leeway=leeway)
    if settings.kind == "firebase":
        assert settings.client_id is not None
        return FirebaseUpstream(settings.client_id, leeway=leeway)
    assert settings.issuer is not None and settings.client_id is not None
    return OidcUpstream(settings.issuer, settings.client_id, algorithms=settings.algorithms, leeway=leeway)


def build_issuer(
    config: IssuerConfig,
    *,
    audit: AuditSink | None = None,
    hooks: Sequence[Hook] | None = None,
    upstream: Upstream | None = None,
    store: Any = None,
    **kwargs: Any,
) -> Issuer:
    """An issuer wired from its config: the signing keys, the store, the
    upstream and the audit sink it names. Pass any of ``audit``, ``upstream``
    or ``store`` to use your own instead, and ``hooks`` to add admission
    hooks in code as well as by import path. Other keyword arguments go to
    :class:`Issuer` (``clock=``, ``grants=``, ...)."""
    if config.dev:
        sys.stderr.write(
            "gatehouse-issuer: DEV MODE. Tokens are marked dev and refused by validators that aren't in dev mode.\n"
        )
    store = store if store is not None else store_for(config)
    return Issuer(
        config,
        keys=key_ring(config, store=store),
        sessions=store,
        upstream=upstream or upstream_for(config),
        audit=audit or JsonlSink(config.audit_jsonl),
        hooks=list(config.admission) + list(hooks or []),
        **kwargs,
    )
