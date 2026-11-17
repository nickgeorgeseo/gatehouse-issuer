"""The issuer server. ``pip install gatehouse-issuer[server]``.

::

    from gatehouse_issuer.server import build_issuer, create_app, load_config

    app = create_app(build_issuer(load_config("issuer.yaml")))

Or from the command line: ``gatehouse-issuer serve --config issuer.yaml``.
"""

from __future__ import annotations

import sys
from typing import Any, Sequence

from ..keys import KeyRing
from ..keys.localfile import KeyFileError, LocalFileKeyBackend
from .admission import Admit, Hook, Reject
from .app import create_app
from .audit import AuditSink, CallableSink, JsonlSink
from .config import ConfigError, IssuerConfig, load_config, parse_config
from .issuer import Issuer
from .sessions import SqliteSessionStore
from .upstream import Upstream
from .upstream.dev import DevUpstream
from .upstream.firebase import FirebaseUpstream
from .upstream.oidc import OidcUpstream

__all__ = [
    "Admit",
    "CallableSink",
    "ConfigError",
    "Issuer",
    "IssuerConfig",
    "JsonlSink",
    "Reject",
    "build_issuer",
    "create_app",
    "key_ring",
    "load_config",
    "store_for",
    "parse_config",
    "upstream_for",
]


def key_ring(config: IssuerConfig, *, create: bool = False, store: Any = None) -> KeyRing:
    """The config's key ring. With ``keys.gcp_kms`` the keys are Cloud KMS
    key versions, their timestamps in ``store`` (B20). Otherwise a key file:
    generated in dev mode, else it must exist (``gatehouse-issuer keys init``)."""
    if config.kms_key is not None:
        from ..keys.gcpkms import GcpKmsKeyBackend

        backend = GcpKmsKeyBackend.connect(config.kms_key, records=store if store is not None else store_for(config))
        return KeyRing(backend, retain_seconds=config.retain_seconds, publish_lead_seconds=config.jwks_cache_seconds)
    path = config.keys_file
    if not path.exists():
        if not (config.dev or create):
            raise KeyFileError(f"no key file at {path}; run `gatehouse-issuer keys init --config ...` first")
        backend = LocalFileKeyBackend.initialise(path)
    else:
        backend = LocalFileKeyBackend(path)
    return KeyRing(backend, retain_seconds=config.retain_seconds, publish_lead_seconds=config.jwks_cache_seconds)


def store_for(config: IssuerConfig) -> Any:
    """The store the config names: SQLite by default, or Postgres (B20)."""
    if config.postgres_dsn is not None:
        from .postgres import PostgresStore

        return PostgresStore(config.postgres_dsn, schema=config.store_schema)
    return SqliteSessionStore(config.sqlite_path)


def upstream_for(config: IssuerConfig) -> Upstream:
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
    **kwargs: Any,
) -> Issuer:
    """Wire an issuer from its config: the local key file, SQLite, the
    configured upstream and audit sink. Pass ``hooks`` to add admission
    hooks in code instead of (or as well as) by import path."""
    if config.dev:
        sys.stderr.write(
            "gatehouse-issuer: DEV MODE. Tokens are marked dev and refused by validators that aren't in dev mode.\n"
        )
    store = store_for(config)
    return Issuer(
        config,
        keys=key_ring(config, store=store),
        sessions=store,
        upstream=upstream or upstream_for(config),
        audit=audit or JsonlSink(config.audit_jsonl),
        hooks=list(config.admission) + list(hooks or []),
        **kwargs,
    )
