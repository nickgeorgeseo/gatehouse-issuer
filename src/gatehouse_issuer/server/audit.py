"""The issuer's audit trail: one JSON line per issuance, refresh, exchange,
revocation and refusal.

Events carry the identifiers that let you join them to a service's own logs
(``jti``, ``sid``, ``sub``, ``client_id``, ``act``) and never a token: the
fields are written from a fixed list, so a token can't reach the sink by
accident. Same spirit as mcp-gatehouse's audit log.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import datetime, timezone
from typing import IO, Any, Callable, Mapping, Protocol, runtime_checkable

__all__ = ["AuditSink", "CallableSink", "JsonlSink", "event"]

#: Every field an event may have. Anything else is dropped before writing.
FIELDS = (
    "ts",
    "event",
    "outcome",
    "grant",
    "reason",
    "jti",
    "sid",
    "sub",
    "client_id",
    "act",
    "aud",
    "scope",
    "subject_client_id",
    "subject_jti",
    "authorization_details",
    "pinned_by",
    "needs_user_pin",
    "kid",
    "by",
    "count",
    "revision",
    "dev",
)


@runtime_checkable
class AuditSink(Protocol):
    def write(self, record: Mapping[str, Any]) -> None: ...


def event(name: str, **fields: Any) -> dict[str, Any]:
    """Build an event with only the allowed fields, dropping empty ones."""
    record: dict[str, Any] = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": name}
    for key in FIELDS[2:]:
        value = fields.get(key)
        if value is not None and value != "" and value != []:
            record[key] = value
    unknown = set(fields) - set(FIELDS)
    if unknown:
        raise ValueError(f"unknown audit fields: {sorted(unknown)}")
    return record


class JsonlSink:
    """Append JSON lines to a file, or to stdout by default."""

    def __init__(self, path: str | os.PathLike[str] | None = None, *, stream: IO[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._own = False
        if path is not None and str(path) != "-":
            self._stream: IO[str] = open(os.path.expanduser(path), "a", encoding="utf-8")
            self._own = True
        else:
            self._stream = stream or sys.stdout

    def write(self, record: Mapping[str, Any]) -> None:
        line = json.dumps(dict(record), ensure_ascii=False, separators=(", ", ": ")) + "\n"
        with self._lock:
            try:
                self._stream.write(line)
                self._stream.flush()
            except (OSError, ValueError) as exc:
                # The trail must not take /token down, and must not vanish.
                sys.stderr.write(f"gatehouse-issuer: audit sink failed ({type(exc).__name__}): {line}")

    def close(self) -> None:
        if self._own:
            self._stream.close()


class CallableSink:
    """Hand each event to a function: a queue, the logging module, OpenTelemetry."""

    def __init__(self, fn: Callable[[Mapping[str, Any]], Any]) -> None:
        self._fn = fn

    def write(self, record: Mapping[str, Any]) -> None:
        try:
            self._fn(dict(record))
        except Exception as exc:  # noqa: BLE001 - a sink must never fail a request
            sys.stderr.write(f"gatehouse-issuer: audit sink failed ({type(exc).__name__}): {json.dumps(dict(record))}\n")
