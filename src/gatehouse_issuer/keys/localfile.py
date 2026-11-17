"""The default key backend: one JSON file holding every key, private halves included.

The file is written atomically (a temporary file renamed over the old one),
created with mode 0600, and refused at load when anyone but its owner can
read it. Treat it like the private key it is: mount it as a secret, or put
it in a cloud secret manager and mount that. For a key that never leaves a
KMS, use :mod:`gatehouse_issuer.keys.gcpkms` (``keys.gcp_kms`` in the config).
"""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization

from . import ALGORITHM, KeyRecord, es256_sign, generate_es256, jwk_thumbprint, public_jwk

__all__ = ["KeyFileError", "LocalFileKeyBackend"]

_FORMAT = 1


class KeyFileError(RuntimeError):
    """The key file is missing, unreadable, malformed or too open."""


class LocalFileKeyBackend:
    """Keys in a local file. Reloads on its own when another process (the
    CLI's ``keys rotate``) rewrites the file."""

    def __init__(self, path: str | os.PathLike[str], *, check_interval: float = 1.0) -> None:
        self.path = Path(path).expanduser()
        self._check_interval = check_interval
        self._lock = threading.RLock()
        self._loaded_stamp: tuple[int, int] | None = None
        self._last_check = 0.0
        self._records: list[KeyRecord] = []
        self._private: dict[str, Any] = {}
        self._load()

    # --- creating the file -----------------------------------------------------------

    @classmethod
    def initialise(cls, path: str | os.PathLike[str], *, now: int | None = None) -> LocalFileKeyBackend:
        """Create a key file with one key that signs at once. Refuses to
        overwrite an existing file."""
        target = Path(path).expanduser()
        if target.exists():
            raise KeyFileError(f"{target} already exists; use `keys rotate` to add a key")
        target.parent.mkdir(parents=True, exist_ok=True)
        when = int(time.time()) if now is None else now
        _write(target, {"format": _FORMAT, "keys": [_new_entry(when, when)]})
        return cls(target)

    # --- KeyBackend ---------------------------------------------------------------------

    def records(self) -> list[KeyRecord]:
        self._maybe_reload()
        with self._lock:
            return list(self._records)

    def sign(self, kid: str, data: bytes) -> bytes:
        self._maybe_reload()
        with self._lock:
            key = self._private.get(kid)
        if key is None:
            raise KeyError(f"no private key for kid {kid}")
        return es256_sign(key, data)

    def create(self, *, now: int, activate_at: int) -> KeyRecord:
        entry = _new_entry(now, activate_at)
        self._rewrite(lambda keys: [*keys, entry])
        return next(r for r in self._records if r.kid == entry["kid"])

    def revoke(self, kid: str, *, now: int) -> None:
        def mark(keys: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if not any(entry["kid"] == kid for entry in keys):
                raise KeyError(kid)
            return [{**entry, "revoked_at": now} if entry["kid"] == kid else entry for entry in keys]

        self._rewrite(mark)

    def remove(self, kid: str) -> None:
        self._rewrite(lambda keys: [entry for entry in keys if entry["kid"] != kid])

    # --- internals -------------------------------------------------------------------------

    def _rewrite(self, change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> None:
        """Read the file, replace its key list with ``change(keys)``, write it back and reload, under the lock."""
        with self._lock:
            document = self._read()
            document["keys"] = change(document["keys"])
            _write(self.path, document)
            self._load()

    def _maybe_reload(self) -> None:
        now = time.monotonic()
        if now - self._last_check < self._check_interval:
            return
        self._last_check = now
        try:
            st = self.path.stat()
        except OSError:
            return  # keep what we have; the next check tries again
        if (st.st_mtime_ns, st.st_size) != self._loaded_stamp:
            try:
                self._load()
            except KeyFileError as exc:
                # A half-edited or broken file must not take signing down:
                # keep the last good keys and say so.
                sys.stderr.write(f"gatehouse-issuer: keeping the last good keys: {exc}\n")

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            raise KeyFileError(f"no key file at {self.path}; run `gatehouse-issuer keys init`")
        _check_permissions(self.path)
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise KeyFileError(f"{self.path} is not a readable key file ({type(exc).__name__})") from None
        if not isinstance(document, dict) or document.get("format") != _FORMAT or not isinstance(document.get("keys"), list):
            raise KeyFileError(f"{self.path} is not a gatehouse-issuer key file (format {_FORMAT})")
        return document

    def _load(self) -> None:
        with self._lock:
            st = self.path.stat() if self.path.exists() else None
            document = self._read()
            records, private = [], {}
            for entry in document["keys"]:
                try:
                    key = serialization.load_pem_private_key(entry["private_key_pem"].encode("ascii"), password=None)
                    jwk = public_jwk(key)
                    kid = jwk_thumbprint(jwk)
                    if entry["kid"] != kid or entry.get("alg") != ALGORITHM:
                        raise ValueError("kid or alg doesn't match the key")
                    record = KeyRecord(
                        kid=kid,
                        alg=ALGORITHM,
                        public_jwk=jwk,
                        created_at=int(entry["created_at"]),
                        activate_at=int(entry["activate_at"]),
                        revoked_at=None if entry.get("revoked_at") is None else int(entry["revoked_at"]),
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise KeyFileError(f"{self.path}: a key entry is malformed ({type(exc).__name__})") from None
                records.append(record)
                private[kid] = key
            if len(private) != len(records):
                raise KeyFileError(f"{self.path}: duplicate kid")
            self._records, self._private = records, private
            self._loaded_stamp = None if st is None else (st.st_mtime_ns, st.st_size)


def _new_entry(now: int, activate_at: int) -> dict[str, Any]:
    key = generate_es256()
    pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    return {
        "kid": jwk_thumbprint(public_jwk(key)),
        "alg": ALGORITHM,
        "created_at": now,
        "activate_at": activate_at,
        "revoked_at": None,
        "private_key_pem": pem,
    }


def _check_permissions(path: Path) -> None:
    if os.name != "posix":
        return
    mode = path.stat().st_mode
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeyFileError(f"{path} is readable by others (mode {stat.S_IMODE(mode):o}); chmod 600 it")


def _write(path: Path, document: dict[str, Any]) -> None:
    """Atomic: write a 0600 temporary file beside the target, then rename."""
    fd, tmp = tempfile.mkstemp(prefix=".keys-", dir=str(path.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(document, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
