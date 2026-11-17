"""Signing keys in Google Cloud KMS (decision B20): the private key never
leaves KMS. ``pip install 'gatehouse-issuer[gcp-kms]'``.

::

    keys:
      gcp_kms: projects/my-project/locations/europe-west1/keyRings/issuer/cryptoKeys/access-tokens

The CryptoKey must be ``ASYMMETRIC_SIGN`` with ``EC_SIGN_P256_SHA256``, or
the issuer refuses to start. Each of the ring's keys is one of its key
versions. The timestamps the ring works from (created, activates,
revoked) and the ``kid`` → version map live in the issuer's store, so every
replica agrees without coordinating, as with the key file.

The issuer talks to KMS's REST API through ``google-auth`` (Application
Default Credentials: the Cloud Run service account, workload identity, or
``gcloud auth application-default login``), not the gRPC client. Signing
needs ``roles/cloudkms.signerVerifier`` and reading public keys
``roles/cloudkms.publicKeyViewer``; ``keys init``, ``rotate``, ``revoke`` and
``prune`` also need ``roles/cloudkms.admin`` on the key, so run those with
an operator's credentials, not the serving account's.

Every signature is checked: CRC32C both ways (Google's integrity check),
the response names the version asked for, and the signature verifies
against the version's public key before a token carries it.
"""

from __future__ import annotations

import base64
import hashlib
import re
import threading
import time
from typing import Any, Callable, Mapping, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from . import ALGORITHM, KeyRecord, jwk_thumbprint, public_jwk

__all__ = ["KMS_KEY_NAME", "GcpKmsKeyBackend", "KmsError", "KeyRecordStore", "crc32c"]

KMS_KEY_NAME = re.compile(r"projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+")
API = "https://cloudkms.googleapis.com/v1/"
SCOPE = "https://www.googleapis.com/auth/cloudkms"


class KmsError(RuntimeError):
    """KMS refused, failed, or answered something that doesn't check out."""


class KeyRecordStore(Protocol):
    """Where the ring's timestamps live: the issuer's store."""

    def key_records(self) -> list[dict[str, Any]]: ...

    def put_key_record(self, kid: str, record: Mapping[str, Any], *, created_at: int) -> None: ...

    def delete_key_record(self, kid: str) -> None: ...


# --- CRC32C (Castagnoli), for KMS's integrity fields -------------------------------------------

_TABLE = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ 0x82F63B78 if _c & 1 else _c >> 1
    _TABLE.append(_c)


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class GcpKmsKeyBackend:
    def __init__(
        self,
        key_name: str,
        *,
        records: KeyRecordStore,
        session: Any,
        cache_seconds: float = 1.0,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not KMS_KEY_NAME.fullmatch(key_name):
            raise KmsError("keys.gcp_kms must be projects/P/locations/L/keyRings/R/cryptoKeys/K")
        self.key_name = key_name
        self._store = records
        self._session = session
        self._cache_seconds = cache_seconds
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._cached: tuple[float, list[dict[str, Any]]] | None = None
        self._public: dict[str, ec.EllipticCurvePublicKey] = {}
        key = self._call("GET", key_name)
        algorithm = (key.get("versionTemplate") or {}).get("algorithm")
        if key.get("purpose") != "ASYMMETRIC_SIGN" or algorithm != "EC_SIGN_P256_SHA256":
            raise KmsError(f"{key_name} must be ASYMMETRIC_SIGN with EC_SIGN_P256_SHA256 "
                           f"(it's {key.get('purpose')} / {algorithm})")

    @classmethod
    def connect(cls, key_name: str, *, records: KeyRecordStore, **kwargs: Any) -> GcpKmsKeyBackend:
        """With Application Default Credentials."""
        try:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession
        except ImportError:  # pragma: no cover - the extra is the documented way in
            raise KmsError("the GCP KMS key backend needs pip install 'gatehouse-issuer[gcp-kms]'") from None
        credentials, _ = google.auth.default(scopes=[SCOPE])
        return cls(key_name, records=records, session=AuthorizedSession(credentials), **kwargs)

    # --- talking to KMS --------------------------------------------------------------------

    def _call(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> dict[str, Any]:
        url = API + path
        for attempt in (1, 2):
            try:
                response = self._session.request(method, url, json=body, timeout=10)
            except Exception as exc:  # noqa: BLE001 - any transport failure is a KMS failure
                if attempt == 2:
                    raise KmsError(f"couldn't reach Cloud KMS ({type(exc).__name__})") from None
                self._sleep(0.2)
                continue
            status = response.status_code
            if status in (429, 500, 502, 503, 504) and attempt == 1:
                self._sleep(0.2)
                continue
            if status != 200:
                try:
                    message = response.json().get("error", {}).get("message", "")
                except ValueError:
                    message = ""
                raise KmsError(f"Cloud KMS answered HTTP {status} for {method} {path.rsplit('/', 2)[-1]}: "
                               f"{message[:200]}")
            try:
                return response.json()
            except ValueError:
                raise KmsError("Cloud KMS sent something that isn't JSON") from None
        raise KmsError("Cloud KMS didn't answer")  # pragma: no cover

    def _public_key(self, version: str) -> ec.EllipticCurvePublicKey:
        cached = self._public.get(version)
        if cached is not None:
            return cached
        answer = self._call("GET", version + "/publicKey")
        pem = answer.get("pem", "")
        if "pemCrc32c" in answer and int(answer["pemCrc32c"]) != crc32c(pem.encode()):
            raise KmsError("the public key from Cloud KMS failed its CRC32C check")
        if answer.get("algorithm") != "EC_SIGN_P256_SHA256":
            raise KmsError("the key version isn't EC_SIGN_P256_SHA256")
        key = serialization.load_pem_public_key(pem.encode())
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            raise KmsError("the key version isn't a P-256 key")
        self._public[version] = key
        return key

    # --- the records -------------------------------------------------------------------------

    def _rows(self) -> list[dict[str, Any]]:
        with self._lock:
            now = self._clock()
            if self._cached is not None and now - self._cached[0] < self._cache_seconds:
                return self._cached[1]
            rows = self._store.key_records()
            self._cached = (now, rows)
            return rows

    def _forget(self) -> None:
        with self._lock:
            self._cached = None

    def _row(self, kid: str) -> dict[str, Any]:
        for row in self._rows():
            if row["kid"] == kid:
                return row
        self._forget()
        for row in self._rows():
            if row["kid"] == kid:
                return row
        raise KeyError(kid)

    # --- KeyBackend ----------------------------------------------------------------------------

    def records(self) -> list[KeyRecord]:
        return [KeyRecord(kid=r["kid"], alg=r["alg"], public_jwk=r["public_jwk"], created_at=r["created_at"],
                          activate_at=r["activate_at"], revoked_at=r.get("revoked_at")) for r in self._rows()]

    def sign(self, kid: str, data: bytes) -> bytes:
        row = self._row(kid)
        if row.get("revoked_at") is not None:
            raise KeyError(f"{kid} is revoked")
        version = row["version"]
        digest = hashlib.sha256(data).digest()
        answer = self._call("POST", version + ":asymmetricSign",
                            {"digest": {"sha256": _b64(digest)}, "digestCrc32c": str(crc32c(digest))})
        if answer.get("name") != version:
            raise KmsError("Cloud KMS signed with a different key version than asked")
        if answer.get("verifiedDigestCrc32c") is not True:
            raise KmsError("Cloud KMS didn't confirm the digest's CRC32C")
        try:
            der = base64.b64decode(answer["signature"], validate=True)
        except (KeyError, ValueError, TypeError):
            raise KmsError("Cloud KMS sent no usable signature") from None
        if "signatureCrc32c" not in answer or int(answer["signatureCrc32c"]) != crc32c(der):
            raise KmsError("the signature from Cloud KMS failed its CRC32C check")
        try:
            self._public_key(version).verify(der, data, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise KmsError("the signature from Cloud KMS doesn't verify") from None
        r, s = decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def create(self, *, now: int, activate_at: int) -> KeyRecord:
        made = self._call("POST", self.key_name + "/cryptoKeyVersions", {})
        version = made.get("name", "")
        if not version.startswith(self.key_name + "/cryptoKeyVersions/"):
            raise KmsError("Cloud KMS made a key version under another key")
        state = made.get("state")
        deadline = self._clock() + 60
        while state != "ENABLED":
            if state not in ("PENDING_GENERATION", "PENDING_IMPORT") or self._clock() > deadline:
                raise KmsError(f"the new key version is {state}, not ENABLED")
            self._sleep(0.5)
            state = self._call("GET", version).get("state")
        jwk = public_jwk(self._public_key(version))
        record = {"kid": jwk_thumbprint(jwk), "alg": ALGORITHM, "public_jwk": jwk, "created_at": now,
                  "activate_at": activate_at, "revoked_at": None, "version": version}
        self._store.put_key_record(record["kid"], record, created_at=now)
        self._forget()
        return next(r for r in self.records() if r.kid == record["kid"])

    def revoke(self, kid: str, *, now: int) -> None:
        """Out of the JWKS and out of signing at once (the store), then the
        key version is disabled in KMS so nothing can sign with it."""
        row = dict(self._row(kid))
        row["revoked_at"] = now
        self._store.put_key_record(kid, row, created_at=row["created_at"])
        self._forget()
        self._call("PATCH", row["version"] + "?updateMask=state", {"state": "DISABLED"})

    def remove(self, kid: str) -> None:
        row = self._row(kid)
        self._call("POST", row["version"] + ":destroy", {})
        self._store.delete_key_record(kid)
        self._forget()
