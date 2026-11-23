"""Signing keys: ES256, a ``kid`` on every key, and rotation with overlap.

Only the issuer holds private keys. Every other service gets the public
halves from ``/.well-known/jwks.json``.

A key's state follows from timestamps, so every replica reading the same
backend agrees without coordinating:

- **next**: published, not signing yet (``activate_at`` is in the future).
  A rotation publishes the new key at least one JWKS cache period before it
  signs, so every validator has it before the first token arrives.
- **signing**: the key with the latest ``activate_at`` that has passed.
- **retiring**: superseded, still published until the longest-lived token
  it signed has expired (``retain_seconds`` after its successor activated).
- **gone**: no longer published, and safe to prune.

A revoked key (emergency rotation) leaves the JWKS at once and never
signs again. Revoking the signing key without a newer one leaves the issuer
with no key to sign with: it refuses to issue rather than fall back to an
older key.

The private key never has to leave the backend: :meth:`KeyBackend.sign`
takes the bytes to sign, so a KMS or Vault backend fits the same protocol.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .._jose import ES256 as ALGORITHM
from .._jose import b64url_encode as b64url

__all__ = [
    "ALGORITHM",
    "KeyBackend",
    "KeyRecord",
    "KeyRing",
    "KeyStatus",
    "NoSigningKey",
    "b64url",
    "es256_sign",
    "generate_es256",
    "jwk_thumbprint",
    "jws_signing_input",
    "public_jwk",
    "raw_signature",
    "sign_jwt",
]


class NoSigningKey(RuntimeError):
    """There is no key the issuer may sign with right now."""


@dataclass(frozen=True)
class KeyRecord:
    """What the issuer knows about one key, private material aside."""

    kid: str
    alg: str
    public_jwk: Mapping[str, str]
    created_at: int
    activate_at: int
    revoked_at: int | None = None

    def jwks_entry(self) -> dict[str, str]:
        return {**self.public_jwk, "kid": self.kid, "alg": self.alg, "use": "sig"}


@runtime_checkable
class KeyBackend(Protocol):
    """Where keys live. ``LocalFileKeyBackend`` is the default; a KMS or
    Vault backend implements the same five methods."""

    def records(self) -> Sequence[KeyRecord]:
        """Every key the backend holds, revoked ones included, in the order
        they were created."""

    def sign(self, kid: str, data: bytes) -> bytes:
        """The raw JWS signature over ``data`` (for ES256, r ‖ s, 64 bytes)."""

    def create(self, *, now: int, activate_at: int) -> KeyRecord:
        """Make a new key that starts signing at ``activate_at``."""

    def revoke(self, kid: str, *, now: int) -> None:
        """Pull a key out of the JWKS and out of signing, at once."""

    def remove(self, kid: str) -> None:
        """Delete a key the ring has said is safe to prune."""


@dataclass(frozen=True)
class KeyStatus:
    kid: str
    state: str  # "next", "signing", "retiring", "gone", "revoked"
    activate_at: int
    retire_at: int | None
    """When it stopped (or will stop) signing, if a successor exists."""
    unpublish_at: int | None
    """When it leaves the JWKS, if known."""


@dataclass
class KeyRing:
    """The rotation policy over a backend.

    ``retain_seconds`` is how long a superseded key stays published: the
    longest access-token lifetime plus the validators' leeway.
    ``publish_lead_seconds`` is how long a new key is published before it
    signs: at least one JWKS cache period.
    """

    backend: KeyBackend
    retain_seconds: int
    publish_lead_seconds: int

    def __post_init__(self) -> None:
        if self.retain_seconds <= 0 or self.publish_lead_seconds < 0:
            raise ValueError("retain_seconds must be positive and publish_lead_seconds non-negative")

    # --- reading ---------------------------------------------------------------

    def _ordered(self) -> list[KeyRecord]:
        # A stable sort over creation order: of two keys activating in the
        # same second, the one created later wins.
        return sorted(self.backend.records(), key=lambda k: k.activate_at)

    def signer(self, now: int) -> KeyRecord:
        active = [k for k in self._ordered() if k.activate_at <= now]
        if not active:
            raise NoSigningKey("no key has activated yet")
        latest = active[-1]
        if latest.revoked_at is not None:
            # Never fall back to an older key: a revoked signer means rotate.
            raise NoSigningKey(f"the signing key {latest.kid} is revoked; run a rotation")
        return latest

    def status(self, now: int) -> list[KeyStatus]:
        keys = self._ordered()
        try:
            signing_kid = self.signer(now).kid
        except NoSigningKey:
            signing_kid = None
        out = []
        for i, key in enumerate(keys):
            # Keys are in activation order, so the next one is the successor.
            retire_at = keys[i + 1].activate_at if i + 1 < len(keys) else None
            successor = retire_at if retire_at is not None and retire_at <= now else None
            if key.revoked_at is not None:
                state, unpublish = "revoked", key.revoked_at
            elif key.activate_at > now:
                state, unpublish = "next", None
            elif key.kid == signing_kid:
                state, unpublish = "signing", (retire_at + self.retain_seconds) if retire_at else None
            else:
                assert successor is not None
                unpublish = successor + self.retain_seconds
                state = "retiring" if now < unpublish else "gone"
            out.append(KeyStatus(key.kid, state, key.activate_at, retire_at, unpublish))
        return out

    def published(self, now: int) -> list[KeyRecord]:
        by_kid = {k.kid: k for k in self.backend.records()}
        return [by_kid[s.kid] for s in self.status(now) if s.state in ("next", "signing", "retiring")]

    def jwks(self, now: int) -> dict[str, list[dict[str, str]]]:
        return {"keys": [k.jwks_entry() for k in self.published(now)]}

    # --- changing ----------------------------------------------------------------

    def rotate(self, now: int, *, immediate: bool = False) -> KeyRecord:
        """Add the next key. Normally it signs after ``publish_lead_seconds``;
        ``immediate`` (emergency rotation) makes it sign now, so validators
        that haven't refetched the JWKS reject new tokens until they do."""
        pending = [s for s in self.status(now) if s.state == "next"]
        if pending and not immediate:
            raise RuntimeError(f"a rotation is already pending: {pending[0].kid} signs at {pending[0].activate_at}")
        return self.backend.create(now=now, activate_at=now if immediate else now + self.publish_lead_seconds)

    def revoke(self, kid: str, now: int) -> None:
        if kid not in {k.kid for k in self.backend.records()}:
            raise KeyError(f"no key with kid {kid!r}: `keys list` shows them")
        self.backend.revoke(kid, now=now)

    def prune(self, now: int) -> list[str]:
        """Delete keys that left the JWKS and have a later-activated successor,
        so pruning can never change which key signs."""
        removed = []
        for status in self.status(now):
            has_successor = status.retire_at is not None and status.retire_at <= now
            if has_successor and status.state in ("gone", "revoked"):
                self.backend.remove(status.kid)
                removed.append(status.kid)
        return removed


# --- ES256 helpers ---------------------------------------------------------------


def generate_es256() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def public_jwk(private_or_public: Any) -> dict[str, str]:
    public = private_or_public.public_key() if hasattr(private_or_public, "public_key") else private_or_public
    numbers = public.public_numbers()
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": b64url(numbers.x.to_bytes(32, "big")),
        "y": b64url(numbers.y.to_bytes(32, "big")),
    }


def jwk_thumbprint(jwk: Mapping[str, str]) -> str:
    """RFC 7638: SHA-256 over the required members in lexicographic order."""
    if jwk.get("kty") == "EC":
        members = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    elif jwk.get("kty") == "RSA":
        members = {k: jwk[k] for k in ("e", "kty", "n")}
    else:
        raise ValueError(f"no thumbprint rule for kty {jwk.get('kty')!r}")
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("ascii")
    return b64url(hashlib.sha256(canonical).digest())


def raw_signature(der: bytes) -> bytes:
    """An ECDSA P-256 signature as JWS has it: 64 bytes of R‖S, from DER (RFC 7518 §3.4)."""
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def es256_sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
    return raw_signature(private_key.sign(data, ec.ECDSA(hashes.SHA256())))


def jws_signing_input(header: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    """``base64url(header) . base64url(payload)``, both compact JSON: what a JWS signature covers."""
    return (
        b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    )


def sign_jwt(header: Mapping[str, Any], payload: Mapping[str, Any], *, ring: KeyRing, now: int) -> str:
    """A compact JWS signed by the ring's current key. ``alg`` and ``kid``
    are set here and can't be overridden by ``header``."""
    key = ring.signer(now)
    signing_input = jws_signing_input({**header, "alg": key.alg, "kid": key.kid}, payload)
    signature = ring.backend.sign(key.kid, signing_input.encode("ascii"))
    return signing_input + "." + b64url(signature)
