"""Strict parsing for the JWS parts this package reads (decisions B30, B31).

The Python and JavaScript validators parse exactly the same way, so a token
(or a JWKS, a revocation list, a permission-set document) that one accepts,
the other accepts too:

- **base64url** as RFC 7515 §2 has it: the URL-safe alphabet, no padding,
  and canonical, with the unused bits zero (RFC 4648 §3.5);
- **JSON** as I-JSON (RFC 7493): UTF-8, no lone surrogates and no duplicate
  member names. On top of that, every number is an integer written without
  a fraction or exponent, within ±(2**53 - 1), and nesting goes at most
  :data:`MAX_DEPTH` deep. Nothing this package reads needs more.

The standard library's decoders are lenient here: ``urlsafe_b64decode``
accepts ``+`` and ``/`` and drops characters outside the alphabet, and
``json.loads`` accepts ``NaN`` and keeps the last of duplicate names. None
of that let a token be forged (the signature covers the raw text), but it
let the two validators disagree on tokens the issuer never mints.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

__all__ = ["ES256", "FORBIDDEN_HEADERS", "MAX_DEPTH", "MAX_SAFE_INTEGER", "Malformed", "ascii_lower", "b64url_decode",
           "b64url_encode", "es256_ok", "loads", "loads_object"]

MAX_SAFE_INTEGER = 2**53 - 1
MAX_DEPTH = 16

ES256 = "ES256"
#: Header parameters that would let a JWS name its own key or extensions: refused in everything read here.
FORBIDDEN_HEADERS = ("crit", "jwk", "jku", "x5u", "x5c")

_B64URL = re.compile(r"[A-Za-z0-9_-]*")


class Malformed(ValueError):
    """The input isn't strict base64url or strict JSON."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    if not isinstance(segment, str) or not _B64URL.fullmatch(segment) or len(segment) % 4 == 1:
        raise Malformed("not base64url")
    raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if b64url_encode(raw) != segment:
        raise Malformed("not canonical base64url")
    return raw


def _no_float(text: str) -> Any:
    raise Malformed("numbers must be integers")


def _integer(text: str) -> int:
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:
        raise Malformed("integer out of range")
    return value


def _no_constant(name: str) -> Any:
    raise Malformed("not JSON")


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in pairs:
        if name in out:
            raise Malformed("duplicate member name")
        out[name] = value
    return out


def _check(value: Any, depth: int) -> None:
    if isinstance(value, (dict, list)):
        if depth > MAX_DEPTH:
            raise Malformed("nested too deeply")
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for name, item in items:
            if isinstance(name, str):
                _check_string(name)
            _check(item, depth + 1)
    elif isinstance(value, str):
        _check_string(value)


def _check_string(text: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise Malformed("lone surrogate") from None


def loads(raw: bytes) -> Any:
    """Parse ``raw`` as strict JSON (see the module docstring)."""
    try:
        text = raw.decode("utf-8")
        value = json.loads(text, parse_float=_no_float, parse_int=_integer, parse_constant=_no_constant,
                           object_pairs_hook=_object)
    except Malformed:
        raise
    except (ValueError, RecursionError):  # UnicodeDecodeError and JSONDecodeError are ValueErrors
        raise Malformed("not JSON") from None
    _check(value, 1)
    return value


def loads_object(raw: bytes) -> dict[str, Any]:
    value = loads(raw)
    if not isinstance(value, dict):
        raise Malformed("not a JSON object")
    return value


def ascii_lower(text: str) -> str | None:
    """``text`` lower-cased if it's ASCII, else None: header values such as
    ``typ`` compare case-insensitively in ASCII only (RFC 7515 §4.1.9)."""
    return text.lower() if text.isascii() else None


def es256_ok(key: Any, signing_input: bytes, signature: bytes) -> bool:
    """ES256 over the raw ``header.payload`` text: exactly 64 bytes of R‖S
    (RFC 7518 §3.4), with a P-256 public key (a ``PyJWK`` or the key itself)."""
    public = getattr(key, "key", key)
    if len(signature) != 64 or not isinstance(public, ec.EllipticCurvePublicKey):
        return False
    if not isinstance(public.curve, ec.SECP256R1):
        return False
    return bool(_ES256_VERIFIER.verify(signing_input, public, signature))


_ES256_VERIFIER = ECAlgorithm(ECAlgorithm.SHA256)
