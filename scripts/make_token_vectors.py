"""Write spec/token-vectors.json (spec/tokens.md section 5, decision B30).

    python scripts/make_token_vectors.py

Every run makes fresh throwaway keys and re-signs every token (ES256
signatures are randomised), so the output is committed, not rebuilt in CI.
No private key is kept. Each case is built to fail exactly the check it
names, or, for the ``order-`` cases, to fail two checks and show which one
spec/tokens.md section 4.2 puts first.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from gatehouse_issuer.keys import b64url, es256_sign, generate_es256, jwk_thumbprint, public_jwk  # noqa: E402
from gatehouse_issuer.permissions import PermissionSet  # noqa: E402
from gatehouse_issuer.permsets import document_version, encode_document  # noqa: E402

ISSUER = "https://auth.example.com"
MCP = "https://mcp.example.com/mcp"
API = "https://api.example.com"
NOW = 1_767_225_600  # 2026-01-01T00:00:00Z
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # the order of P-256
MAX_SAFE = 2**53 - 1

P256 = 2**256 - 2**224 + 2**192 + 2**96 - 1
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def _small_point() -> tuple[int, int]:
    """A point on P-256 with a small x, so x + p still fits in 32 bytes."""
    for x in range(1, 1000):
        rhs = (x**3 - 3 * x + _B) % P256
        y = pow(rhs, (P256 + 1) // 4, P256)
        if y * y % P256 == rhs:
            return x, y
    raise AssertionError("no small point")


SMALL_X, SMALL_Y = _small_point()

MAIN = generate_es256()
SECOND = generate_es256()
NO_USE = generate_es256()
OTHER = generate_es256()  # never published


def jwk(private: Any, **extra: Any) -> dict[str, Any]:
    public = public_jwk(private)
    return {**public, "kid": jwk_thumbprint(public), **extra}


MAIN_JWK = jwk(MAIN, use="sig", alg="ES256")
SECOND_JWK = jwk(SECOND, use="sig", alg="ES256")
NO_USE_JWK = jwk(NO_USE)
KIDS = {"main": MAIN_JWK["kid"], "second": SECOND_JWK["kid"], "no_use": NO_USE_JWK["kid"]}


def skipped(kid: str, base: Any = None, **fields: Any) -> dict[str, Any]:
    entry = {**public_jwk(base or generate_es256()), "kid": kid}
    entry.update(fields)
    return {k: v for k, v in entry.items() if v is not None}


JWKS = {
    "keys": [
        MAIN_JWK,
        SECOND_JWK,
        NO_USE_JWK,
        skipped("duplicate", base=MAIN),
        skipped("duplicate"),
        skipped("use-enc", base=MAIN, use="enc"),
        skipped("has-d", base=MAIN, d=b64url(b"\x01" * 32)),
        skipped("p-384", base=MAIN, crv="P-384"),
        skipped("alg-es384", base=MAIN, alg="ES384"),
        skipped("kty-rsa", kty="RSA", crv=None, x=None, y=None, n=b64url(b"\xc1" * 256), e="AQAB"),
        skipped("x-padded", base=MAIN, x=public_jwk(MAIN)["x"] + "="),
        skipped("x-31-bytes", x=b64url(b"\x07" * 31)),
        skipped("off-curve", x=b64url((1).to_bytes(32, "big")), y=b64url((1).to_bytes(32, "big"))),
        skipped("x-not-reduced", x=b64url((SMALL_X + P256).to_bytes(32, "big")), y=b64url(SMALL_Y.to_bytes(32, "big"))),
        {"kty": "EC", "crv": "P-256", **{k: public_jwk(MAIN)[k] for k in ("x", "y")}},
        "not an object",
    ]
}


def document(sets: dict[str, list[str]]) -> tuple[str, str]:
    body = encode_document({name: PermissionSet.from_claim(p) for name, p in sets.items()})
    return document_version(body), body.decode("utf-8")


SETS_A = {"buyer": ["order.*", "-order.own.read.cost"], "ops": ["invoice.org.read"], "admin": ["*"]}
V_A, DOC_A = document(SETS_A)
V_UNPUBLISHED, _ = document({"buyer": ["*"]})
V_MISMATCH, _ = document({"never": ["*"]})
# Documents that hash to their version but don't check out (spec/tokens.md section 4.5).
BAD_DOCS = {
    "perms-v-2": '{"perms_v":2,"permission_sets":{"buyer":["*"]}}',
    "bad-pattern": '{"perms_v":1,"permission_sets":{"buyer":["order.own"]}}',
    "duplicate-set": '{"perms_v":1,"permission_sets":{"buyer":["*"],"buyer":["order.*"]}}',
    "extra-member": '{"perms_v":1,"permission_sets":{"buyer":["*"]},"x":1}',
    "not-json": "buyer: ['*']",
}
PERMISSION_SETS = {V_A: DOC_A, V_MISMATCH: DOC_A,
                   **{document_version(body.encode()): body for body in BAD_DOCS.values()}}


def claims(**overrides: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "iss": ISSUER,
        "sub": "alice",
        "aud": MCP,
        "exp": NOW + 290,
        "iat": NOW - 10,
        "nbf": NOW - 10,
        "jti": "j-1",
        "client_id": "web",
        "sid": "s-1",
        "perms": ["order.own.read", "-order.own.read.cost"],
        "perms_v": 1,
    }
    for name, value in overrides.items():
        if value is ...:
            out.pop(name, None)
        else:
            out[name] = value
    return out


def header(**overrides: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"alg": "ES256", "typ": "at+jwt", "kid": KIDS["main"]}
    for name, value in overrides.items():
        if value is ...:
            out.pop(name, None)
        else:
            out[name] = value
    return out


def encode(value: Any) -> str:
    """A segment: bytes as they are, anything else as compact JSON."""
    if isinstance(value, bytes):
        return b64url(value)
    return b64url(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def token(h: Any = None, c: Any = None, *, key: Any = MAIN, signature: bytes | None = None, raw_header: str | None = None,
          raw_payload: str | None = None, raw_signature: str | None = None) -> str:
    head = raw_header if raw_header is not None else encode(header() if h is None else h)
    body = raw_payload if raw_payload is not None else encode(claims() if c is None else c)
    signing_input = f"{head}.{body}"
    if raw_signature is not None:
        return f"{signing_input}.{raw_signature}"
    sig = signature if signature is not None else es256_sign(key, signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(sig)}"


def rs(signing_input: str, key: Any = MAIN) -> tuple[int, int]:
    return decode_dss_signature(key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))


def with_signature(make: Any) -> str:
    """A token whose signature bytes are ``make(signing_input)``."""
    head, body = encode(header()), encode(claims())
    signing_input = f"{head}.{body}"
    return f"{signing_input}.{b64url(make(signing_input))}"


def nested(depth: int) -> Any:
    """``depth`` levels of arrays, counting this one."""
    value: Any = []
    for _ in range(depth - 1):
        value = [value]
    return value


def non_canonical(segment: str) -> str:
    """The same bytes, with unused bits set in the last character."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    unused = {2: 4, 3: 2}[len(segment) % 4]
    last = alphabet.index(segment[-1])
    return segment[:-1] + alphabet[last | ((1 << unused) - 1)]


CASES: list[dict[str, Any]] = []


def accept(id: str, tok: str, note: str, validator: dict[str, Any] | None = None, **verified: Any) -> None:
    case: dict[str, Any] = {"id": id, "token": tok}
    if validator:
        case["validator"] = validator
    case["expect"] = "accept"
    case["verified"] = verified
    case["note"] = note
    CASES.append(case)


def refuse(id: str, tok: str, reason: str, note: str, validator: dict[str, Any] | None = None) -> None:
    case: dict[str, Any] = {"id": id, "token": tok}
    if validator:
        case["validator"] = validator
    case.update(expect="refuse", reason=reason, note=note)
    CASES.append(case)


def build() -> None:
    base = {"subject": "alice", "client_id": "web", "audience": MCP, "session_id": "s-1", "token_id": "j-1",
            "expires_at": NOW + 290}

    # --- accepted -------------------------------------------------------------------------------------------------
    accept("accept-minimal", token(), "Every required claim, nothing else.", **base, issuer=ISSUER, scopes=[], org=None,
           act=None, agent=None, authorization_details=None, perms=["order.own.read", "-order.own.read.cost"], dev=False)
    details = [{"type": "order", "identifier": "4417", "actions": ["cancel"]}]
    accept("accept-every-claim",
           token(c=claims(scope="orders:read orders:write", org="acme", act={"sub": "agent:support-bot"},
                          authorization_details=details, client_id="support-bot")),
           "Every optional claim but dev.", **{**base, "client_id": "support-bot"}, scopes=["orders:read", "orders:write"],
           org="acme", act={"sub": "agent:support-bot"}, agent="agent:support-bot", authorization_details=details)
    accept("accept-aud-array", token(c=claims(aud=[API, MCP])), "An audience array naming this service.", audience=MCP)
    accept("accept-first-configured-audience", token(c=claims(aud=[MCP, API])),
           "With two configured audiences, the first one the token names is the match.",
           validator={"audience": [API, MCP]}, audience=API)
    accept("accept-typ-media-type", token(header(typ="application/at+jwt")), "The media-type form of typ (RFC 9068).")
    accept("accept-typ-ascii-case", token(header(typ="AT+JWT")), "typ ignores ASCII case.")
    accept("accept-extra-header-parameter", token(header(cty="x", note={"a": [1, 2]})),
           "Header parameters that aren't forbidden are ignored.")
    accept("accept-second-key", token(header(kid=KIDS["second"]), key=SECOND), "Signed by another published key.")
    accept("accept-key-without-use-or-alg", token(header(kid=KIDS["no_use"]), key=NO_USE),
           "A JWK without use or alg is usable for ES256.")
    head, body = encode(header()), encode(claims())
    r, s = rs(f"{head}.{body}")
    accept("accept-high-s", f"{head}.{body}." + b64url(r.to_bytes(32, "big") + (N - s).to_bytes(32, "big")),
           "ECDSA signatures are malleable; neither validator insists on low S.")
    accept("accept-empty-perms", token(c=claims(perms=[])), "An empty perms allows nothing, but the token is valid.",
           perms=[])
    accept("accept-dev-in-dev-mode", token(c=claims(dev=True)), "A dev validator accepts a dev token.",
           validator={"dev": True}, dev=True)
    accept("accept-dev-validator-normal-token", token(), "A dev validator still accepts a normal token.",
           validator={"dev": True}, dev=False)
    accept("accept-exp-inside-leeway", token(c=claims(iat=NOW - 400, nbf=NOW - 400, exp=NOW - 29)),
           "exp 29 s ago is inside the 30 s leeway.")
    accept("accept-nbf-inside-leeway", token(c=claims(iat=NOW - 10, nbf=NOW + 30, exp=NOW + 290)),
           "nbf 30 s ahead is inside the leeway.")
    accept("accept-iat-inside-leeway", token(c=claims(iat=NOW + 30, nbf=NOW, exp=NOW + 330)),
           "iat 30 s ahead is inside the leeway.")
    accept("accept-zero-leeway-boundary", token(c=claims(iat=NOW - 100, nbf=NOW, exp=NOW + 1)),
           "With no leeway, nbf may be now and exp must be after now.", validator={"leeway": 0})
    accept("accept-max-safe-integer", token(c=claims(exp=MAX_SAFE)), "2^53 - 1 is the largest integer allowed.",
           expires_at=MAX_SAFE)
    accept("accept-unicode-strings", token(c=claims(sub="ålice", org="ÄCME 😀", jti="j-😀")),
           "Strings may hold any Unicode, astral characters included.", subject="ålice", org="ÄCME 😀", token_id="j-😀")
    accept("accept-identifier-256-code-points",
           token(c=claims(authorization_details=[{"type": "order", "identifier": "😀" * 256}])),
           "An identifier of 256 code points (512 UTF-16 units) is at the limit.",
           authorization_details=[{"type": "order", "identifier": "😀" * 256}])
    accept("accept-scope-token-characters", token(c=claims(scope="a!#$%&'()*+,-./:;<=>?@[]^_`{|}~ b")),
           "Every character RFC 6749 allows in a scope token.", scopes=["a!#$%&'()*+,-./:;<=>?@[]^_`{|}~", "b"])
    accept("accept-nesting-16", token(header(note=nested(15))), "Nesting 16 deep, counting the header itself.")
    accept("accept-null-optional-claims", token(c=claims(scope=None, org=None, act=None)),
           "An optional claim that is null counts as absent: scope, org and act.", scopes=[], org=None, act=None,
           agent=None)
    accept("accept-details-null-members",
           token(c=claims(authorization_details=[{"type": "order", "identifier": None, "actions": None}])),
           "In authorization_details, a member that is null counts as absent.",
           authorization_details=[{"type": "order"}])
    accept("accept-escaped-names", token(raw_header=encode(b'{"\\u0061lg":"ES256","typ":"at+jwt","kid":"'
                                                           + KIDS["main"].encode() + b'"}')),
           "Member names are compared after escapes are decoded.")

    # --- 1 to 4: shape ---------------------------------------------------------------------------------------------
    refuse("empty-string", "", "not a token", "An empty string isn't a token.")
    refuse("non-ascii", "é.é.é", "malformed token", "A token is ASCII.")
    refuse("non-ascii-before-size", "é" * 16_385, "malformed token",
           "ASCII is checked before size, so lengths never depend on how a language counts characters.")
    refuse("too-large", "a" * 16_385, "token too large", "Over the default 16384.")
    refuse("too-large-configured", token(), "token too large", "Over a configured max_token_bytes.",
           validator={"max_token_bytes": 100})
    refuse("one-dot", "a.b", "malformed token", "Two segments.")
    refuse("three-dots", "a.b.c.d", "malformed token", "Four segments.")

    # --- 5: the header segment ---------------------------------------------------------------------------------------
    good_head = encode(header())
    refuse("header-plus", token(raw_header="+" + good_head[1:]), "malformed header", "+ isn't base64url.")
    refuse("header-slash", token(raw_header=good_head[:-1] + "/"), "malformed header", "/ isn't base64url.")
    padded = encode(header())
    padded += "=" * (-len(padded) % 4) or "===="
    refuse("header-padded", token(raw_header=padded), "malformed header", "Padding isn't allowed.")
    refuse("header-whitespace", token(raw_header=good_head[:10] + " " + good_head[10:]), "malformed header",
           "Whitespace inside a segment.")
    one_over = good_head
    while len(one_over) % 4 != 1:
        one_over += "A"
    refuse("header-length-mod-4-is-1", token(raw_header=one_over), "malformed header",
           "A length one more than a multiple of four can't be base64url.")
    odd = encode(json.dumps(header(pad="x")).encode())
    while len(odd) % 4 == 0:
        odd = encode(json.dumps(header(pad="x" * (len(odd) % 7 + 2))).encode())
    refuse("header-non-canonical", token(raw_header=non_canonical(odd)), "malformed header",
           "Unused bits set in the last character: the same bytes, but not canonical.")
    refuse("header-empty", token(raw_header=""), "malformed header", "An empty header.")
    refuse("header-not-json", token(raw_header=encode(b"{alg: ES256}")), "malformed header", "Not JSON.")
    refuse("header-array", token(raw_header=encode([header()])), "malformed header", "A JSON array, not an object.")
    refuse("header-duplicate-alg",
           token(raw_header=encode(b'{"alg":"none","alg":"ES256","typ":"at+jwt","kid":"' + KIDS["main"].encode() + b'"}')),
           "malformed header", "Duplicate member names, which some parsers would read as the last one.")
    refuse("header-duplicate-escaped",
           token(raw_header=encode(b'{"alg":"ES256","\\u0061lg":"ES256","typ":"at+jwt","kid":"' + KIDS["main"].encode()
                                   + b'"}')),
           "malformed header", "Duplicates are found after escapes are decoded.")
    refuse("header-nan", token(raw_header=encode(json.dumps({**header(), "n": float("nan")}).encode())),
           "malformed header", "NaN isn't JSON.")
    refuse("header-float", token(header(n=1.0)), "malformed header", "A number with a fraction.")
    refuse("header-exponent", token(raw_header=encode(json.dumps(header())[:-1].encode() + b',"n":1e3}')),
           "malformed header", "A number with an exponent.")
    refuse("header-big-integer", token(header(n=MAX_SAFE + 1)), "malformed header", "An integer past 2^53 - 1.")
    refuse("header-bom", token(raw_header=encode(b"\xef\xbb\xbf" + json.dumps(header()).encode())), "malformed header",
           "A byte-order mark.")
    refuse("header-not-utf8", token(raw_header=encode(json.dumps(header(note="x")).encode().replace(b'"x"', b'"\xff"'))),
           "malformed header", "Bytes that aren't UTF-8.")
    refuse("header-lone-surrogate",
           token(raw_header=encode(json.dumps(header(note="x")).encode().replace(b'"x"', b'"\\ud800"'))),
           "malformed header", "A lone surrogate, written as an escape.")
    refuse("header-encoded-surrogate",
           token(raw_header=encode(json.dumps(header(note="x")).encode().replace(b'"x"', b'"\xed\xa0\x80"'))),
           "malformed header", "A surrogate encoded in UTF-8 isn't UTF-8.")
    refuse("header-control-character",
           token(raw_header=encode(json.dumps(header(note="x")).encode().replace(b'"x"', b'"\x01"'))),
           "malformed header", "A raw control character in a string.")
    refuse("header-leading-zero", token(raw_header=encode(json.dumps(header())[:-1].encode() + b',"n":01}')),
           "malformed header", "A leading zero.")
    refuse("header-nesting-17", token(header(note=nested(16))), "malformed header", "Nesting 17 deep.")
    refuse("header-trailing-data", token(raw_header=encode(json.dumps(header()).encode() + b"{}")), "malformed header",
           "Data after the object.")

    # --- 6 to 9: the header's contents -------------------------------------------------------------------------------
    for name, alg in (("none", "none"), ("hs256", "HS256"), ("rs256", "RS256"), ("es384", "ES384"),
                      ("lower-case", "es256"), ("array", ["ES256"])):
        refuse(f"alg-{name}", token(header(alg=alg)), "algorithm not allowed", f"alg {json.dumps(alg)} isn't ES256.")
    refuse("alg-missing", token(header(alg=...)), "algorithm not allowed", "No alg.")
    for name, typ in (("missing", ...), ("jwt", "JWT"), ("id-token", "id_token"), ("trailing-space", "at+jwt "),
                      ("non-ascii", "at+jwţ"), ("number", 1)):
        refuse(f"typ-{name}", token(header(typ=typ)), "not an access token (typ)", f"typ {name}.")
    for name in ("crit", "jwk", "jku", "x5u", "x5c"):
        value = {"crit": ["exp"], "jwk": MAIN_JWK, "jku": "https://evil.example/jwks", "x5u": "https://evil.example/x5u",
                 "x5c": ["MII"]}[name]
        refuse(f"forbidden-{name}", token(header(**{name: value})), "forbidden header parameter", f"{name} is forbidden.")
    refuse("forbidden-crit-null", token(header(crit=None)), "forbidden header parameter",
           "crit is forbidden whatever its value.")
    refuse("kid-missing", token(header(kid=...)), "no kid", "No kid.")
    refuse("kid-empty", token(header(kid="")), "no kid", "An empty kid.")
    refuse("kid-number", token(header(kid=7)), "no kid", "A kid that isn't a string.")

    # --- 10: the key ---------------------------------------------------------------------------------------------------
    refuse("kid-unknown", token(header(kid="nope")), "unknown kid", "No published key has this kid.")
    for kid in ("duplicate", "use-enc", "has-d", "p-384", "alg-es384", "kty-rsa", "x-padded", "x-31-bytes", "off-curve",
                "x-not-reduced"):
        refuse(f"kid-skipped-{kid}", token(header(kid=kid)), "unknown kid", f"The JWKS entry {kid!r} is skipped.")

    # --- 11: the signature -----------------------------------------------------------------------------------------------
    refuse("signature-other-key", token(key=OTHER), "bad signature", "The main kid, signed by an unpublished key.")
    refuse("signature-second-key-main-kid", token(key=SECOND), "bad signature", "Signed by a published key, but not the one the kid names.")
    tampered = token()
    h, _, sig = tampered.split(".")
    refuse("signature-tampered-payload", f"{h}.{encode(claims(sub='mallory'))}.{sig}", "bad signature",
           "The payload changed after signing.")
    refuse("signature-63-bytes", with_signature(lambda si: es256_sign(MAIN, si.encode())[:63]), "bad signature",
           "63 bytes.")
    refuse("signature-65-bytes", with_signature(lambda si: es256_sign(MAIN, si.encode()) + b"\0"), "bad signature",
           "65 bytes.")
    refuse("signature-der", with_signature(lambda si: MAIN.sign(si.encode(), ec.ECDSA(hashes.SHA256()))), "bad signature",
           "A DER signature, not R‖S.")
    refuse("signature-empty", token(raw_signature=""), "bad signature", "No signature (alg none's shape).")
    refuse("signature-zero", with_signature(lambda si: b"\0" * 64), "bad signature", "r = s = 0.")
    refuse("signature-r-is-n",
           with_signature(lambda si: N.to_bytes(32, "big") + rs(si)[1].to_bytes(32, "big")), "bad signature",
           "r equal to the curve order.")
    good = token()
    refuse("signature-plus", good[:-1] + "+", "bad signature", "The signature segment isn't base64url.")
    refuse("signature-padded", good + "==", "bad signature", "A padded signature segment.")

    # --- 12: the payload segment -----------------------------------------------------------------------------------------
    payload = json.dumps(claims(), separators=(",", ":"))
    refuse("payload-not-base64url", token(raw_payload="+" + encode(claims())[1:]), "malformed token",
           "The payload segment isn't base64url.")
    refuse("payload-not-json", token(raw_payload=encode(b"not json")), "malformed token", "The payload isn't JSON.")
    refuse("payload-array", token(raw_payload=encode([claims()])), "malformed token", "The payload is an array.")
    refuse("payload-duplicate-sub", token(raw_payload=encode(payload[:-1].encode() + b',"sub":"mallory"}')),
           "malformed token", "Two sub claims: never pick one.")
    refuse("payload-float-exp", token(c=claims(exp=NOW + 290.5)), "malformed token", "A float exp doesn't parse.")
    refuse("payload-integer-float", token(raw_payload=encode(payload.replace(f'"exp":{NOW + 290}',
                                                                              f'"exp":{NOW + 290}.0').encode())),
           "malformed token", "1.0 is a fraction, even though it's a whole number.")
    refuse("payload-exponent", token(raw_payload=encode(payload.replace(f'"exp":{NOW + 290}', '"exp":2e9').encode())),
           "malformed token", "An exponent.")
    refuse("payload-big-integer", token(c=claims(exp=MAX_SAFE + 1)), "malformed token", "2^53 is out of range.")
    refuse("payload-negative-big-integer", token(c=claims(nbf=-MAX_SAFE - 1)), "malformed token",
           "-2^53 is out of range.")
    refuse("payload-nan", token(raw_payload=encode(payload.replace(f'"exp":{NOW + 290}', '"exp":NaN').encode())),
           "malformed token", "NaN.")
    refuse("payload-infinity", token(raw_payload=encode(payload.replace(f'"exp":{NOW + 290}', '"exp":Infinity').encode())),
           "malformed token", "Infinity.")
    refuse("payload-lone-surrogate", token(raw_payload=encode(payload.replace('"alice"', '"\\udc00alice"').encode())),
           "malformed token", "A lone low surrogate in sub.")
    refuse("payload-reversed-surrogates",
           token(raw_payload=encode(payload.replace('"alice"', '"\\ude00\\ud83d"').encode())), "malformed token",
           "A low surrogate before a high one is two lone surrogates.")
    accept("accept-surrogate-pair-escape", token(raw_payload=encode(payload.replace('"alice"', '"\\ud83d\\ude00"').encode())),
           "An escaped surrogate pair is one astral character.", subject="😀")
    refuse("payload-not-utf8", token(raw_payload=encode(payload.replace('"alice"', '"al\xffice"').encode("latin-1"))),
           "malformed token", "Bytes that aren't UTF-8.")
    refuse("payload-utf16", token(raw_payload=encode(payload.encode("utf-16"))), "malformed token", "UTF-16, not UTF-8.")
    refuse("payload-nesting-17", token(c=claims(note=nested(16))), "malformed token",
           "Nesting 17 deep is refused before the unknown claim is noticed.")

    # --- 13 to 16: the claim set ---------------------------------------------------------------------------------------
    refuse("unknown-claim", token(c=claims(admin=True)), "unknown claim", "A claim outside the format.")
    refuse("unknown-claim-null", token(c=claims(admin=None)), "unknown claim", "Even with a null value.")
    for name in ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "client_id", "sid", "perms", "perms_v"):
        refuse(f"missing-{name.replace('_', '-')}", token(c=claims(**{name: ...})), f"missing claim {name}",
               f"No {name}.")
    for id, name, value in (("exp-string", "exp", str(NOW + 290)), ("iat-boolean", "iat", True),
                            ("nbf-null", "nbf", None), ("exp-array", "exp", [NOW + 290])):
        refuse(id, token(c=claims(**{name: value})), f"claim {name} must be an integer", f"{name} as {json.dumps(value)}.")
    for id, name, value in (("sub-empty", "sub", ""), ("sub-number", "sub", 7), ("jti-empty", "jti", ""),
                            ("client-id-null", "client_id", None), ("sid-array", "sid", ["s"]),
                            ("sid-object", "sid", {"s": 1})):
        refuse(id, token(c=claims(**{name: value})), f"claim {name} must be a non-empty string",
               f"{name} as {json.dumps(value)}.")

    # --- 17 to 22: issuer, audience, times -----------------------------------------------------------------------------
    refuse("iss-other", token(c=claims(iss="https://evil.example.com")), "wrong issuer", "Another issuer.")
    refuse("iss-trailing-slash", token(c=claims(iss=ISSUER + "/")), "wrong issuer", "Compared exactly.")
    refuse("iss-array", token(c=claims(iss=[ISSUER])), "wrong issuer", "An array isn't the issuer.")
    refuse("aud-other", token(c=claims(aud=API)), "wrong audience", "Another service.")
    refuse("aud-array-without-ours", token(c=claims(aud=[API])), "wrong audience", "An array not naming us.")
    refuse("aud-empty-array", token(c=claims(aud=[])), "wrong audience", "An empty array.")
    refuse("aud-array-with-number", token(c=claims(aud=[MCP, 7])), "wrong audience",
           "An array with a non-string, even one naming us.")
    refuse("aud-number", token(c=claims(aud=7)), "wrong audience", "A number.")
    refuse("aud-object", token(c=claims(aud={"aud": MCP})), "wrong audience", "An object.")
    refuse("aud-case", token(c=claims(aud=MCP.upper())), "wrong audience", "Compared exactly.")
    refuse("nbf-past-leeway", token(c=claims(nbf=NOW + 31)), "not yet valid", "nbf 31 s ahead.")
    refuse("exp-past-leeway", token(c=claims(iat=NOW - 400, nbf=NOW - 400, exp=NOW - 30)), "expired",
           "exp 30 s ago is outside the leeway.")
    refuse("exp-now-zero-leeway", token(c=claims(iat=NOW - 100, nbf=NOW - 100, exp=NOW)), "expired",
           "With no leeway, a token expiring now has expired.", validator={"leeway": 0})
    refuse("iat-past-leeway", token(c=claims(iat=NOW + 31, nbf=NOW, exp=NOW + 331)), "issued in the future",
           "iat 31 s ahead.")
    refuse("lifetime-exp-equals-iat", token(c=claims(iat=NOW + 10, nbf=NOW, exp=NOW + 10)), "inconsistent lifetime",
           "exp equal to iat.")
    refuse("lifetime-nbf-after-exp", token(c=claims(iat=NOW - 100, nbf=NOW + 6, exp=NOW + 5)), "inconsistent lifetime",
           "nbf after exp.")

    # --- 23 to 30: the format's own claims -----------------------------------------------------------------------------
    for name, value in (("2", 2), ("0", 0), ("string", "1"), ("true", True), ("null", None)):
        refuse(f"perms-v-{name}", token(c=claims(perms_v=value)), "unsupported perms_v", f"perms_v {json.dumps(value)}.")
    for name, value in (("string", "order.own.read"), ("number-entry", [1]), ("two-segments", ["order.own"]),
                        ("upper-case", ["Order.own.read"]), ("null", None), ("object", {}),
                        ("one-bad-among-good", ["order.own.read", "order.own"])):
        refuse(f"perms-{name}", token(c=claims(perms=value)), "malformed permission", f"perms {json.dumps(value)}.")
    for name, value in (("empty", ""), ("leading-space", " a"), ("trailing-space", "a "), ("double-space", "a  b"),
                        ("tab", "a\tb"), ("quote", 'a"b'), ("backslash", "a\\b"), ("nbsp", "a b"),
                        ("non-ascii", "ä"), ("number", 3), ("array", ["a"])):
        refuse(f"scope-{name}", token(c=claims(scope=value)), "malformed scope", f"scope {json.dumps(value)}.")
    refuse("org-empty", token(c=claims(org="")), "malformed org", "An empty org.")
    refuse("org-number", token(c=claims(org=5)), "malformed org", "A number.")
    for name, value in (("nested", {"sub": "agent:a", "act": {"sub": "agent:b"}}), ("empty-sub", {"sub": ""}),
                        ("no-sub", {"client_id": "x"}), ("string", "agent:a"), ("number-sub", {"sub": 1}),
                        ("extra-member", {"sub": "agent:a", "x": 1}), ("empty", {})):
        refuse(f"act-{name}", token(c=claims(act=value)), "malformed act", f"act {json.dumps(value)}.")
    for name, value in (
        ("empty", []),
        ("object", {"type": "order"}),
        ("upper-case-type", [{"type": "Order"}]),
        ("locations", [{"type": "order", "locations": ["https://mcp.example.com"]}]),
        ("empty-actions", [{"type": "order", "actions": []}]),
        ("duplicate-actions", [{"type": "order", "actions": ["cancel", "cancel"]}]),
        ("upper-case-action", [{"type": "order", "actions": ["Cancel"]}]),
        ("empty-identifier", [{"type": "order", "identifier": ""}]),
        ("number-identifier", [{"type": "order", "identifier": 4417}]),
        ("identifier-257", [{"type": "order", "identifier": "😀" * 257}]),
        ("no-type", [{"identifier": "4417"}]),
        ("entry-string", ["order"]),
        ("seventeen", [{"type": "order"}] * 17),
    ):
        refuse(f"details-{name}", token(c=claims(authorization_details=value)), "malformed authorization_details",
               f"authorization_details: {name.replace('-', ' ')}.")
    for name, value in (("false", False), ("string", "true"), ("number", 1)):
        refuse(f"dev-{name}", token(c=claims(dev=value)), "malformed dev claim",
               f"dev {json.dumps(value)} in a dev validator.", validator={"dev": True})
    refuse("dev-outside-dev-mode", token(c=claims(dev=True)), "dev-mode token refused outside dev mode",
           "A dev token at a validator that isn't in dev mode.")

    # --- the order between checks --------------------------------------------------------------------------------------
    refuse("order-alg-before-typ", token(header(alg="none", typ=...)), "algorithm not allowed", "alg is checked before typ.")
    refuse("order-typ-before-forbidden", token(header(typ="JWT", jku="https://evil.example")), "not an access token (typ)",
           "typ is checked before forbidden parameters.")
    refuse("order-forbidden-before-kid", token(header(kid=..., x5u="https://evil.example")), "forbidden header parameter",
           "Forbidden parameters are checked before kid.")
    refuse("order-kid-before-signature", token(header(kid="nope"), key=OTHER), "unknown kid",
           "The key is looked up before the signature is checked.")
    refuse("order-signature-before-payload", token(raw_payload=encode(b"not json"), key=OTHER), "bad signature",
           "The signature is checked before the payload is parsed.")
    refuse("order-unknown-before-missing", token(c=claims(admin=True, sub=...)), "unknown claim",
           "Unknown claims come before missing ones.")
    refuse("order-missing-in-order", token(c=claims(exp=..., sub=...)), "missing claim sub",
           "Missing claims are reported in the spec's order: sub before exp.")
    refuse("order-integer-before-string", token(c=claims(exp="x", sub="")), "claim exp must be an integer",
           "Times are type-checked before the identity claims.")
    refuse("order-types-before-issuer", token(c=claims(sid="", iss="https://evil.example.com")),
           "claim sid must be a non-empty string", "Types come before the issuer.")
    refuse("order-issuer-before-audience", token(c=claims(iss="https://evil.example.com", aud=API)), "wrong issuer",
           "The issuer comes before the audience.")
    refuse("order-audience-before-time", token(c=claims(aud=API, iat=NOW - 400, nbf=NOW - 400, exp=NOW - 100)),
           "wrong audience", "The audience comes before expiry.")
    refuse("order-nbf-before-exp", token(c=claims(iat=NOW - 200, nbf=NOW + 100, exp=NOW - 100)), "not yet valid",
           "nbf comes before exp.")
    refuse("order-time-before-perms", token(c=claims(iat=NOW - 400, nbf=NOW - 400, exp=NOW - 100, perms=["x"])),
           "expired", "Times come before permissions.")
    refuse("order-perms-v-before-perms", token(c=claims(perms_v=2, perms=["x"])), "unsupported perms_v",
           "perms_v comes before perms.")
    refuse("order-scope-before-dev", token(c=claims(scope=" a", dev=True)), "malformed scope",
           "The optional claims come before dev.")

    # --- permission sets by reference (section 4.5) ----------------------------------------------------------------
    def ref(sets: Any = ("buyer",), v: Any = V_A, perms: Any = ("*",), **more: Any) -> str:
        value = {"sets": list(sets), "v": v} if not isinstance(sets, dict) else sets
        return token(c=claims(perms=list(perms), perms_ref=value, **more))

    accept("accept-perms-ref", ref(), "The named set, with nothing on top.", perms=["*"],
           requests={"order.own.read": "allow", "order.any.cancel": "allow", "order.own.read.cost": "deny",
                     "order.own.read.status": "allow", "invoice.org.read": "deny"})
    accept("accept-perms-ref-ceiling", ref(sets=("buyer", "ops"), perms=("order.own.read", "invoice.org.read")),
           "Two sets, under a ceiling: only what both allow.",
           requests={"order.own.read": "allow", "order.own.cancel": "deny", "order.org.read": "deny",
                     "invoice.org.read": "allow", "invoice.org.read.total": "allow", "invoice.any.read": "deny"})
    accept("accept-perms-ref-ceiling-denial", ref(perms=("*", "-order.own.cancel")),
           "A denial in the ceiling holds, at its scope and below.",
           requests={"order.own.cancel": "deny", "order.org.cancel": "allow"})
    accept("accept-perms-ref-everything-set", ref(sets=("admin", "buyer")), "A set allowing everything.",
           requests={"anything.any.at": "allow", "order.own.read.cost": "deny"})
    for name, value in (
        ("no-v", {"sets": ["buyer"]}),
        ("no-sets", {"v": V_A}),
        ("extra-member", {"sets": ["buyer"], "v": V_A, "x": 1}),
        ("empty-sets", {"sets": [], "v": V_A}),
        ("duplicate-sets", {"sets": ["buyer", "buyer"], "v": V_A}),
        ("empty-name", {"sets": [""], "v": V_A}),
        ("number-name", {"sets": [1], "v": V_A}),
        ("name-129-code-points", {"sets": ["😀" * 129], "v": V_A}),
        ("257-sets", {"sets": [f"s{i}" for i in range(257)], "v": V_A}),
        ("sets-string", {"sets": "buyer", "v": V_A}),
        ("v-42", {"sets": ["buyer"], "v": V_A[:42]}),
        ("v-44", {"sets": ["buyer"], "v": V_A + "A"}),
        ("v-plus", {"sets": ["buyer"], "v": "+" + V_A[1:]}),
        ("v-non-canonical", {"sets": ["buyer"], "v": non_canonical(V_A)}),
        ("v-number", {"sets": ["buyer"], "v": 7}),
    ):
        if name == "v-non-canonical" and non_canonical(V_A) == V_A:
            continue
        refuse(f"perms-ref-{name}", ref(sets=value), "malformed perms_ref", f"perms_ref: {name.replace('-', ' ')}.")
    refuse("perms-ref-string", token(c=claims(perms=["*"], perms_ref="buyer")), "malformed perms_ref",
           "perms_ref is an object.")
    refuse("perms-ref-null", token(c=claims(perms=["*"], perms_ref=None)), "malformed perms_ref",
           "A null perms_ref is malformed, not absent.")
    refuse("perms-ref-name-128-code-points", ref(sets=("😀" * 128,)), "unknown permission set",
           "A name of 128 code points is well formed (it just isn't in the document).")
    refuse("perms-ref-unknown-set", ref(sets=("buyer", "ghost")), "unknown permission set",
           "A set the document doesn't have.")
    refuse("perms-ref-unpublished", ref(v=V_UNPUBLISHED), "permission sets unavailable",
           "No document has this version.")
    refuse("perms-ref-mismatch", ref(v=V_MISMATCH), "permission sets unavailable",
           "The document served for this version doesn't hash to it.")
    for name, body in BAD_DOCS.items():
        refuse(f"perms-ref-document-{name}", ref(v=document_version(body.encode())), "permission sets unavailable",
               f"A document that hashes to its version but doesn't check out: {name.replace('-', ' ')}.")
    refuse("order-perms-before-perms-ref", ref(sets={"sets": []}, perms=("order.own",)), "malformed permission",
           "perms is checked before perms_ref.")
    refuse("order-perms-ref-before-scope", token(c=claims(perms=["*"], perms_ref={"v": V_A}, scope=" a")),
           "malformed perms_ref", "perms_ref is checked before scope.")
    refuse("order-dev-before-fetch", ref(v=V_UNPUBLISHED, dev=True), "dev-mode token refused outside dev mode",
           "The document is fetched only for a token every other check accepts.")
    refuse("order-unavailable-before-unknown-set", ref(v=V_UNPUBLISHED, sets=("ghost",)), "permission sets unavailable",
           "Without the document, no set can be known.")

    # --- the revocation list (section 4.6) --------------------------------------------------------------------------
    def revocations(iat: int = NOW, sids: Any = ("s-other",), clients: Any = None, h: Any = None, since: Any = None,
                    **payload: Any) -> str:
        begins = (iat if isinstance(iat, int) else NOW) - 330
        body = {"iss": ISSUER, "iat": iat, "since": begins if since is None else since,
                "sids": list(sids) if isinstance(sids, tuple) else sids,
                "clients": {"other": NOW} if clients is None else clients, **payload}
        body = {k: v for k, v in body.items() if v is not ...}
        head = {"alg": "ES256", "typ": "revocations+jwt", "kid": KIDS["main"], **(h or {})}
        return token(head, body)

    def strict(text: Any, **more: Any) -> dict[str, Any]:
        return {"revocation_list": text, **more}

    accept("accept-revocations-not-listed", token(), "Neither the session nor the client is listed.",
           validator=strict(revocations()))
    refuse("revocations-session", token(), "session revoked", "The token's session is listed.",
           validator=strict(revocations(sids=("s-other", "s-1"))))
    refuse("revocations-client", token(), "client removed", "The token's client was removed when it was issued.",
           validator=strict(revocations(clients={"web": NOW - 10})))
    refuse("revocations-client-after", token(), "client removed", "Removed after the token was issued.",
           validator=strict(revocations(clients={"web": NOW})))
    accept("accept-revocations-client-back", token(), "Removed before the token was issued: it was put back since.",
           validator=strict(revocations(clients={"web": NOW - 11})))
    accept("accept-revocations-30-seconds-old", token(), "A list 30 s old is still usable.",
           validator=strict(revocations(iat=NOW - 30)))
    refuse("revocations-31-seconds-old", token(), "revocation list unavailable", "A list 31 s old is too stale.",
           validator=strict(revocations(iat=NOW - 31)))
    refuse("revocations-max-stale", token(), "revocation list unavailable", "Older than a configured max_stale.",
           validator=strict(revocations(iat=NOW - 11), revocation_max_stale=10))
    accept("accept-revocations-iat-inside-leeway", token(), "A list from 30 s ahead is inside the leeway.",
           validator=strict(revocations(iat=NOW + 30)))
    refuse("revocations-iat-past-leeway", token(), "revocation list unavailable",
           "A list from 31 s ahead doesn't check out.", validator=strict(revocations(iat=NOW + 31)))
    refuse("revocations-none", token(), "revocation list unavailable", "The issuer couldn't be reached.",
           validator=strict(None))
    for name, text in (
        ("typ-access-token", revocations(h={"typ": "at+jwt"})),
        ("typ-case", revocations(h={"typ": "Revocations+JWT"})),
        ("alg-none", revocations(h={"alg": "none"})),
        ("forbidden-header", revocations(h={"jku": "https://evil.example"})),
        ("unknown-kid", revocations(h={"kid": "nope"})),
        ("other-issuer", revocations(iss="https://evil.example.com")),
        ("extra-member", revocations(x=1)),
        ("missing-clients", revocations(clients=...)),
        ("missing-since", revocations(since=...)),
        ("since-after-iat", revocations(since=NOW + 1)),
        ("since-string", revocations(since=str(NOW - 330))),
        ("duplicate-sids", revocations(sids=("s-1", "s-1"))),
        ("empty-sid", revocations(sids=("",))),
        ("sids-string", revocations(sids="s-1")),
        ("clients-array", revocations(clients=["web"])),
        ("clients-string-time", revocations(clients={"web": str(NOW)})),
        ("float-iat", revocations(iat=NOW + 0.5)),
        ("an-access-token", token()),
        ("not-base64url", "+" + revocations()[1:]),
        ("garbage", "not a list"),
    ):
        refuse(f"revocations-{name}", token(), "revocation list unavailable",
               f"A list that doesn't check out ({name.replace('-', ' ')}) is one never received.",
               validator=strict(text))
    signed_elsewhere = revocations()
    h_, b_, _ = signed_elsewhere.split(".")
    refuse("revocations-bad-signature", token(), "revocation list unavailable",
           "A list not signed by the issuer's key.",
           validator=strict(f"{h_}.{b_}." + b64url(es256_sign(OTHER, f"{h_}.{b_}".encode()))))
    old = token(c=claims(iat=NOW - 400, nbf=NOW - 400, exp=NOW - 100))
    refuse("revocations-older-than-the-list", old, "older than the revocation list",
           "Expired 100 s ago but inside a 300 s leeway, and issued before the list begins: it can't be cleared.",
           validator=strict(revocations(), leeway=300))
    accept("accept-revocations-list-reaches-back", old,
           "The same token, against a list that begins before it was issued.",
           validator=strict(revocations(since=NOW - 400), leeway=300))
    refuse("order-older-before-session", old, "older than the revocation list",
           "Being older than the list is checked before the session.",
           validator=strict(revocations(sids=("s-1",)), leeway=300))
    refuse("order-session-before-client", token(), "session revoked", "The session is checked before the client.",
           validator=strict(revocations(sids=("s-1",), clients={"web": NOW})))
    refuse("order-dev-before-revocations", token(c=claims(dev=True)), "dev-mode token refused outside dev mode",
           "The list is consulted only for a token every other check accepts.", validator=strict(None))
    refuse("order-permission-sets-before-revocations", ref(v=V_UNPUBLISHED), "permission sets unavailable",
           "Permission sets are resolved before the list is consulted.", validator=strict(None))

    # --- a source that fails in a way it doesn't define (section 4.7) ---------------------------------------------
    refuse("source-error-keys", token(), "unknown kid",
           "The key source fails with an error of its own, not no such key or keys unavailable: there's no key.",
           validator={"source_error": "keys"})
    refuse("source-error-permission-sets", ref(), "permission sets unavailable",
           "The permission-set source fails with an error of its own: there's no document.",
           validator={"source_error": "permission_sets"})
    refuse("source-error-revocation-fetch", token(), "revocation list unavailable",
           "Fetching a good list fails with an error of its own: it's a list never received.",
           validator=strict(revocations(), source_error="revocation_fetch"))
    refuse("source-error-revocation-keys", token(), "revocation list unavailable",
           "The key source the list is checked with fails with an error of its own: it's a list never received.",
           validator=strict(revocations(), source_error="revocation_keys"))


def main() -> None:
    build()
    ids = [c["id"] for c in CASES]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise SystemExit(f"duplicate case ids: {sorted(duplicates)}")
    document = {
        "version": 1,
        "description": (
            "Test vectors for validating gatehouse-issuer access tokens (spec/tokens.md). An implementation passes "
            "when every case is accepted or refused as expect says, a refusal's reason is exactly reason, and every "
            "field in verified matches. Generated by scripts/make_token_vectors.py with throwaway keys."
        ),
        "jwks": JWKS,
        "validator": {"issuer": ISSUER, "audience": [MCP], "leeway": 30, "dev": False, "max_token_bytes": 16384,
                      "now": NOW},
        "permission_sets": PERMISSION_SETS,
        "cases": CASES,
    }
    out = ROOT / "spec" / "token-vectors.json"
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(CASES)} cases to {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
