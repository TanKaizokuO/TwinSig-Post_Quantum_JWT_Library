"""JWS compact serialization (RFC 7515) with keys bound to one `alg`.

That is ML-DSA (RFC 9964), composite, and the ES256 keys of `twinsig.es256`. The key does the
signing and verifying, so every family goes through the same checks.
No claims are checked here: the payload is returned as bytes. See `twinsig.jwt` for claims.
"""

import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any

from twinsig._codec import b64url_decode, b64url_encode, loads_object
from twinsig.errors import InvalidToken, Reason
from twinsig.jwk import PrivateKey, PublicKey

MAX_TOKEN_LENGTH = 65536
_RESERVED_HEADERS = ("alg", "crit", "b64")


@dataclass(frozen=True)
class VerifiedJws:
    header: dict[str, Any]
    payload: bytes


def sign(payload: bytes, key: PrivateKey, *, headers: Mapping[str, object] | None = None) -> str:
    extra = dict(headers or {})
    if any(name in extra for name in _RESERVED_HEADERS):
        raise ValueError("alg comes from the key; crit and b64 are not supported")
    header = json.dumps({"alg": key.alg, **extra}, separators=(",", ":"), allow_nan=False)
    signing_input = f"{b64url_encode(header.encode())}.{b64url_encode(payload)}"
    token = f"{signing_input}.{b64url_encode(key.sign(signing_input.encode('ascii')))}"
    if len(token) > MAX_TOKEN_LENGTH:
        raise ValueError("token would exceed the size limit")
    return token


def _decode(segment: str) -> bytes:
    try:
        return b64url_decode(segment)
    except ValueError:
        raise InvalidToken(Reason.BAD_ENCODING, "segment is not canonical base64url") from None


def parse_header(token: str) -> tuple[dict[str, Any], tuple[str, str, str]]:
    """Split a compact JWS and parse its protected header. **Nothing is verified.**"""
    if not isinstance(token, str):
        raise InvalidToken(Reason.MALFORMED, "token is not a string")
    if len(token) > MAX_TOKEN_LENGTH:
        raise InvalidToken(Reason.TOO_LARGE, "token exceeds the size limit")
    segments = token.split(".")
    if len(segments) != 3:
        raise InvalidToken(Reason.MALFORMED, "not a compact JWS")

    try:
        header = loads_object(_decode(segments[0]))
    except ValueError:
        raise InvalidToken(Reason.BAD_JSON, "header is not a strict JSON object") from None
    if not isinstance(header.get("alg"), str):
        raise InvalidToken(Reason.MALFORMED, "header has no alg")
    return header, (segments[0], segments[1], segments[2])


def verify(
    token: str, key: PublicKey, *, allowed_algs: Collection[str] | None = None
) -> VerifiedJws:
    """Verify `token` with `key`. The header never chooses the algorithm: it must match the key's.

    `allowed_algs` can only narrow what the key already allows. Every rejection is `InvalidToken`.
    """
    if isinstance(allowed_algs, str):
        raise TypeError("allowed_algs must be a collection of names, not a string")
    header, (encoded_header, encoded_payload, encoded_signature) = parse_header(token)
    alg = header["alg"]
    if allowed_algs is not None and alg not in allowed_algs:
        raise InvalidToken(Reason.ALG_NOT_ALLOWED, "alg is not allowed")
    if alg != key.alg:
        raise InvalidToken(Reason.ALG_MISMATCH, "header alg does not match the key")
    # No extension is understood, so any crit is unsupported (RFC 7515 section 4.1.11).
    if "crit" in header:
        raise InvalidToken(Reason.UNSUPPORTED_HEADER, "crit extensions are not supported")

    payload = _decode(encoded_payload)
    signature = _decode(encoded_signature)
    if not key.verify(signature, f"{encoded_header}.{encoded_payload}".encode("ascii")):
        raise InvalidToken(Reason.BAD_SIGNATURE, "signature verification failed")
    return VerifiedJws(header, payload)
