"""ES256 keys: their own import path, the JOSE r||s form, and no effect on the AKP path."""

import hashlib
import json
from typing import Any

import pytest

from twinsig import es256, jwk, mldsa_jws
from twinsig._codec import b64url_decode, b64url_encode
from twinsig.errors import InvalidKey, InvalidToken, Reason

# RFC 7515 appendix A.3: the published ES256 example, with its key.
RFC7515_JWK = {
    "kty": "EC",
    "crv": "P-256",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    "d": "jpsQnnGkL-4ZRUCLwyM4BVgr_oHqxtThzZYn4yZdCDs",
}
RFC7515_TOKEN = (
    "eyJhbGciOiJFUzI1NiJ9."  # noqa: S105 - a published example
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
)


def public_jwk() -> dict[str, str]:
    return {k: v for k, v in RFC7515_JWK.items() if k != "d"}


def test_rfc7515_example_token() -> None:
    result = mldsa_jws.verify(RFC7515_TOKEN, es256.import_public_jwk(public_jwk()))
    assert result.header == {"alg": "ES256"}
    assert result.payload.startswith(b'{"iss":"joe"')


def test_generated_key_round_trip() -> None:
    key = es256.generate_private_key()
    token = mldsa_jws.sign(b"payload", key)
    public = es256.import_public_jwk(key.public_key().to_jwk())
    assert mldsa_jws.verify(token, public).payload == b"payload"
    assert len(b64url_decode(token.rpartition(".")[2])) == 64
    again = es256.import_private_jwk(key.to_private_jwk())
    assert again.public_key().thumbprint() == public.thumbprint()
    assert key.to_private_jwk()["d"] not in f"{key!r} {key!s} {public!r}"


def test_thumbprint_is_rfc7638() -> None:
    # The canonical form RFC 7638 section 3.2 gives for EC keys: crv, kty, x, y.
    value = public_jwk()
    canonical = json.dumps(value, separators=(",", ":"), sort_keys=True)
    assert es256.import_public_jwk(value).thumbprint() == b64url_encode(
        hashlib.sha256(canonical.encode()).digest()
    )


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"kty": "AKP"}, Reason.BAD_KEY_TYPE),
        ({"crv": "P-384"}, Reason.BAD_KEY_TYPE),
        ({"alg": "ML-DSA-44"}, Reason.UNSUPPORTED_ALG),
        ({"alg": "HS256"}, Reason.UNSUPPORTED_ALG),
        ({"use": "enc"}, Reason.KEY_USE),
        ({"key_ops": ["sign"]}, Reason.KEY_USE),
        ({"d": RFC7515_JWK["d"]}, Reason.PRIVATE_IN_PUBLIC),
        ({"x": "AA"}, Reason.BAD_KEY),
        ({"x": RFC7515_JWK["x"] + "="}, Reason.BAD_ENCODING),
        ({"y": RFC7515_JWK["x"]}, Reason.BAD_KEY),
    ],
)
def test_bad_public_keys(change: dict[str, Any], reason: Reason) -> None:
    with pytest.raises(InvalidKey) as caught:
        es256.import_public_jwk({**public_jwk(), **change})
    assert caught.value.reason == reason


def test_bad_private_keys() -> None:
    other = es256.generate_private_key().to_private_jwk()["d"]
    for d, reason in (
        (other, Reason.KEY_MISMATCH),
        (b64url_encode(bytes(32)), Reason.BAD_KEY),
        (b64url_encode(b"\xff" * 32), Reason.BAD_KEY),
    ):
        with pytest.raises(InvalidKey) as caught:
            es256.import_private_jwk({**RFC7515_JWK, "d": d})
        assert caught.value.reason == reason


def test_akp_import_does_not_take_ec_keys() -> None:
    for value in (public_jwk(), {**public_jwk(), "alg": "ES256"}):
        with pytest.raises(InvalidKey) as caught:
            jwk.import_public_jwk(value)
        assert caught.value.reason == Reason.BAD_KEY_TYPE
    with pytest.raises(InvalidKey) as caught:
        jwk.generate_private_key("ES256")
    assert caught.value.reason == Reason.UNSUPPORTED_ALG


def test_signature_must_be_r_and_s_of_32_bytes() -> None:
    public = es256.import_public_jwk(public_jwk())
    signing_input, _, encoded = RFC7515_TOKEN.rpartition(".")
    signature = b64url_decode(encoded)
    for bad in (signature + b"\x00", signature[:-1], b"", bytes(64)):
        with pytest.raises(InvalidToken) as caught:
            mldsa_jws.verify(f"{signing_input}.{b64url_encode(bad)}", public)
        assert caught.value.reason == Reason.BAD_SIGNATURE
