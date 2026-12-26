import json
from typing import Any

import pytest

from tests.support import ML_DSA, corpus, non_canonical
from twinsig import jwk, mldsa_jws
from twinsig._codec import b64url_encode
from twinsig.errors import InvalidToken, Reason

KEY = jwk.generate_private_key("ML-DSA-44")
PUBLIC = KEY.public_key()


def forge(header: bytes | dict[str, Any], payload: bytes = b"{}") -> str:
    """A token with any header bytes, correctly signed by KEY."""
    raw = header if isinstance(header, bytes) else json.dumps(header).encode()
    signing_input = f"{b64url_encode(raw)}.{b64url_encode(payload)}"
    return f"{signing_input}.{b64url_encode(KEY.sign(signing_input.encode()))}"


def rejected(token: Any, reason: Reason, key: jwk.PublicKey = PUBLIC, **kwargs: Any) -> None:
    with pytest.raises(InvalidToken) as caught:
        mldsa_jws.verify(token, key, **kwargs)
    assert caught.value.reason == reason


@pytest.mark.parametrize("alg", ML_DSA)
def test_sign_then_verify(alg: str) -> None:
    key = jwk.generate_private_key(alg)
    token = mldsa_jws.sign(b"payload", key, headers={"typ": "JWT"})
    result = mldsa_jws.verify(token, key.public_key(), allowed_algs=[alg])
    assert result.payload == b"payload"
    assert result.header == {"alg": alg, "typ": "JWT"}


@pytest.mark.parametrize("alg", ML_DSA)
def test_rfc9964_example_token(alg: str) -> None:
    vector = corpus()[f"kat-{alg.replace('-', '').lower()}-verify"]
    result = mldsa_jws.verify(vector["jws"], jwk.import_public_jwk(vector["jwk"]))
    assert result.header["alg"] == alg
    assert result.payload.startswith(b"It")


def test_header_alg_must_equal_key_alg() -> None:
    rejected(forge({"alg": "ML-DSA-65"}), Reason.ALG_MISMATCH)


def test_allow_list_only_narrows() -> None:
    token = mldsa_jws.sign(b"{}", KEY)
    rejected(token, Reason.ALG_NOT_ALLOWED, allowed_algs=["ML-DSA-65"])
    rejected(token, Reason.ALG_NOT_ALLOWED, allowed_algs=[])
    with pytest.raises(TypeError):
        mldsa_jws.verify(token, PUBLIC, allowed_algs="ML-DSA-44")


@pytest.mark.parametrize("alg", ["none", "None", "HS256", "EdDSA"])
def test_other_algorithms_are_rejected(alg: str) -> None:
    rejected(forge({"alg": alg}), Reason.ALG_MISMATCH, allowed_algs=[alg, "ML-DSA-44"])
    header = b64url_encode(json.dumps({"alg": alg}).encode())
    rejected(f"{header}.e30.", Reason.ALG_NOT_ALLOWED, allowed_algs=["ML-DSA-44"])


@pytest.mark.parametrize("crit", [["x"], [], "x", None])
def test_any_crit_is_rejected(crit: Any) -> None:
    rejected(forge({"alg": "ML-DSA-44", "crit": crit, "x": 1}), Reason.UNSUPPORTED_HEADER)


def test_key_from_the_header_is_ignored() -> None:
    attacker = jwk.generate_private_key("ML-DSA-44")
    token = mldsa_jws.sign(b"{}", attacker, headers={"jwk": attacker.public_key().to_jwk()})
    rejected(token, Reason.BAD_SIGNATURE)


def test_changed_payload_header_or_signature() -> None:
    header, payload, signature = mldsa_jws.sign(b"{}", KEY).split(".")
    other_header = b64url_encode(b'{"alg":"ML-DSA-44","x":1}')
    for token in (
        f"{header}.{b64url_encode(b'[]')}.{signature}",
        f"{other_header}.{payload}.{signature}",
        f"{header}.{payload}.{signature[:-4]}",
        f"{header}.{payload}.",
    ):
        rejected(token, Reason.BAD_SIGNATURE)


@pytest.mark.parametrize("index", [0, 1, 2])
@pytest.mark.parametrize("spoil", [lambda s: s + "=", non_canonical, lambda s: s + " "])
def test_segments_must_be_canonical_base64url(index: int, spoil: Any) -> None:
    # Lengths chosen so that all three segments have unused bits in their last character.
    segments = mldsa_jws.sign(b"{}", KEY, headers={"x": ""}).split(".")
    segments[index] = spoil(segments[index])
    rejected(".".join(segments), Reason.BAD_ENCODING)


@pytest.mark.parametrize(
    "header",
    [
        b'{"alg":"ML-DSA-44","alg":"ML-DSA-44"}',
        b'{"alg":"ML-DSA-44","\\u0061lg":"none"}',
        b'{"alg":"ML-DSA-44","x":{"a":1,"a":2}}',
        b'{"alg":"ML-DSA-44","x":NaN}',
        b'{"alg":"ML-DSA-44","x":Infinity}',
        b'{"alg":"ML-DSA-44","x":-Infinity}',
        b'{"alg":"ML-DSA-44","x":1e999}',
        b'{"alg":"ML-DSA-44","x":' + b"9" * 5000 + b"}",
        b'{"alg":"ML-DSA-44","x":' + b"[" * 40 + b"]" * 40 + b"}",
        b"[" * 20000,
        b'["ML-DSA-44"]',
        b'"ML-DSA-44"',
        b"\xef\xbb\xbf" + b'{"alg":"ML-DSA-44"}',
        '{"alg":"ML-DSA-44"}'.encode("utf-16"),
        b"\xff",
        b"",
    ],
)
def test_header_must_be_strict_json(header: bytes) -> None:
    rejected(forge(header), Reason.BAD_JSON)


def test_nesting_below_the_limit_is_accepted() -> None:
    header = b'{"alg":"ML-DSA-44","x":' + b"[" * 30 + b"]" * 30 + b',"y":"[[[[[[[[\\"{{{{"}'
    mldsa_jws.verify(forge(header), PUBLIC)


@pytest.mark.parametrize("token", [None, b"a.b.c", "", "a.b", "a.b.c.d", '{"payload":""}'])
def test_not_a_compact_jws(token: Any) -> None:
    rejected(token, Reason.MALFORMED)


def test_header_without_alg() -> None:
    rejected(forge({"typ": "JWT"}), Reason.MALFORMED)
    rejected(forge({"alg": 1}), Reason.MALFORMED)


def test_oversized_token() -> None:
    rejected("a" * (mldsa_jws.MAX_TOKEN_LENGTH + 1), Reason.TOO_LARGE)
    with pytest.raises(ValueError, match="size limit"):
        mldsa_jws.sign(b"x" * mldsa_jws.MAX_TOKEN_LENGTH, KEY)


@pytest.mark.parametrize("name", ["alg", "crit", "b64"])
def test_signer_cannot_override_reserved_headers(name: str) -> None:
    with pytest.raises(ValueError, match="alg comes from the key"):
        mldsa_jws.sign(b"{}", KEY, headers={name: "none"})


def test_mangled_tokens_only_raise_invalid_token() -> None:
    header, payload, signature = mldsa_jws.sign(b"{}", KEY).split(".")
    junk = ["", "A", "AA", "=", "!", "é", "\x00", ".", "W10", "bnVsbA", "eyJhbGciOiJub25lIn0"]
    for part in junk:
        for token in (
            f"{part}.{payload}.{signature}",
            f"{header}.{part}.{signature}",
            f"{header}.{payload}.{part}",
        ):
            with pytest.raises(InvalidToken):
                mldsa_jws.verify(token, PUBLIC)
