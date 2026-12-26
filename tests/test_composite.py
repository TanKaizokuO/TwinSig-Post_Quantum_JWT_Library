"""The five published draft -07 examples, then one test per rejection rule."""

import json
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from tests.support import vector_path
from twinsig import composite, jwk, mldsa_jws
from twinsig._codec import b64url_decode, b64url_encode
from twinsig.errors import InvalidKey, InvalidToken, Reason

ALGORITHMS = (
    "ML-DSA-44-ES256",
    "ML-DSA-65-ES256",
    "ML-DSA-65-ES384",
    "ML-DSA-87-ES384",
    "ML-DSA-44-Ed25519",
)
ECDSA_ALGORITHMS = ALGORITHMS[:4]
CURVES: dict[str, tuple[ec.EllipticCurve, int]] = {
    "ES256": (
        ec.SECP256R1(),
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    "ES384": (
        ec.SECP384R1(),
        int(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
            "581a0db248b0a77aecec196accc52973",
            16,
        ),
    ),
}
DRAFT = composite.DRAFT


def example(alg: str) -> dict[str, Any]:
    path = vector_path(f".vectors/draft-07/{alg}.jose.json")
    value: dict[str, Any] = json.loads(path.read_text())
    return value


def public_key(alg: str) -> jwk.PublicKey:
    value = {k: v for k, v in example(alg)["jwk"].items() if k != "priv"}
    return jwk.import_public_jwk(value, enable_draft=DRAFT)


def private_key(alg: str) -> jwk.PrivateKey:
    return jwk.import_private_jwk(example(alg)["jwk"], enable_draft=DRAFT)


def split(alg: str, token: str) -> tuple[str, bytes, bytes]:
    """Signing input, ML-DSA half, traditional half."""
    signing_input, _, encoded = token.rpartition(".")
    signature = b64url_decode(encoded)
    length = composite.ALGORITHMS[alg].mldsa.signature_length
    return signing_input, signature[:length], signature[length:]


def join(signing_input: str, *halves: bytes) -> str:
    return f"{signing_input}.{b64url_encode(b''.join(halves))}"


def assert_bad_signature(alg: str, token: str) -> None:
    with pytest.raises(InvalidToken) as caught:
        mldsa_jws.verify(token, public_key(alg))
    assert caught.value.reason == Reason.BAD_SIGNATURE


# --- the published examples ---------------------------------------------------------------------


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_published_example(alg: str) -> None:
    vector = example(alg)
    public = public_key(alg)
    result = mldsa_jws.verify(vector["jws"], public, allowed_algs=[alg])
    assert result.header["alg"] == alg

    signing_input, pq, traditional = split(alg, vector["jws"])
    assert signing_input.encode().hex() == vector["raw_to_be_signed"]
    representative = composite.ALGORITHMS[alg].message_representative(signing_input.encode())
    assert representative.hex() == vector["raw_message_representative"]
    assert (pq + traditional).hex() == vector["raw_composite_signature"]
    assert public.public_bytes.hex() == vector["raw_composite_public_key"]
    assert public.thumbprint() == vector["jwk"]["kid"]


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_published_private_key(alg: str) -> None:
    vector = example(alg)
    key = private_key(alg)
    assert key.public_key().public_bytes.hex() == vector["raw_composite_public_key"]
    assert key.to_private_jwk()["priv"] == vector["jwk"]["priv"]
    priv = b64url_decode(vector["jwk"]["priv"])
    assert priv[:32].hex() == vector["mldsa_seed"]
    if "ecdsa_d" in vector:
        assert vector["ecdsa_d"] in priv[32:].hex()
    else:
        assert priv[32:].hex() == vector["eddsa_seed"]

    signing_input = vector["jws"].rpartition(".")[0]
    signature = key.sign(signing_input.encode())
    token = join(signing_input, signature)
    mldsa_jws.verify(token, public_key(alg))


def test_ed25519_half_matches_byte_for_byte() -> None:
    # Ed25519 signing is deterministic. ML-DSA and ECDSA are randomised here, so only this half can.
    alg = "ML-DSA-44-Ed25519"
    signing_input, _, published = split(alg, example(alg)["jws"])
    length = composite.ALGORITHMS[alg].mldsa.signature_length
    assert private_key(alg).sign(signing_input.encode())[length:] == published


@pytest.mark.parametrize("alg", ["ML-DSA-65-ES384", "ML-DSA-87-ES384"])
def test_low_s_replacement_from_the_example_also_verifies(alg: str) -> None:
    """The field holds (r, n - s): a second valid ECDSA signature. The draft allows both."""
    vector = example(alg)
    signing_input, pq, published = split(alg, vector["jws"])
    replacement = bytes.fromhex(vector["low_s_ecdsa_replacement_der_hex"])
    order = CURVES["ES384"][1]
    r, s = utils.decode_dss_signature(published)
    assert utils.decode_dss_signature(replacement) == (r, order - s)
    assert order - s <= order // 2 < s

    token = join(signing_input, pq, replacement)
    assert token != vector["jws"]
    mldsa_jws.verify(token, public_key(alg))


# --- keys ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_generated_key_signs_and_verifies(alg: str) -> None:
    key = jwk.generate_private_key(alg, enable_draft=DRAFT)
    token = mldsa_jws.sign(b"payload", key)
    public = jwk.import_public_jwk(key.public_key().to_jwk(), enable_draft=DRAFT)
    assert mldsa_jws.verify(token, public).payload == b"payload"
    again = jwk.import_private_jwk(key.to_private_jwk(), enable_draft=DRAFT)
    assert again.public_key().public_bytes == public.public_bytes


@pytest.mark.parametrize("alg", ALGORITHMS)
@pytest.mark.parametrize("enable_draft", [None, "jose-composite-06", ""])
def test_composite_needs_explicit_opt_in(alg: str, enable_draft: str | None) -> None:
    value = example(alg)["jwk"]
    public = {k: v for k, v in value.items() if k != "priv"}
    calls = (
        lambda: jwk.import_public_jwk(public, enable_draft=enable_draft),
        lambda: jwk.import_private_jwk(value, enable_draft=enable_draft),
        lambda: jwk.thumbprint(public, enable_draft=enable_draft),
        lambda: jwk.generate_private_key(alg, enable_draft=enable_draft),
    )
    for call in calls:
        with pytest.raises(InvalidKey) as caught:
            call()
        assert caught.value.reason == Reason.DRAFT_NOT_ENABLED


def reject_private(alg: str, priv: bytes, reason: Reason = Reason.BAD_KEY) -> None:
    value = {**example(alg)["jwk"], "priv": b64url_encode(priv)}
    with pytest.raises(InvalidKey) as caught:
        jwk.import_private_jwk(value, enable_draft=DRAFT)
    assert caught.value.reason == reason


@pytest.mark.parametrize("alg", ECDSA_ALGORITHMS)
def test_ec_private_key_with_embedded_public_key_is_rejected(alg: str) -> None:
    curve, _ = CURVES[alg[-5:]]
    with_public = ec.derive_private_key(1, curve).private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    seed = b64url_decode(example(alg)["jwk"]["priv"])[:32]
    reject_private(alg, seed + with_public)


@pytest.mark.parametrize("alg", ECDSA_ALGORITHMS)
def test_only_the_exact_ec_private_key_template_is_accepted(alg: str) -> None:
    priv = b64url_decode(example(alg)["jwk"]["priv"])
    size = composite.ALGORITHMS[alg].traditional.private_length
    d_length = 32 if alg.endswith("ES256") else 48
    d_start = 32 + 7
    order = CURVES[alg[-5:]][1]
    reject_private(alg, priv[:32] + bytes(size))  # right length, not the template
    reject_private(alg, priv[:-1] + bytes([priv[-1] ^ 1]))  # another curve OID
    reject_private(alg, priv + b"\x00")
    reject_private(alg, priv[:-1])
    for d in (0, order):  # outside [1, n-1]
        reject_private(alg, priv[:d_start] + d.to_bytes(d_length) + priv[d_start + d_length :])


def reject_public(alg: str, pub: bytes) -> None:
    value = {k: v for k, v in example(alg)["jwk"].items() if k != "priv"}
    with pytest.raises(InvalidKey) as caught:
        jwk.import_public_jwk({**value, "pub": b64url_encode(pub)}, enable_draft=DRAFT)
    assert caught.value.reason == Reason.BAD_KEY


@pytest.mark.parametrize("alg", ECDSA_ALGORITHMS)
def test_bad_ec_points_are_rejected(alg: str) -> None:
    pub = public_key(alg).public_bytes
    split_at = composite.ALGORITHMS[alg].mldsa.public_length
    pq, point = pub[:split_at], pub[split_at:]
    reject_public(alg, pq + point[:-1] + bytes([point[-1] ^ 1]))  # off the curve
    reject_public(alg, pq + b"\x06" + point[1:])  # hybrid form of the same length
    reject_public(alg, pq + bytes(len(point)))
    reject_public(alg, pq)
    reject_public(alg, pub + b"\x00")
    other = ec.SECP384R1() if alg.endswith("ES256") else ec.SECP256R1()
    wrong_curve = (
        ec.generate_private_key(other)
        .public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    )
    reject_public(alg, pq + wrong_curve)


# --- signatures ---------------------------------------------------------------------------------


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_both_halves_are_required(alg: str) -> None:
    signing_input, pq, traditional = split(alg, example(alg)["jws"])
    flipped_pq = bytes([pq[0] ^ 1]) + pq[1:]
    flipped_traditional = traditional[:-1] + bytes([traditional[-1] ^ 1])
    for halves in (
        (flipped_pq, traditional),
        (pq, flipped_traditional),
        (pq,),
        (traditional,),
        (bytes(len(pq)), traditional),
        (pq, bytes(len(traditional))),
        (traditional, pq),
        (pq[:-1],),
        (),
        (pq, traditional, b"\x00"),  # bytes after the DER value or the Ed25519 signature
        (pq, traditional[:-1]),
    ):
        assert_bad_signature(alg, join(signing_input, *halves))


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_halves_from_two_tokens_cannot_be_joined(alg: str) -> None:
    key = private_key(alg)
    first_input, first_pq, _ = split(alg, mldsa_jws.sign(b"first", key))
    second_input, _, second_traditional = split(alg, mldsa_jws.sign(b"second", key))
    assert_bad_signature(alg, join(first_input, first_pq, second_traditional))
    assert_bad_signature(alg, join(second_input, first_pq, second_traditional))


@pytest.mark.parametrize("alg", ECDSA_ALGORITHMS)
def test_ecdsa_half_must_be_strict_der(alg: str) -> None:
    signing_input, pq, der = split(alg, example(alg)["jws"])
    r, s = utils.decode_dss_signature(der)
    size = CURVES[alg[-5:]][0].key_size // 8
    raw = r.to_bytes(size) + s.to_bytes(size)
    long_form_length = b"\x30\x81" + der[1:]
    r_length = der[3]
    padded_r = bytes([0x30, der[1] + 1, 0x02, r_length + 1, 0x00]) + der[4:]
    for other in (raw, long_form_length, padded_r):
        assert_bad_signature(alg, join(signing_input, pq, other))


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_ml_dsa_half_with_an_empty_context_is_rejected(alg: str) -> None:
    algorithm = composite.ALGORITHMS[alg]
    signing_input, _, traditional = split(alg, example(alg)["jws"])
    seed = b64url_decode(example(alg)["jwk"]["priv"])[:32]
    signer = algorithm.mldsa.private_class.from_seed_bytes(seed)
    empty_context = signer.sign(algorithm.message_representative(signing_input.encode()))
    assert_bad_signature(alg, join(signing_input, empty_context, traditional))


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_header_cannot_move_a_token_to_another_algorithm(alg: str) -> None:
    token = example(alg)["jws"]
    for other in ALGORITHMS:
        if other == alg:
            continue
        with pytest.raises(InvalidToken) as caught:
            mldsa_jws.verify(token, public_key(other))
        assert caught.value.reason == Reason.ALG_MISMATCH


def test_ml_dsa_half_does_not_verify_as_plain_ml_dsa() -> None:
    """A half taken out of a composite is bound to its label, so plain ML-DSA refuses it over M'."""
    alg = "ML-DSA-44-ES256"
    algorithm = composite.ALGORITHMS[alg]
    signing_input, pq, _ = split(alg, example(alg)["jws"])
    pub = public_key(alg).public_bytes[: algorithm.mldsa.public_length]
    plain = jwk.import_public_jwk({"kty": "AKP", "alg": "ML-DSA-44", "pub": b64url_encode(pub)})
    representative = algorithm.message_representative(signing_input.encode())
    assert not plain.verify(pq, representative)
    assert algorithm.mldsa.load_public(pub, algorithm.label)(pq, representative)
