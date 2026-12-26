from typing import Any

import pytest

from tests.support import ML_DSA, corpus, non_canonical
from twinsig import jwk
from twinsig._codec import b64url_decode
from twinsig.errors import InvalidKey, Reason

PUB_LENGTHS = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}


def private_jwk(alg: str = "ML-DSA-44") -> dict[str, Any]:
    return dict(jwk.generate_private_key(alg).to_private_jwk())


def public_jwk(alg: str = "ML-DSA-44") -> dict[str, Any]:
    return dict(jwk.generate_private_key(alg).public_key().to_jwk())


@pytest.mark.parametrize("alg", ML_DSA)
def test_generated_key_round_trips(alg: str) -> None:
    key = jwk.generate_private_key(alg)
    private = key.to_private_jwk()
    public = key.public_key().to_jwk()
    assert "priv" not in public
    assert len(key.public_key().public_bytes) == PUB_LENGTHS[alg]
    assert jwk.import_private_jwk(private).public_key().to_jwk() == public
    assert jwk.import_public_jwk(public).to_jwk() == public
    signature = key.sign(b"data")
    assert jwk.import_public_jwk(public).verify(signature, b"data")
    assert not jwk.import_public_jwk(public).verify(signature, b"datb")


# RFC 9964 Appendix A.1, as carried by the corpus. Its kid is the key's thumbprint.
@pytest.mark.parametrize("alg", ML_DSA)
def test_rfc9964_example_key_and_thumbprint(alg: str) -> None:
    name = alg.replace("-", "").lower()
    vectors = corpus()
    public = vectors[f"kat-{name}-verify"]["jwk"]
    assert jwk.thumbprint(public) == public["kid"]
    assert jwk.import_public_jwk(public).thumbprint() == public["kid"]
    private = vectors[f"kat-{name}-import-private"]["jwk"]
    assert jwk.import_private_jwk(private).public_key().thumbprint() == public["kid"]
    assert jwk.thumbprint(private) == public["kid"]


def rejected(load: Any, value: Any, reason: Reason) -> InvalidKey:
    with pytest.raises(InvalidKey) as caught:
        load(value)
    assert caught.value.reason == reason
    return caught.value


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"kty": "OKP"}, Reason.BAD_KEY_TYPE),
        ({"kty": "akp"}, Reason.BAD_KEY_TYPE),
        ({"alg": None}, Reason.UNSUPPORTED_ALG),
        ({"alg": ["ML-DSA-44"]}, Reason.UNSUPPORTED_ALG),
        ({"alg": "ml-dsa-44"}, Reason.UNSUPPORTED_ALG),
        ({"alg": "none"}, Reason.UNSUPPORTED_ALG),
        ({"alg": "ML-DSA-65"}, Reason.BAD_KEY),  # pub has another set's length
        ({"pub": 1}, Reason.BAD_ENCODING),
        ({"use": "enc"}, Reason.KEY_USE),
        ({"key_ops": ["encrypt"]}, Reason.KEY_USE),
        ({"key_ops": "verify"}, Reason.KEY_USE),
    ],
)
def test_public_import_rejects(change: dict[str, Any], reason: Reason) -> None:
    rejected(jwk.import_public_jwk, {**public_jwk(), **change}, reason)


@pytest.mark.parametrize("member", ["alg", "pub"])
def test_alg_and_pub_are_required(member: str) -> None:
    value = private_jwk()
    del value[member]
    rejected(jwk.import_private_jwk, value, Reason.MISSING_MEMBER)
    del value["priv"]
    rejected(jwk.import_public_jwk, value, Reason.MISSING_MEMBER)


def test_public_import_rejects_a_private_key() -> None:
    rejected(jwk.import_public_jwk, private_jwk(), Reason.PRIVATE_IN_PUBLIC)


def test_seed_must_derive_pub() -> None:
    value = {**private_jwk(), "pub": public_jwk()["pub"]}
    rejected(jwk.import_private_jwk, value, Reason.KEY_MISMATCH)


@pytest.mark.parametrize("member", ["pub", "priv"])
@pytest.mark.parametrize("spoil", [lambda s: s + "=", non_canonical, lambda s: s + "\n"])
def test_base64url_must_be_canonical(member: str, spoil: Any) -> None:
    value = private_jwk()
    value[member] = spoil(value[member])
    rejected(jwk.import_private_jwk, value, Reason.BAD_ENCODING)


def test_not_an_object() -> None:
    rejected(jwk.import_public_jwk, "{}", Reason.BAD_KEY)


def test_errors_and_reprs_never_contain_the_seed() -> None:
    key = jwk.generate_private_key("ML-DSA-44")
    good = key.to_private_jwk()
    seed = good["priv"]
    seed_hex = b64url_decode(seed).hex()
    shown = [repr(key), str(key), repr(key.public_key())]
    for change in (
        {"alg": "ML-DSA-65"},
        {"priv": seed + "="},
        {"priv": seed + "AA"},
        {"pub": public_jwk()["pub"]},
    ):
        with pytest.raises(InvalidKey) as caught:
            jwk.import_private_jwk({**good, **change})
        shown += [str(caught.value), repr(caught.value)]
    with pytest.raises(InvalidKey) as caught:
        jwk.import_public_jwk(good)
    shown.append(str(caught.value))
    for text in shown:
        assert seed[:24] not in text
        assert seed_hex[:32] not in text
