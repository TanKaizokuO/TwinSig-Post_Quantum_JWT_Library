"""ES256 keys (RFC 7518 sections 3.4 and 6.2), accepted only under the `classical-allowed` policy.

This is separate from `twinsig.jwk`, which stays AKP only. A signature is the 64-byte r||s of JOSE,
not the DER form that the composite algorithms use.
"""

import hashlib
import json
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from twinsig._codec import b64url_decode, b64url_encode
from twinsig._mldsa import Sign, Verify
from twinsig.errors import InvalidKey, Reason
from twinsig.jwk import PrivateKey, PublicKey

ALG = "ES256"
_SIZE = 32  # bytes in a coordinate, in d, and in each of r and s


class ES256PublicKey(PublicKey):
    """`public_bytes` is the uncompressed point."""

    __slots__ = ()

    def _members(self) -> dict[str, str]:
        x, y = self.public_bytes[1 : 1 + _SIZE], self.public_bytes[1 + _SIZE :]
        return {"crv": "P-256", "kty": "EC", "x": b64url_encode(x), "y": b64url_encode(y)}

    def thumbprint(self) -> str:
        """RFC 7638 SHA-256 thumbprint over `crv`, `kty`, `x` and `y`."""
        canonical = json.dumps(self._members(), separators=(",", ":"), sort_keys=True)
        return b64url_encode(hashlib.sha256(canonical.encode()).digest())

    def to_jwk(self) -> dict[str, str]:
        return {**self._members(), "alg": ALG, "kid": self.thumbprint()}


class ES256PrivateKey(PrivateKey):
    __slots__ = ()

    def to_private_jwk(self) -> dict[str, str]:
        """The JWK with the secret `d` member. Do not log it or publish it."""
        return {**self.public_key().to_jwk(), "d": b64url_encode(self._private_bytes)}


def _verifier(key: ec.EllipticCurvePublicKey) -> Verify:
    def verify(signature: bytes, data: bytes) -> bool:
        if len(signature) != 2 * _SIZE:
            return False
        r, s = int.from_bytes(signature[:_SIZE]), int.from_bytes(signature[_SIZE:])
        try:
            key.verify(utils.encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            return False
        return True

    return verify


def _signer(key: ec.EllipticCurvePrivateKey) -> Sign:
    def sign(data: bytes) -> bytes:
        r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(_SIZE) + s.to_bytes(_SIZE)

    return sign


def _public(key: ec.EllipticCurvePublicKey) -> ES256PublicKey:
    point = key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return ES256PublicKey(ALG, point, _verifier(key))


def _member(jwk: Mapping[str, object], name: str) -> bytes:
    if name not in jwk:
        raise InvalidKey(Reason.MISSING_MEMBER, f"{name} is required")
    try:
        raw = b64url_decode(jwk[name])
    except ValueError:
        raise InvalidKey(Reason.BAD_ENCODING, f"{name} is not canonical base64url") from None
    if len(raw) != _SIZE:
        raise InvalidKey(Reason.BAD_KEY, f"{name} has the wrong length for P-256")
    return raw


def _public_from_jwk(jwk: Mapping[str, object], operation: str) -> ES256PublicKey:
    if not isinstance(jwk, Mapping):
        raise InvalidKey(Reason.BAD_KEY, "JWK is not an object")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise InvalidKey(Reason.BAD_KEY_TYPE, "not an EC P-256 key")
    # alg is optional for EC keys (RFC 7517 section 4.4). Here a P-256 key is an ES256 key.
    if jwk.get("alg", ALG) != ALG:
        raise InvalidKey(Reason.UNSUPPORTED_ALG, "alg is not ES256")
    if "use" in jwk and jwk["use"] != "sig":
        raise InvalidKey(Reason.KEY_USE, "use is not sig")
    if "key_ops" in jwk:
        operations = jwk["key_ops"]
        if not isinstance(operations, list) or operation not in operations:
            raise InvalidKey(Reason.KEY_USE, "key_ops does not allow this operation")
    point = b"\x04" + _member(jwk, "x") + _member(jwk, "y")
    try:
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "x and y are not a point on P-256") from None
    return _public(key)


def _private(key: ec.EllipticCurvePrivateKey) -> ES256PrivateKey:
    d = key.private_numbers().private_value.to_bytes(_SIZE)
    return ES256PrivateKey(_public(key.public_key()), d, _signer(key))


def import_public_jwk(jwk: Mapping[str, object]) -> ES256PublicKey:
    public = _public_from_jwk(jwk, "verify")
    if "d" in jwk:
        raise InvalidKey(Reason.PRIVATE_IN_PUBLIC, "a public key must not contain d")
    return public


def import_private_jwk(jwk: Mapping[str, object]) -> ES256PrivateKey:
    public = _public_from_jwk(jwk, "sign")
    d = int.from_bytes(_member(jwk, "d"))
    try:
        key = _private(ec.derive_private_key(d, ec.SECP256R1()))
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "d is not a valid private key") from None
    if key.public_key().public_bytes != public.public_bytes:
        raise InvalidKey(Reason.KEY_MISMATCH, "x and y do not match d")
    return key


def generate_private_key() -> ES256PrivateKey:
    return _private(ec.generate_private_key(ec.SECP256R1()))
