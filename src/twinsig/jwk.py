"""AKP keys (RFC 9964): import, export, thumbprint and key generation.

A key is bound to exactly one `alg`. Public and private imports are separate calls, so a public key
that carries `priv` is rejected and cannot turn into a signing key.
"""

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from twinsig._codec import b64url_decode, b64url_encode
from twinsig.errors import InvalidKey, Reason

_Verify = Callable[[bytes, bytes], bool]
_Sign = Callable[[bytes], bytes]


@dataclass(frozen=True)
class _MLDSA:
    """Pure ML-DSA with an empty context (RFC 9964 section 5). The private key is the seed."""

    name: str
    private_class: (
        type[mldsa.MLDSA44PrivateKey]
        | type[mldsa.MLDSA65PrivateKey]
        | type[mldsa.MLDSA87PrivateKey]
    )
    public_class: (
        type[mldsa.MLDSA44PublicKey] | type[mldsa.MLDSA65PublicKey] | type[mldsa.MLDSA87PublicKey]
    )
    public_length: int
    private_length: int = 32

    def load_public(self, raw: bytes) -> _Verify:
        key = self.public_class.from_public_bytes(raw)

        def verify(signature: bytes, data: bytes) -> bool:
            try:
                key.verify(signature, data)
            except InvalidSignature:
                return False
            return True

        return verify

    def load_private(self, raw: bytes) -> tuple[bytes, _Sign]:
        key = self.private_class.from_seed_bytes(raw)
        return key.public_key().public_bytes_raw(), key.sign

    def generate(self) -> bytes:
        return self.private_class.generate().private_bytes_raw()


_ALGORITHMS = {
    a.name: a
    for a in (
        _MLDSA("ML-DSA-44", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312),
        _MLDSA("ML-DSA-65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952),
        _MLDSA("ML-DSA-87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592),
    )
}


class PublicKey:
    """A verification key. Build one with `import_public_jwk` or `PrivateKey.public_key`."""

    __slots__ = ("_verify", "alg", "public_bytes")

    def __init__(self, alg: str, public_bytes: bytes, verify: _Verify) -> None:
        self.alg = alg
        self.public_bytes = public_bytes
        self._verify = verify

    def verify(self, signature: bytes, data: bytes) -> bool:
        return self._verify(signature, data)

    def thumbprint(self) -> str:
        """RFC 7638 SHA-256 thumbprint over `alg`, `kty` and `pub` (RFC 9964 section 6)."""
        members = {"alg": self.alg, "kty": "AKP", "pub": b64url_encode(self.public_bytes)}
        canonical = json.dumps(members, separators=(",", ":"), sort_keys=True)
        return b64url_encode(hashlib.sha256(canonical.encode()).digest())

    def to_jwk(self) -> dict[str, str]:
        return {
            "kty": "AKP",
            "alg": self.alg,
            "pub": b64url_encode(self.public_bytes),
            "kid": self.thumbprint(),
        }

    def __repr__(self) -> str:
        return f"PublicKey(alg={self.alg!r}, thumbprint={self.thumbprint()!r})"


class PrivateKey:
    """A signing key. Its `repr` shows the public thumbprint only."""

    __slots__ = ("_private_bytes", "_public", "_sign")

    def __init__(self, public: PublicKey, private_bytes: bytes, sign: _Sign) -> None:
        self._public = public
        self._private_bytes = private_bytes
        self._sign = sign

    @property
    def alg(self) -> str:
        return self._public.alg

    def public_key(self) -> PublicKey:
        return self._public

    def sign(self, data: bytes) -> bytes:
        return self._sign(data)

    def to_private_jwk(self) -> dict[str, str]:
        """The JWK with the secret `priv` member. Do not log it or publish it."""
        return {**self._public.to_jwk(), "priv": b64url_encode(self._private_bytes)}

    def __repr__(self) -> str:
        return f"PrivateKey(alg={self.alg!r}, thumbprint={self._public.thumbprint()!r})"


def _algorithm(name: object) -> _MLDSA:
    if not isinstance(name, str) or name not in _ALGORITHMS:
        raise InvalidKey(Reason.UNSUPPORTED_ALG, "alg is not a supported algorithm")
    return _ALGORITHMS[name]


def _jwk_algorithm(jwk: Mapping[str, object]) -> _MLDSA:
    if not isinstance(jwk, Mapping):
        raise InvalidKey(Reason.BAD_KEY, "JWK is not an object")
    if jwk.get("kty") != "AKP":
        raise InvalidKey(Reason.BAD_KEY_TYPE, "kty is not AKP")
    if "alg" not in jwk:
        raise InvalidKey(Reason.MISSING_MEMBER, "alg is required")
    return _algorithm(jwk["alg"])


def _member(jwk: Mapping[str, object], name: str, length: int) -> bytes:
    if name not in jwk:
        raise InvalidKey(Reason.MISSING_MEMBER, f"{name} is required")
    try:
        raw = b64url_decode(jwk[name])
    except ValueError:
        raise InvalidKey(Reason.BAD_ENCODING, f"{name} is not canonical base64url") from None
    if len(raw) != length:
        raise InvalidKey(Reason.BAD_KEY, f"{name} has the wrong length for alg")
    return raw


def _check_use(jwk: Mapping[str, object], operation: str) -> None:
    """RFC 7517 sections 4.2 and 4.3: honour `use` and `key_ops` when they are present."""
    if "use" in jwk and jwk["use"] != "sig":
        raise InvalidKey(Reason.KEY_USE, "use is not sig")
    if "key_ops" in jwk:
        operations = jwk["key_ops"]
        if not isinstance(operations, list) or operation not in operations:
            raise InvalidKey(Reason.KEY_USE, "key_ops does not allow this operation")


def _public(algorithm: _MLDSA, raw: bytes) -> PublicKey:
    try:
        verify = algorithm.load_public(raw)
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "pub is not a valid public key") from None
    return PublicKey(algorithm.name, raw, verify)


def _private(algorithm: _MLDSA, raw: bytes) -> PrivateKey:
    try:
        public_bytes, sign = algorithm.load_private(raw)
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "priv is not a valid private key") from None
    return PrivateKey(_public(algorithm, public_bytes), raw, sign)


def import_public_jwk(jwk: Mapping[str, object]) -> PublicKey:
    algorithm = _jwk_algorithm(jwk)
    if "priv" in jwk:
        raise InvalidKey(Reason.PRIVATE_IN_PUBLIC, "a public key must not contain priv")
    _check_use(jwk, "verify")
    return _public(algorithm, _member(jwk, "pub", algorithm.public_length))


def import_private_jwk(jwk: Mapping[str, object]) -> PrivateKey:
    """Load a signing key. `pub` is required and must be the key that `priv` derives."""
    algorithm = _jwk_algorithm(jwk)
    _check_use(jwk, "sign")
    public_bytes = _member(jwk, "pub", algorithm.public_length)
    key = _private(algorithm, _member(jwk, "priv", algorithm.private_length))
    if key.public_key().public_bytes != public_bytes:
        raise InvalidKey(Reason.KEY_MISMATCH, "pub does not match priv")
    return key


def thumbprint(jwk: Mapping[str, object]) -> str:
    """Thumbprint of a public or private JWK. Only the public members are read."""
    algorithm = _jwk_algorithm(jwk)
    return _public(algorithm, _member(jwk, "pub", algorithm.public_length)).thumbprint()


def generate_private_key(alg: str) -> PrivateKey:
    algorithm = _algorithm(alg)
    return _private(algorithm, algorithm.generate())
