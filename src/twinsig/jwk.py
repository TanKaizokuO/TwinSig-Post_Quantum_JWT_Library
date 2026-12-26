"""AKP keys (RFC 9964) for ML-DSA and composite algorithms: import, export, thumbprint, keygen.

A key is bound to exactly one `alg`. Public and private imports are separate calls, so a public key
that carries `priv` is rejected and cannot turn into a signing key.
"""

import hashlib
import json
from collections.abc import Mapping

from twinsig import _mldsa, composite
from twinsig._codec import b64url_decode, b64url_encode
from twinsig._mldsa import MLDSA, Sign, Verify
from twinsig.composite import CompositeAlgorithm
from twinsig.errors import InvalidKey, Reason

_Algorithm = MLDSA | CompositeAlgorithm

_ALGORITHMS: dict[str, _Algorithm] = {
    **{a.name: a for a in (_mldsa.ML_DSA_44, _mldsa.ML_DSA_65, _mldsa.ML_DSA_87)},
    **composite.ALGORITHMS,
}


class PublicKey:
    """A verification key. Build one with `import_public_jwk` or `PrivateKey.public_key`."""

    __slots__ = ("_verify", "alg", "public_bytes")

    def __init__(self, alg: str, public_bytes: bytes, verify: Verify) -> None:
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

    def __init__(self, public: PublicKey, private_bytes: bytes, sign: Sign) -> None:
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


def _algorithm(name: object, enable_draft: str | None) -> _Algorithm:
    if not isinstance(name, str) or name not in _ALGORITHMS:
        raise InvalidKey(Reason.UNSUPPORTED_ALG, "alg is not a supported algorithm")
    algorithm = _ALGORITHMS[name]
    if algorithm.draft is not None and enable_draft != algorithm.draft:
        raise InvalidKey(Reason.DRAFT_NOT_ENABLED, "alg is from a draft that was not enabled")
    return algorithm


def _jwk_algorithm(jwk: Mapping[str, object], enable_draft: str | None) -> _Algorithm:
    if not isinstance(jwk, Mapping):
        raise InvalidKey(Reason.BAD_KEY, "JWK is not an object")
    if jwk.get("kty") != "AKP":
        raise InvalidKey(Reason.BAD_KEY_TYPE, "kty is not AKP")
    if "alg" not in jwk:
        raise InvalidKey(Reason.MISSING_MEMBER, "alg is required")
    return _algorithm(jwk["alg"], enable_draft)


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


def _public(algorithm: _Algorithm, raw: bytes) -> PublicKey:
    try:
        verify = algorithm.load_public(raw)
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "pub is not a valid public key") from None
    return PublicKey(algorithm.name, raw, verify)


def _private(algorithm: _Algorithm, raw: bytes) -> PrivateKey:
    try:
        public_bytes, sign = algorithm.load_private(raw)
    except ValueError:
        raise InvalidKey(Reason.BAD_KEY, "priv is not a valid private key") from None
    return PrivateKey(_public(algorithm, public_bytes), raw, sign)


def import_public_jwk(jwk: Mapping[str, object], *, enable_draft: str | None = None) -> PublicKey:
    """Load a verification key. Composite algorithms need `enable_draft=composite.DRAFT`."""
    algorithm = _jwk_algorithm(jwk, enable_draft)
    if "priv" in jwk:
        raise InvalidKey(Reason.PRIVATE_IN_PUBLIC, "a public key must not contain priv")
    _check_use(jwk, "verify")
    return _public(algorithm, _member(jwk, "pub", algorithm.public_length))


def import_private_jwk(jwk: Mapping[str, object], *, enable_draft: str | None = None) -> PrivateKey:
    """Load a signing key. `pub` is required and must be the key that `priv` derives."""
    algorithm = _jwk_algorithm(jwk, enable_draft)
    _check_use(jwk, "sign")
    public_bytes = _member(jwk, "pub", algorithm.public_length)
    key = _private(algorithm, _member(jwk, "priv", algorithm.private_length))
    if key.public_key().public_bytes != public_bytes:
        raise InvalidKey(Reason.KEY_MISMATCH, "pub does not match priv")
    return key


def thumbprint(jwk: Mapping[str, object], *, enable_draft: str | None = None) -> str:
    """Thumbprint of a public or private JWK. Only the public members are read."""
    algorithm = _jwk_algorithm(jwk, enable_draft)
    return _public(algorithm, _member(jwk, "pub", algorithm.public_length)).thumbprint()


def generate_private_key(alg: str, *, enable_draft: str | None = None) -> PrivateKey:
    algorithm = _algorithm(alg, enable_draft)
    return _private(algorithm, algorithm.generate())
