"""Composite ML-DSA with ECDSA or Ed25519: draft-ietf-jose-pq-composite-sigs-07 and RFC 10073.

The specification is still a draft, so keys load only with `enable_draft=DRAFT`.

Both halves sign the raw bytes of one message representative M', and the ML-DSA half uses the
algorithm's label as its context. A composite signature is valid only if both halves are.
"""

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from twinsig import _mldsa
from twinsig._mldsa import MLDSA, SEED_LENGTH, Sign, Verify

DRAFT = "jose-composite-07"
PREFIX = b"CompositeAlgorithmSignatures2025"


@dataclass(frozen=True)
class _ECDSA:
    """Signatures are DER Ecdsa-Sig-Value, not the JOSE r||s form (draft section on encodings).

    The private key is the fixed ECPrivateKey template around d, without the publicKey field.
    Any other DER encoding of it is rejected.
    """

    curve: ec.EllipticCurve
    digest: hashes.HashAlgorithm
    scalar_length: int
    der_prefix: bytes
    der_suffix: bytes

    @property
    def public_length(self) -> int:
        return 1 + 2 * self.scalar_length

    @property
    def private_length(self) -> int:
        return len(self.der_prefix) + self.scalar_length + len(self.der_suffix)

    def load_public(self, raw: bytes) -> Verify:
        if raw[:1] != b"\x04":
            raise ValueError("not an uncompressed point")
        key = ec.EllipticCurvePublicKey.from_encoded_point(self.curve, raw)

        def verify(signature: bytes, data: bytes) -> bool:
            try:
                r, s = utils.decode_dss_signature(signature)
                if utils.encode_dss_signature(r, s) != signature:
                    return False
                key.verify(signature, data, ec.ECDSA(self.digest))
            except (InvalidSignature, ValueError):
                return False
            return True

        return verify

    def load_private(self, raw: bytes) -> tuple[bytes, Sign]:
        start, end = len(self.der_prefix), len(raw) - len(self.der_suffix)
        if (
            len(raw) != self.private_length
            or raw != self.der_prefix + raw[start:end] + self.der_suffix
        ):
            raise ValueError("not the required ECPrivateKey encoding")
        key = ec.derive_private_key(int.from_bytes(raw[start:end]), self.curve)
        public = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )

        def sign(data: bytes) -> bytes:
            return key.sign(data, ec.ECDSA(self.digest))

        return public, sign

    def generate(self) -> bytes:
        d = ec.generate_private_key(self.curve).private_numbers().private_value
        return self.der_prefix + d.to_bytes(self.scalar_length) + self.der_suffix


@dataclass(frozen=True)
class _Ed25519:
    """RFC 8032 encodings. The private key is the 32-byte seed."""

    public_length: int = 32
    private_length: int = 32

    def load_public(self, raw: bytes) -> Verify:
        key = ed25519.Ed25519PublicKey.from_public_bytes(raw)

        def verify(signature: bytes, data: bytes) -> bool:
            try:
                key.verify(signature, data)
            except InvalidSignature:
                return False
            return True

        return verify

    def load_private(self, raw: bytes) -> tuple[bytes, Sign]:
        key = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        return key.public_key().public_bytes_raw(), key.sign

    def generate(self) -> bytes:
        return ed25519.Ed25519PrivateKey.generate().private_bytes_raw()


_P256 = _ECDSA(
    ec.SECP256R1(),
    hashes.SHA256(),
    32,
    bytes.fromhex("30310201010420"),
    bytes.fromhex("a00a06082a8648ce3d030107"),
)
_P384 = _ECDSA(
    ec.SECP384R1(),
    hashes.SHA384(),
    48,
    bytes.fromhex("303e0201010430"),
    bytes.fromhex("a00706052b81040022"),
)


@dataclass(frozen=True)
class CompositeAlgorithm:
    name: str
    label: bytes
    prehash: str
    mldsa: MLDSA
    traditional: _ECDSA | _Ed25519
    draft: str | None = DRAFT

    @property
    def public_length(self) -> int:
        return self.mldsa.public_length + self.traditional.public_length

    @property
    def private_length(self) -> int:
        return SEED_LENGTH + self.traditional.private_length

    def message_representative(self, data: bytes) -> bytes:
        """M' = Prefix || Label || len(ctx) || ctx || PH(M). JOSE requires an empty ctx."""
        return PREFIX + self.label + b"\x00" + hashlib.new(self.prehash, data).digest()

    def load_public(self, raw: bytes) -> Verify:
        split = self.mldsa.public_length
        verify_pq = self.mldsa.load_public(raw[:split], self.label)
        verify_traditional = self.traditional.load_public(raw[split:])

        def verify(signature: bytes, data: bytes) -> bool:
            length = self.mldsa.signature_length
            if len(signature) <= length:
                return False
            message = self.message_representative(data)
            # Both halves are always checked, and the caller learns only that one of them failed.
            pq_ok = verify_pq(signature[:length], message)
            traditional_ok = verify_traditional(signature[length:], message)
            return pq_ok and traditional_ok

        return verify

    def load_private(self, raw: bytes) -> tuple[bytes, Sign]:
        public_pq, sign_pq = self.mldsa.load_private(raw[:SEED_LENGTH], self.label)
        public_traditional, sign_traditional = self.traditional.load_private(raw[SEED_LENGTH:])

        def sign(data: bytes) -> bytes:
            message = self.message_representative(data)
            return sign_pq(message) + sign_traditional(message)

        return public_pq + public_traditional, sign

    def generate(self) -> bytes:
        # Fresh component keys every time: the draft forbids reusing a key from anywhere else.
        return self.mldsa.generate() + self.traditional.generate()


ALGORITHMS = {
    a.name: a
    for a in (
        CompositeAlgorithm(
            "ML-DSA-44-ES256",
            b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
            "sha256",
            _mldsa.ML_DSA_44,
            _P256,
        ),
        CompositeAlgorithm(
            "ML-DSA-65-ES256",
            b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
            "sha512",
            _mldsa.ML_DSA_65,
            _P256,
        ),
        CompositeAlgorithm(
            "ML-DSA-65-ES384",
            b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            "sha512",
            _mldsa.ML_DSA_65,
            _P384,
        ),
        CompositeAlgorithm(
            "ML-DSA-87-ES384",
            b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            "sha512",
            _mldsa.ML_DSA_87,
            _P384,
        ),
        CompositeAlgorithm(
            "ML-DSA-44-Ed25519",
            b"COMPSIG-MLDSA44-Ed25519-SHA512",
            "sha512",
            _mldsa.ML_DSA_44,
            _Ed25519(),
        ),
    )
}
