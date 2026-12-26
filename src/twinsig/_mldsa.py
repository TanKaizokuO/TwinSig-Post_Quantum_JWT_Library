"""The three ML-DSA parameter sets, used alone (RFC 9964) and inside composites (RFC 10073)."""

from collections.abc import Callable
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

SEED_LENGTH = 32

Verify = Callable[[bytes, bytes], bool]  # (signature, data)
Sign = Callable[[bytes], bytes]


@dataclass(frozen=True)
class MLDSA:
    """Pure ML-DSA. The private key is the seed. The context is empty unless one is given."""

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
    signature_length: int
    private_length: int = SEED_LENGTH
    draft: str | None = None

    def load_public(self, raw: bytes, context: bytes | None = None) -> Verify:
        key = self.public_class.from_public_bytes(raw)

        def verify(signature: bytes, data: bytes) -> bool:
            try:
                key.verify(signature, data, context)
            except InvalidSignature:
                return False
            return True

        return verify

    def load_private(self, raw: bytes, context: bytes | None = None) -> tuple[bytes, Sign]:
        key = self.private_class.from_seed_bytes(raw)

        def sign(data: bytes) -> bytes:
            return key.sign(data, context)

        return key.public_key().public_bytes_raw(), sign

    def generate(self) -> bytes:
        return self.private_class.generate().private_bytes_raw()


ML_DSA_44 = MLDSA("ML-DSA-44", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312, 2420)
ML_DSA_65 = MLDSA("ML-DSA-65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309)
ML_DSA_87 = MLDSA("ML-DSA-87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627)
