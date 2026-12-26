"""Build tokens, honest and forged. Every key is generated here at run time and never written out.

Forging needs more than a library offers, so this takes composite keys apart into their two
components. Nothing here implements a primitive.
"""

import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from twinsig import composite, es256, jwk
from twinsig._codec import b64url_decode, b64url_encode
from twinsig._mldsa import SEED_LENGTH, Sign
from twinsig.jwk import PrivateKey

DRAFT = composite.DRAFT
ISSUER = "https://issuer.example"
AUDIENCE = "api"
HYBRID = tuple(composite.ALGORITHMS)
ECDSA_HYBRID = tuple(a for a in HYBRID if "-ES" in a)
PURE_PQ = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
ALL_ALGS = (*HYBRID, *PURE_PQ, es256.ALG)


def encode(value: Mapping[str, object] | bytes) -> str:
    """base64url of bytes, or of an object as compact JSON."""
    if not isinstance(value, bytes):
        value = json.dumps(value, separators=(",", ":")).encode()
    return b64url_encode(value)


def signing_input(header: Mapping[str, object], claims: Mapping[str, object]) -> str:
    return f"{encode(header)}.{encode(claims)}"


def attach(signed: str, *halves: bytes) -> str:
    return f"{signed}.{b64url_encode(b''.join(halves))}"


def split(alg: str, token: str) -> tuple[str, bytes, bytes]:
    """Signing input, ML-DSA half and traditional half of a composite token."""
    signed, _, encoded = token.rpartition(".")
    signature = b64url_decode(encoded)
    length = composite.ALGORITHMS[alg].mldsa.signature_length
    return signed, signature[:length], signature[length:]


class Issuer:
    """An issuer with one key for each algorithm, made when first used."""

    def __init__(self, now: int) -> None:
        self.claims = {"iss": ISSUER, "aud": AUDIENCE, "exp": now + 3600, "sub": "alice"}
        self._keys: dict[str, PrivateKey] = {}

    def key(self, alg: str) -> PrivateKey:
        if alg not in self._keys:
            self._keys[alg] = (
                es256.generate_private_key()
                if alg == es256.ALG
                else jwk.generate_private_key(alg, enable_draft=DRAFT)
            )
        return self._keys[alg]

    def kid(self, alg: str) -> str:
        return self.key(alg).public_key().thumbprint()

    def public_jwk(self, alg: str) -> dict[str, str]:
        return self.key(alg).public_key().to_jwk()

    def jwks(self, *algs: str) -> dict[str, Any]:
        return {"keys": [self.public_jwk(a) for a in algs]}

    def header(self, signer: str, **changes: object) -> dict[str, object]:
        """The header of an honest token from the `signer` key, with any member replaced."""
        return {"alg": signer, "typ": "JWT", "kid": self.kid(signer), **changes}

    def signed_as(self, signer: str, **changes: object) -> str:
        """The signing input of such a token."""
        return signing_input(self.header(signer, **changes), self.claims)

    def sign(self, alg: str, header: Mapping[str, object] | None = None, **claims: object) -> str:
        """A token signed by the key for `alg`, over any header."""
        signed = signing_input(header or self.header(alg), {**self.claims, **claims})
        return attach(signed, self.key(alg).sign(signed.encode()))

    # --- the two halves of a composite key ------------------------------------------------------

    def _private_parts(self, alg: str) -> tuple[bytes, bytes]:
        private = b64url_decode(self.key(alg).to_private_jwk()["priv"])
        return private[:SEED_LENGTH], private[SEED_LENGTH:]

    def mldsa_sign(self, alg: str, data: bytes, context: bytes | None) -> bytes:
        seed, _ = self._private_parts(alg)
        return (
            composite.ALGORITHMS[alg].mldsa.private_class.from_seed_bytes(seed).sign(data, context)
        )

    def traditional_signer(self, alg: str) -> Sign:
        _, private = self._private_parts(alg)
        return composite.ALGORITHMS[alg].traditional.load_private(private)[1]

    def mldsa_component_jwk(self, alg: str) -> dict[str, str]:
        """The ML-DSA half published on its own. The draft forbids this reuse."""
        parameters = composite.ALGORITHMS[alg].mldsa
        public = self.key(alg).public_key().public_bytes[: parameters.public_length]
        value = {"kty": "AKP", "alg": parameters.name, "pub": b64url_encode(public)}
        return {**value, "kid": jwk.thumbprint(value)}

    def es256_component_jwk(self, alg: str) -> dict[str, str]:
        """The P-256 half published on its own. The draft forbids this reuse."""
        public = self.key(alg).public_key().public_bytes
        point = public[composite.ALGORITHMS[alg].mldsa.public_length :]
        value = {
            "kty": "EC",
            "crv": "P-256",
            "alg": es256.ALG,
            "x": b64url_encode(point[1:33]),
            "y": b64url_encode(point[33:]),
        }
        return {**value, "kid": es256.import_public_jwk(value).thumbprint()}

    def es256_pem(self) -> bytes:
        point = self.key(es256.ALG).public_key().public_bytes
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
        return key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
