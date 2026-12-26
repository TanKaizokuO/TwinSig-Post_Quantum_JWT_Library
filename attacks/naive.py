"""A DELIBERATELY UNSAFE verifier. Never use this code or copy from it.

It accepts a token if ANY signature in it is valid: either half of a composite, or any one
signature of a JSON JWS. It also ignores the header's alg, `crit`, the policy and every claim.
It exists to show that the suite can fail, and it is not part of the installed package.
"""

import json
from collections.abc import Iterator, Mapping
from typing import Any

from twinsig import composite, es256, jwk
from twinsig._codec import b64url_decode, loads_object


def _signatures(token: str) -> Iterator[tuple[bytes, bytes]]:
    """(signing input, signature) for every signature in any of the three serializations."""
    if token.startswith("{"):
        document = json.loads(token)
        payload = document["payload"]
        for entry in document.get("signatures", [document]):
            yield (
                f"{entry['protected']}.{payload}".encode(),
                b64url_decode(entry["signature"]),
            )
    else:
        header, payload, signature = token.split(".")
        loads_object(b64url_decode(header))
        yield f"{header}.{payload}".encode(), b64url_decode(signature)


def _any_signature_valid(key: Mapping[str, Any], signature: bytes, data: bytes) -> bool:
    if key["kty"] == "EC":
        return es256.import_public_jwk(key).verify(signature, data)
    algorithm = composite.ALGORITHMS.get(key["alg"])
    if algorithm is None:
        return jwk.import_public_jwk(key).verify(signature, data)
    public = b64url_decode(key["pub"])
    split_key, split = algorithm.mldsa.public_length, algorithm.mldsa.signature_length
    message = algorithm.message_representative(data)
    post_quantum = algorithm.mldsa.load_public(public[:split_key], algorithm.label)
    traditional = algorithm.traditional.load_public(public[split_key:])
    # The flaw: "or" where the specification says "and".
    return post_quantum(signature[:split], message) or traditional(
        signature[split:] if len(signature) > split else signature, message
    )


def verify(token: str, jwks: Mapping[str, Any]) -> bool:
    try:
        signatures = list(_signatures(token))
    except (ValueError, KeyError, TypeError):
        return False
    return any(
        _any_signature_valid(key, signature, data)
        for data, signature in signatures
        for key in jwks["keys"]
    )
