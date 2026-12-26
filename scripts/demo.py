"""Strip the ML-DSA signature from two kinds of hybrid token and see who still accepts it.

python -m scripts.demo     (or `make demo`)

It makes new keys, contacts nothing and writes nothing. Exit code 0 when the unsafe verifier accepts
the stripped two-signature token and TwinSig rejects both stripped tokens.
"""

import json
import sys
import time
from typing import Any

from attacks import naive
from attacks.forge import AUDIENCE, DRAFT, ISSUER, Issuer, attach, encode, split
from twinsig import es256
from twinsig._codec import b64url_encode
from twinsig.errors import InvalidToken
from twinsig.jwt import Verifier
from twinsig.policy import Policy

CLASSICAL, PQ, COMPOSITE = es256.ALG, "ML-DSA-65", "ML-DSA-65-ES256"


def two_signatures(issuer: Issuer) -> dict[str, Any]:
    """One payload, signed twice on its own each time: JSON serialization, RFC 7515 section 7.2."""
    payload = encode(issuer.claims)
    entries = []
    for alg in (CLASSICAL, PQ):
        protected = encode(issuer.header(alg))
        signature = issuer.key(alg).sign(f"{protected}.{payload}".encode())
        entries.append({"protected": protected, "signature": b64url_encode(signature)})
    return {"payload": payload, "signatures": entries}


def twinsig(token: str, jwks: dict[str, Any], policy: Policy) -> str:
    try:
        Verifier(jwks, ISSUER, AUDIENCE, policy, enable_draft=DRAFT).verify(token)
    except InvalidToken as error:
        return f"reject ({error.reason.value})"
    return "ACCEPT"


def unsafe(token: str, jwks: dict[str, Any]) -> str:
    return "ACCEPT" if naive.verify(token, jwks) else "reject"


def main() -> int:
    issuer = Issuer(int(time.time()))
    both = issuer.jwks(CLASSICAL, PQ)
    one = issuer.jwks(COMPOSITE)

    two = two_signatures(issuer)
    classical = two["signatures"][0]
    stripped = json.dumps({"payload": two["payload"], "signatures": [classical]})
    compact = f"{classical['protected']}.{two['payload']}.{classical['signature']}"

    composite_token = issuer.sign(COMPOSITE)
    signed, _, ecdsa = split(COMPOSITE, composite_token)
    cut = attach(signed, ecdsa)
    relabelled = attach(issuer.signed_as(COMPOSITE, alg=CLASSICAL), ecdsa)

    # (label, token, key set, TwinSig's policy)
    rows = (
        ("composite token, untouched", composite_token, one, Policy.REQUIRE_HYBRID),
        ("two signatures, ML-DSA one removed", stripped, both, Policy.CLASSICAL_ALLOWED),
        ("  the same, rewritten in compact form", compact, both, Policy.REQUIRE_HYBRID),
        ("composite, ML-DSA half removed", cut, one, Policy.REQUIRE_HYBRID),
        ("  the same, relabelled ES256", relabelled, one, Policy.CLASSICAL_ALLOWED),
    )
    print("TwinSig demo. Experimental. Not audited. Not for production use.\n")
    print(f"{'token':<40} {'naive verifier':<16} {'TwinSig':<30} TwinSig's policy")
    results = []
    for label, token, jwks, policy in rows:
        results.append((unsafe(token, jwks), twinsig(token, jwks, policy)))
        print(f"{label:<40} {results[-1][0]:<16} {results[-1][1]:<30} {policy.value}")

    print(
        "\nThe naive verifier is deliberately unsafe: any one valid signature is enough for it.\n"
        "Two independent signatures do not protect each other. The one that is left is a genuine\n"
        "ES256 signature, so only the verifier's policy can refuse it: under classical-allowed,\n"
        f"TwinSig says of the compact form: {twinsig(compact, both, Policy.CLASSICAL_ALLOWED)}.\n"
        "A composite signature is one value. Its ECDSA half signs a different message and does\n"
        "not stand alone, whatever the policy."
    )
    genuine, *forged = results
    expected = (
        genuine == ("ACCEPT", "ACCEPT")
        and forged[0][0] == "ACCEPT"
        and all(verdict.startswith("reject") for _, verdict in forged)
    )
    if not expected:
        print("\nUNEXPECTED RESULT: the lines above do not show what this demo claims.")
    return 0 if expected else 1


if __name__ == "__main__":
    sys.exit(main())
