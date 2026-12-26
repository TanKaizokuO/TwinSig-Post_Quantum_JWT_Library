"""jose-pq-interop adapter for TwinSig (see the corpus SPEC.md). It only calls the public API.

python -I adapters/python/interop_adapter.py mldsa-jose.json
"""

import base64
import json
import sys
from importlib.metadata import version
from typing import Any

from twinsig import jwk, mldsa_jws


def run(vector: dict[str, Any]) -> dict[str, str]:
    operation = vector["op"]
    if operation == "verify":
        key = jwk.import_public_jwk(vector["jwk"])
        mldsa_jws.verify(vector["jws"], key, allowed_algs=vector["allowed_algs"])
        return {"result": "accept"}
    if operation in ("import_public", "import_private"):
        load = jwk.import_public_jwk if operation == "import_public" else jwk.import_private_jwk
        loaded = load(vector["jwk"])
        # Reported so that the grader can look for the private seed in it.
        return {"result": "accept", "repr": f"{loaded!r} {loaded!s}"}
    if operation == "thumbprint":
        return {"result": "value", "value": jwk.thumbprint(vector["jwk"])}
    if operation == "sign":
        encoded = vector["payload_b64"]
        payload = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        token = mldsa_jws.sign(payload, jwk.import_private_jwk(vector["jwk"]))
        return {"result": "value", "value": token}
    return {"result": "unsupported", "message": f"unknown op {operation}"}


def main() -> None:
    with open(sys.argv[1], encoding="utf-8") as file:
        vectors = json.load(file)["vectors"]
    results = {}
    for vector in vectors:
        try:
            results[vector["id"]] = run(vector)
        except Exception as error:  # any library error is a rejection
            results[vector["id"]] = {
                "result": "reject",
                "message": f"{type(error).__name__}: {error}",
            }
    json.dump({"adapter": "twinsig", "version": version("twinsig"), "results": results}, sys.stdout)


if __name__ == "__main__":
    main()
