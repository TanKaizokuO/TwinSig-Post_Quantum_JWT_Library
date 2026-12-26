"""The jwcrypto adapter: `jwt.JWT` with a JWK set and an algorithm allow-list.

It only calls the public API. One request per line on stdin, one `{id, outcome, detail}` per line
on stdout (see attacks/matrix.py). An error the library documents is "reject" and any other
exception is "crash".

python -I adapters/python/jwcrypto_adapter.py [--info]
"""

import json
import platform
import sys
from importlib.metadata import version
from typing import Any

from jwcrypto import jwk, jwt
from jwcrypto.common import JWException

ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"]


def load(jwks: dict[str, Any]) -> jwk.JWKSet:
    return jwk.JWKSet.from_json(json.dumps(jwks))


def check(request: dict[str, Any]) -> None:
    if request.get("op") == "load_jwks":
        load(request["jwks"])
        return
    jwt.JWT(
        jwt=request["token"],
        key=load(request["jwks"]),
        algs=request["algorithms"],
        check_claims={"iss": request["issuer"], "aud": request["audience"], "exp": None},
        expected_type="JWS",
    )


def answer(request: dict[str, Any]) -> dict[str, str]:
    try:
        check(request)
    except (JWException, ValueError) as error:
        outcome, detail = "reject", f"{type(error).__name__}: {error}"
    except Exception as error:  # not an error the library documents
        outcome, detail = "crash", f"{type(error).__name__}: {error}"
    else:
        outcome, detail = "accept", ""
    return {"id": request["id"], "outcome": outcome, "detail": detail}


def main() -> None:
    if sys.argv[1:] == ["--info"]:
        info = {
            "library": "jwcrypto",
            "version": version("jwcrypto"),
            "runtime": f"Python {platform.python_version()}, cryptography "
            f"{version('cryptography')}",
            "algorithms": ALGORITHMS,
        }
        print(json.dumps(info))
        return
    for line in sys.stdin:
        print(json.dumps(answer(json.loads(line))), flush=True)


if __name__ == "__main__":
    main()
