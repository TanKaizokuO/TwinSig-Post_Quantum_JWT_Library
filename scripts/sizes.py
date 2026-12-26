"""Measure the bytes of the same claims under five algorithms.

python -m scripts.sizes            print the measurement (`make sizes`)
python -m scripts.sizes --write    also write docs/results/sizes.json and docs/sizes.md

An ECDSA signature in DER varies by a few bytes, so each algorithm signs the claims many times.
"""

import argparse
import json
import platform
import sys
from collections.abc import Sequence
from datetime import date
from importlib.metadata import version
from pathlib import Path
from typing import Any

from twinsig import composite, es256, jwk, jwt

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results" / "sizes.json"
TABLE = ROOT / "docs" / "sizes.md"
ALGORITHMS = ("ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-44-ES256", "ML-DSA-65-ES256")
# Fixed values, so that only the algorithm changes between the rows.
CLAIMS = {
    "iss": "https://issuer.example",
    "sub": "alice",
    "aud": "api",
    "iat": 1798275600,
    "exp": 1798279200,
    "jti": "3f1b6c2e-8a4d-4f0b-9c7a-2d5e1b9a6c40",
}
SAMPLES = 200
# RFC 6265 section 6.1: a browser should allow at least this many bytes for one cookie, counted over
# its name, value and attributes together.
COOKIE_LIMIT = 4096
SOURCE = "https://www.rfc-editor.org/rfc/rfc6265#section-6.1"


def measure(alg: str, samples: int) -> dict[str, Any]:
    key = (
        es256.generate_private_key()
        if alg == es256.ALG
        else jwk.generate_private_key(alg, enable_draft=composite.DRAFT)
    )
    lengths = [len(jwt.sign(CLAIMS, key)) for _ in range(samples)]
    jwks = json.dumps({"keys": [key.public_key().to_jwk()]}, separators=(",", ":"))
    return {"alg": alg, "token_min": min(lengths), "token_max": max(lengths), "jwks": len(jwks)}


def collect(samples: int = SAMPLES) -> dict[str, Any]:
    return {
        "date": date.today().isoformat(),
        "twinsig": version("twinsig"),
        "cryptography": version("cryptography"),
        "python": platform.python_version(),
        "samples": samples,
        "claims": CLAIMS,
        "cookie_limit": COOKIE_LIMIT,
        "cookie_limit_source": SOURCE,
        "rows": [measure(alg, samples) for alg in ALGORITHMS],
    }


def _span(low: int, high: int) -> str:
    return str(low) if low == high else f"{low} to {high}"


def table(data: dict[str, Any]) -> str:
    limit = data["cookie_limit"]
    lines = [
        f"| alg | token bytes | JWKS bytes (one key) | token under {limit} |",
        "|---|---|---|---|",
    ]
    for row in data["rows"]:
        fits = (
            "yes" if row["token_max"] < limit else f"no, over by up to {row['token_max'] - limit}"
        )
        span = _span(row["token_min"], row["token_max"])
        lines.append(f"| {row['alg']} | {span} | {row['jwks']} | {fits} |")
    return "\n".join(lines)


def document(data: dict[str, Any]) -> str:
    return f"""# Token and key set sizes

Measured on {data["date"]} with twinsig {data["twinsig"]}, cryptography {data["cryptography"]} and
Python {data["python"]}. Raw numbers: [results/sizes.json](results/sizes.json). Written by
`make sizes-record`; do not edit by hand.

{table(data)}

- A token is the whole compact JWS. Its header is `alg`, `typ` and `kid` (the 43-character key
  thumbprint). Each algorithm signed the same claims {data["samples"]} times.
- A JWKS is compact JSON with one public key and its `kid`.
- The claims:

  ```json
  {json.dumps(data["claims"], separators=(",", ":"))}
  ```

## The cookie limit

[RFC 6265 section 6.1]({data["cookie_limit_source"]}) says a browser should allow **at least**
{data["cookie_limit"]} bytes per cookie, counted over the name, value and attributes together. It is
the size to plan for, not a hard maximum in every client. A token that is under it here still has to
share it with the cookie's name and attributes, and with larger claims.

Server and proxy limits on header size were not measured.
"""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scripts.sizes", description=__doc__)
    parser.add_argument("--write", action="store_true", help="write the two files in docs/")
    args = parser.parse_args(argv)
    data = collect()
    print("TwinSig sizes. Experimental. Not audited. Not for production use.\n")
    print(table(data))
    print(f"\ncookie limit {COOKIE_LIMIT} bytes: {SOURCE}")
    if args.write:
        RESULTS.parent.mkdir(parents=True, exist_ok=True)
        RESULTS.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        TABLE.write_text(document(data), encoding="utf-8")
        print(f"written: {RESULTS.relative_to(ROOT)}, {TABLE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
