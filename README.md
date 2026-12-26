# TwinSig

Experimental. Not audited. Not for production use.

A small Python library for JSON Web Tokens signed with ML-DSA (RFC 9964) and with composite
ML-DSA + ECDSA or Ed25519 (`draft-ietf-jose-pq-composite-sigs-07`, RFC 10073), with an
[attack suite](attacks/SPEC.md) that shows why both signatures must be checked.

```sh
make setup   # once, needs the network: dependencies and pinned test vectors
make check   # offline: format, lint, types, tests
```

## Library

```python
from twinsig import composite, jwk, jwt

key = jwk.generate_private_key("ML-DSA-65-ES256", enable_draft=composite.DRAFT)
token = jwt.sign({"iss": "https://issuer.example", "aud": "api", "exp": 1900000000}, key)

jwks = {"keys": [key.public_key().to_jwk()]}
verifier = jwt.Verifier(jwks, "https://issuer.example", "api", enable_draft=composite.DRAFT)
print(verifier.verify(token).claims)  # or InvalidToken
```

| Policy | Accepts |
|---|---|
| `require-hybrid` (default) | composite ML-DSA only |
| `pq-or-hybrid` | composite and plain ML-DSA |
| `classical-allowed` | the above and ES256 |

Composite algorithms are still an IETF draft, so they need `enable_draft`. The policy is checked
before any signature work, and the algorithm comes from the key that `kid` names, not from the token
alone. `exp`, `iss` and `aud` are required, `nbf` is honoured and the default leeway is 0.

## Command line

```sh
draft="--enable-draft jose-composite-07"   # in zsh, write ${=draft} below
who="--iss https://issuer.example --aud api"
uv run twinsig keygen --alg ML-DSA-65-ES256 --private key.priv.json --jwks jwks.json $draft
uv run twinsig sign --key key.priv.json --sub alice $who $draft > token.txt
uv run twinsig verify --jwks jwks.json $who $draft < token.txt
uv run twinsig inspect < token.txt         # decodes only, verifies nothing
```

`keygen` writes the private key with mode 0600 and never overwrites a file. Do not use a composite
component key anywhere else, and do not use a signature as a token identifier
([notes](docs/composite-notes.md)).

## Attack suite

```sh
make attack TARGET=twinsig   # every case is rejected
make attack TARGET=naive     # a deliberately unsafe "any signature will do" verifier fails
```

Fifteen attacks, each naming the clause it tests, with a positive control for each of the nine
algorithms. Details and the meaning of each outcome: [attacks/SPEC.md](attacks/SPEC.md).
