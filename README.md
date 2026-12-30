# TwinSig

Experimental. Not audited. Not for production use.

[![check](https://github.com/TanKaizokuO/TwinSig-Post_Quantum_JWT_Library/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/TanKaizokuO/TwinSig-Post_Quantum_JWT_Library/actions/workflows/check.yml)

A small Python library for JSON Web Tokens signed with ML-DSA (RFC 9964) and with composite
ML-DSA + ECDSA or Ed25519 (`draft-ietf-jose-pq-composite-sigs-07`, RFC 10073), with an
[attack suite](attacks/SPEC.md) that shows why both signatures must be checked.

A hybrid token is only as good as the check that **both** signatures are there and valid. Attach two
independent signatures to a token and an attacker can remove the post-quantum one. A composite
signature is one value made of two that do not stand alone. `make demo` shows the difference, offline:

| token | unsafe "any signature" verifier | TwinSig |
|---|---|---|
| two signatures, ML-DSA one removed | accepts | rejects |
| composite, ML-DSA half removed | accepts | rejects |

What is left of the first token is a genuine ES256 signature. TwinSig refuses it under
`require-hybrid` and accepts it, rewritten in compact form, under `classical-allowed`.

## Set up and run

Needs [uv](https://docs.astral.sh/uv/), which brings Python 3.13.

```sh
make setup   # once, needs the network: dependencies and pinned test vectors
make check   # offline: format, lint, types, tests
make demo    # offline: strip the ML-DSA signature and see who notices
make sizes   # offline: token and key set bytes on this machine
```

The comparison with other libraries also needs Go (the pinned toolchain, 1.27.3, is downloaded by
Go itself) and a Node with ML-DSA: `/usr/bin/node` by default, or `make matrix NODE=/path/to/node`.

```sh
make matrix-setup   # once, needs the network
make matrix         # offline; rewrites docs/results/matrix.json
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
make attack TARGET=naive     # the deliberately unsafe verifier fails
```

Each attack names the clause it tests, and each algorithm has a positive control. Details and the
meaning of each outcome: [attacks/SPEC.md](attacks/SPEC.md).

## Results

### Other libraries

Run on 2026-12-26 ([docs/results/matrix.json](docs/results/matrix.json), `make matrix`):

|  | TwinSig | jwcrypto | panva/jose | go-jose | jwx with compsig |
| --- | --- | --- | --- | --- | --- |
| version | 0.1.0 | 1.6.4 | 6.3.1 | v4.1.9 | v4.8.0 + compsig v4.1.0 |
| genuine tokens accepted | 12/12 | 6/6 | 6/6 | 6/6 | 12/12 |
| attack cases rejected | 15/15 | 5/5 | 5/5 | 5/5 | 15/15 |
| attack cases not applicable | 0 | 10 | 10 | 10 | 0 |

A case that is not applicable needs composite support that the library does not have. These results
hold for these versions and this way of calling them; see the [limitations](docs/limitations.md).

Composite tokens interoperate with jwx and `compsig` in both directions for all five algorithms.

### ML-DSA vectors

[jose-pq-interop](https://github.com/CipherraAI/jose-pq-interop) corpus 1.1.0 on 2026-12-26, twinsig 0.1.0
([docs/results/interop.json](docs/results/interop.json), `make interop`): MUST 129/129, SHOULD 19/19,
private key leaks 0.

### Sizes

The same claims, measured on 2026-12-26 with twinsig 0.1.0 and cryptography 51.0.1
([docs/sizes.md](docs/sizes.md)):

| alg | token bytes | JWKS bytes (one key) | token under 4096 |
|---|---|---|---|
| ES256 | 377 | 203 | yes |
| ML-DSA-44 | 3523 | 1853 | yes |
| ML-DSA-65 | 4708 | 2706 | no, over by up to 612 |
| ML-DSA-44-ES256 | 3623 to 3627 | 1945 | yes |
| ML-DSA-65-ES256 | 4810 to 4812 | 2799 | no, over by up to 716 |

4096 bytes is the per-cookie size that [RFC 6265 section 6.1](https://www.rfc-editor.org/rfc/rfc6265#section-6.1) asks browsers to allow.

## Harvest now, decrypt later

Signatures are **not** exposed to harvest-now-decrypt-later. A signed token recorded today holds
nothing to decrypt later. What a future quantum computer threatens is forging new signatures under a
classical key that verifiers still trust, so the deadline is for replacing keys and verifiers, not
for protecting tokens already sent.

## Limitations

This follows a draft that can change, is not audited, and handles no key storage, revocation or
replay. The full list: [docs/limitations.md](docs/limitations.md).

## Future work

- **Security audit.** Get an independent review of the library, its verifier policy and the attack suite.
  Nobody outside the project has audited them.
- **Follow the composite draft.** TwinSig implements `draft-ietf-jose-pq-composite-sigs-07`. Track later
  revisions and the final RFC, and update names, encodings and test vectors when they change.

## Credits

- [jose-pq-interop](https://github.com/CipherraAI/jose-pq-interop): the ML-DSA corpus (CC0) and grader.
- [compsig](https://github.com/jwx-go/compsig) from the jwx-go project: the composite implementation
  TwinSig is checked against.
- The authors of
  [draft-ietf-jose-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/)
  (Lucas Prabel, Sun Shuzhou, John Gray and Tirumaleswar Reddy.K), whose examples the tests verify,
  and of [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073).

## License

[MIT](LICENSE). The vendored corpus keeps its own licence ([sources](tests/vectors/SOURCES.md)).

More of my projects: [github.com/TanKaizokuO](https://github.com/TanKaizokuO)
