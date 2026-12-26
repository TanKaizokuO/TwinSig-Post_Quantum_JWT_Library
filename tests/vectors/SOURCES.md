# Test vector sources

`manifest.json` is the list the tooling reads. Vendored files are committed here. The others are
downloaded into `.vectors/` (ignored by git) by `make vectors`, which checks each SHA-256 before it
writes the file. Tests fail, and do not skip, when a file is missing.

| Source | Commit | Licence |
|---|---|---|
| [ietf-wg-jose/draft-ietf-jose-pq-composite-sigs](https://github.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs), the five JOSE examples (draft -07) | `ba1b1f9660b428de954de5270fddf24d723b3aa9` | IETF contribution under BCP 78 and the IETF Trust terms. It is not clear whether test vectors are code components, so they are not committed. |
| [CipherraAI/jose-pq-interop](https://github.com/CipherraAI/jose-pq-interop), corpus 1.1.0 (148 vectors) | `9ed1512dd3f1e4e54dd91d09463232e2c28f5b41` | Vectors are CC0-1.0 and committed with their `LICENSE`. The grader and reference verifier are Apache-2.0 and only downloaded. |

The corpus includes the RFC 9964 Appendix A.1 examples (the `kat-*` vectors). The corpus publishes them under
CC0-1.0 with the rest. The examples themselves come from the RFC, which the IETF Trust's terms cover
(https://trustee.ietf.org/license-info). They are used here unchanged, as test data, and the MIT licence of
this repository does not cover them.

## Files

| File | URL | SHA-256 |
|---|---|---|
| `.vectors/draft-07/ML-DSA-44-ES256.jose.json` | https://raw.githubusercontent.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/ba1b1f9660b428de954de5270fddf24d723b3aa9/examples/jose/examples/ML-DSA-44-ES256.jose.json | `69c081c0d3ff3ed304a31f2d7a0253c5293f517029f033c76394e9a256f143c9` |
| `.vectors/draft-07/ML-DSA-65-ES256.jose.json` | https://raw.githubusercontent.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/ba1b1f9660b428de954de5270fddf24d723b3aa9/examples/jose/examples/ML-DSA-65-ES256.jose.json | `4d9ec256fec734970032b767e67c2dbcc78eb42cc27e591f2c24df55df1267e1` |
| `.vectors/draft-07/ML-DSA-65-ES384.jose.json` | https://raw.githubusercontent.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/ba1b1f9660b428de954de5270fddf24d723b3aa9/examples/jose/examples/ML-DSA-65-ES384.jose.json | `4aea0a4513d7a2d80dba5c75791bafefdd011ecc9de2ccb591ebb1d15119ee75` |
| `.vectors/draft-07/ML-DSA-87-ES384.jose.json` | https://raw.githubusercontent.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/ba1b1f9660b428de954de5270fddf24d723b3aa9/examples/jose/examples/ML-DSA-87-ES384.jose.json | `aa3142812ef6bef9b84cdae874435df4070e3e9b5b7be2216c647e243d8351df` |
| `.vectors/draft-07/ML-DSA-44-Ed25519.jose.json` | https://raw.githubusercontent.com/ietf-wg-jose/draft-ietf-jose-pq-composite-sigs/ba1b1f9660b428de954de5270fddf24d723b3aa9/examples/jose/examples/ML-DSA-44-Ed25519.jose.json | `40bff42126308caeca93a1bf2bf78cf8c82d5af8a8b4f33ff6d90bbb94b06af6` |
| `tests/vectors/jose-pq-interop/mldsa-jose.json` | https://raw.githubusercontent.com/CipherraAI/jose-pq-interop/9ed1512dd3f1e4e54dd91d09463232e2c28f5b41/vectors/mldsa-jose.json | `cd428782432d55318cb484c7242a842b87051f053038372cdf75f8bbf72952e6` |
| `tests/vectors/jose-pq-interop/LICENSE` | https://raw.githubusercontent.com/CipherraAI/jose-pq-interop/9ed1512dd3f1e4e54dd91d09463232e2c28f5b41/vectors/LICENSE | `a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499` |
| `.vectors/jose-pq-interop/tools/grade.py` | https://raw.githubusercontent.com/CipherraAI/jose-pq-interop/9ed1512dd3f1e4e54dd91d09463232e2c28f5b41/tools/grade.py | `3e955666c438639bfbfd0d6a0dab9c1cc8779eb5b1ff19cf86c2002be6835053` |
| `.vectors/jose-pq-interop/reference/jpi_ref.py` | https://raw.githubusercontent.com/CipherraAI/jose-pq-interop/9ed1512dd3f1e4e54dd91d09463232e2c28f5b41/reference/jpi_ref.py | `ceb33edd6060cb26d0f0927466bd653c46f525da36a431ef2bf69f822773a2fc` |
