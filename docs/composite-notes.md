# Composite signatures: notes

Pinned to `draft-ietf-jose-pq-composite-sigs-07` (repository commit `ba1b1f9`). The construction is
RFC 10073. The draft can still change, so composite keys load only with
`enable_draft="jose-composite-07"`.

## Construction

    M'  = "CompositeAlgorithmSignatures2025" || Label || 0x00 || PH(JWS signing input)
    sig = ML-DSA.Sign(M', context=Label) || Trad.Sign(M')

The `0x00` is the length of the composite context, which JOSE fixes as empty. The ML-DSA context is
the label, not empty: this differs from a plain ML-DSA JWS (RFC 9964).

| alg | PH | Traditional half | pub bytes | priv bytes | signature bytes |
|---|---|---|---|---|---|
| ML-DSA-44-ES256 | SHA-256 | ECDSA P-256, SHA-256 | 1312 + 65 | 32 + 51 | 2420 + DER, at most 72 |
| ML-DSA-65-ES256 | SHA-512 | ECDSA P-256, SHA-256 | 1952 + 65 | 32 + 51 | 3309 + DER, at most 72 |
| ML-DSA-65-ES384 | SHA-512 | ECDSA P-384, SHA-384 | 1952 + 97 | 32 + 64 | 3309 + DER, at most 104 |
| ML-DSA-87-ES384 | SHA-512 | ECDSA P-384, SHA-384 | 2592 + 97 | 32 + 64 | 4627 + DER, at most 104 |
| ML-DSA-44-Ed25519 | SHA-512 | Ed25519 | 1312 + 32 | 32 + 32 | 2420 + 64 |

## Strictness

- The signature is split at the fixed ML-DSA length. Both halves are checked, and there is one
  `bad_signature` reason for every failure.
- The ECDSA signature must be the exact DER `Ecdsa-Sig-Value`. Raw `r||s`, long-form lengths, padded
  integers and trailing bytes are rejected.
  `cryptography` 51.0.1 already refuses these; the decode and re-encode comparison keeps the rule
  in this code, where it does not depend on the backend.
- The ECDSA private key must be the draft's fixed `ECPrivateKey` template around `d`, with `d` in
  range and no `publicKey` field. `cryptography` writes that field by default, so the template is
  compared byte for byte.
- Public points must be uncompressed (`0x04`) and on the named curve.

## `low_s_ecdsa_replacement_der_hex`

The field is in the two ES384 examples only. The draft repository's README and text do not explain
it; the only description is the commit message "Add low-S verification vectors for the P-384
composites". Checked arithmetically: it has the same `r` as the published ECDSA half and `s' = n - s`,
where the published `s` is in the upper half of the order and `s'` in the lower. Both forms verify.

So a composite token with an ECDSA half has a second valid signature, which anyone can compute. The
draft allows it and TwinSig accepts both. **Do not use a signature, or a hash of the token, as an
identifier.** Use `jti`.

## What the published examples prove

`tests/test_composite.py` checks, for all five: the token verifies, the signing input, `M'`, the
signature, the public key and the `kid` thumbprint match byte for byte, the private key loads and
derives that public key, and a fresh signature from it verifies. ML-DSA and ECDSA signing are
randomised here, so only the Ed25519 half can be reproduced byte for byte, and it is.

## Interoperation

With jwx v4.8.0 and `compsig` v4.1.0 (Go 1.27.3), for all five algorithms, both ways: tokens signed
by TwinSig verify there, and tokens signed there with fresh keys verify in TwinSig under
`require-hybrid`. `make matrix` repeats this and records it in `results/matrix.json` under `interop`.
That is one other implementation, and only compact JWTs.
