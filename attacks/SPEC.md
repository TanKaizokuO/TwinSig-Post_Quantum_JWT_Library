# Attack suite

Experimental. Not audited. Not for production use.

```sh
make attack TARGET=twinsig   # recipe exits 0
make attack TARGET=naive     # recipe exits 1 (make itself then reports status 2)
uv run python -m attacks.runner twinsig -v --json results.json
```

The suite makes new keys on every run and contacts nothing.

## How to read it

A **case** is one attack. It has one or more **attempts**, each a token, the public keys the verifier
trusts, the policy it runs, the algorithms it needs, the reason TwinSig is expected to give and why a
correct verifier refuses it.

| Outcome | Meaning |
|---|---|
| `reject` | every applicable attempt was refused |
| `accept` | at least one attempt was accepted |
| `crash` | at least one attempt raised something other than a rejection. It never counts as `reject` |
| `not-applicable` | the target supports none of the algorithms the attempts need |

**Positive controls** (`P-<alg>`, one genuine token per algorithm) run first. If a target refuses one
for an algorithm it claims, its results are **void**: refusing forgeries proves nothing then.

A run passes when it is not void, at least one case was rejected and no case was accepted or crashed.

## Cases

Clause numbers were checked in the published text on 2026-12-26: RFC 7515, 7518, 8725, 9955, 9964,
10073 and `draft-ietf-jose-pq-composite-sigs-07` ("draft -07").

| ID | Attack | Clauses |
|---|---|---|
| A01 | Drop the ML-DSA half and relabel as ES256, also with the P-256 key reused | RFC 9955 section 1.3.4; draft -07 sections 6.2 and 6.3 |
| A02 | Drop the ECDSA or Ed25519 half and relabel as ML-DSA, also with the ML-DSA key reused | RFC 10073 section 9.2.3; RFC 9964 section 5 |
| A03 | Composite label with one half missing | RFC 10073 sections 3.3 and 4.3 |
| A04 | Composite label with one half zero-filled, or ECDSA `r = s = 0` | RFC 10073 section 3.3 |
| A05 | Halves joined from two tokens of the same key | RFC 10073 section 3.3 |
| A06 | One composite algorithm relabelled as another, or signed with another's label | RFC 10073 section 2.2; draft -07 section 6.3 |
| A07 | Header `alg` differs from the key's `alg`, signature valid over that header | RFC 7515 section 5.2 step 8; RFC 8725 section 3.1; RFC 9964 section 3 |
| A08 | ECDSA half as raw `r\|\|s` | draft -07 section 4.2.1 |
| A09 | Bytes after the DER value | draft -07 section 4.2.1; RFC 10073 section 3.3 step 2 |
| A10 | ML-DSA half made with an empty context | RFC 10073 sections 3.2 and 3.3 |
| A11 | Halves made over base64url(`M'`) | RFC 10073 section 3.2; draft -07 section 4 |
| A12 | Valid ES256 token sent to a verifier that requires post-quantum | RFC 7515 section 5.2; RFC 10073 section 9.1 |
| A13 | `alg` `none`, and HS256 keyed with the public key | RFC 7518 section 3.6; RFC 8725 sections 2.1, 3.1 and 3.2 |
| A14 | Two independent signatures in one JSON JWS, with the ML-DSA one removed | RFC 7515 sections 5.2 and 7.2.1; RFC 9955 section 6.2 |
| A15 | Changed payload, changed header, unknown `crit` | RFC 7515 sections 4.1.11 and 5.2 step 8 |
| I01 | **Not an attack.** `(r, n - s)` gives a second valid composite signature | draft -07 section 6.4; RFC 10073 section 9.2.2 |

Notes:

- A11 is the form `jwx` `compsig` signed up to v4.0.6, fixed in v4.1.0 to follow draft -07, as its
  release notes say. A verifier for draft -07 must refuse it.
- A14: TwinSig does not read the JSON serialization at all. The third attempt rewrites the remaining
  signature in compact form. That is a genuine ES256 token, and only a policy that asks for more
  refuses it: `classical-allowed` would accept it. Two independent signatures do not protect each
  other, which is why a composite signature is one value.
- I01 is information only and does not change the verdict. **Do not use a signature, or a hash of a
  token, as an identifier.** Use `jti`.

## The naive verifier

`naive.py` is deliberately unsafe: it accepts a token if **any** signature in it is valid, and ignores
`alg`, `crit`, the policy and the claims. It exists to show that the suite can fail. It accepts A03,
A04, A05, A07, A08, A09, A10, A12, A14 and A15 (the unknown `crit`), and positive controls still pass.
It is not part of the installed package, and nothing in `src/` imports it.
