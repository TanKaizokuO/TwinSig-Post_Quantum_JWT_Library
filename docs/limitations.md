# Limitations

Experimental. Not audited. Not for production use. This is a portfolio and learning project.

## The specification

- Composite JOSE algorithms are an IETF draft. TwinSig follows
  `draft-ietf-jose-pq-composite-sigs-07`, which can still change, including names and encodings. A
  later revision may make today's composite tokens invalid. The construction underneath is RFC 10073.
- Interoperation was tried with one other composite implementation, jwx v4.8.0 with `compsig`
  v4.1.0, and with compact JWTs only.

## The library

- It signs and verifies compact JWS and JWT. No JSON serialization, no JWE, no detached payload, no
  `crit` extension, no nested JWT.
- ES256 is the only classical algorithm on its own. There is no RSA, no EdDSA on its own and no MAC.
- No key storage, rotation, revocation, remote JWKS fetch or certificates. Private keys are plain
  JWKs; the command line writes them with mode 0600 and does not encrypt them.
- No replay protection. `jti`, `sub` and `typ` are not checked.
- Side channels and memory handling are whatever `cryptography` and its OpenSSL provide. Nothing
  wipes key bytes in memory.
- Speed was not measured.

## Hybrid signatures

- A composite signature is **not strongly unforgeable**: its ECDSA half has a second valid form that
  anyone can compute. Use `jti`, never a signature or a token hash, as an identifier.
- Do not use a component key of a composite key anywhere else.
- `require-hybrid` protects only the verifier that runs it. An application that also accepts
  classical tokens for the same purpose can still be attacked through them.
- Two independent signatures in a JSON JWS are not a composite: either can be removed.

## The attack suite and the matrix

- It covers the attacks listed in [attacks/SPEC.md](../attacks/SPEC.md) and no others. Passing it is
  not evidence that a library is secure.
- Results hold for the versions in [results/matrix.json](results/matrix.json), called the way the
  adapters call them: the ordinary JWT verification call with an algorithm allow-list. Other calls,
  other options and the libraries' JSON serialization APIs were not tested.
- A library without composite support runs only the five cases that end in a single-algorithm token.
  Its `not-applicable` cases say nothing about it.
- A rejection does not always show which check refused the token. Several libraries give one generic
  error for every failure.
- jwx has no algorithm list on `jwt.Parse`, so its adapter applies the list by choosing which keys
  to trust.
- go-jose v4.1.9 did not load a key set that holds a composite key: the whole set was refused. This
  fails closed. Its adapter then reads the set key by key, as RFC 7517 section 5 advises, and an
  application that shares a JWKS with composite keys would have to do the same.

## Sizes

- [sizes.md](sizes.md) measures one small set of claims. Larger claims add to every row.
- ML-DSA-65 tokens, plain or composite, do not fit in a 4096-byte cookie. Limits of HTTP servers and
  proxies were not measured.
