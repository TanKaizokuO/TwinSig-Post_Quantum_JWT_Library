# TwinSig

Experimental. Not audited. Not for production use.

A small Python library for JSON Web Tokens signed with ML-DSA (RFC 9964) and with composite
ML-DSA + ECDSA or Ed25519 (`draft-ietf-jose-pq-composite-sigs-07`, RFC 10073). An attack suite will
follow.

```sh
make setup   # once, needs the network: dependencies and pinned test vectors
make check   # offline: format, lint, types, tests
```
