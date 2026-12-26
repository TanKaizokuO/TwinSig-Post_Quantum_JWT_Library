# Token and key set sizes

Measured on 2026-12-26 with twinsig 0.1.0, cryptography 51.0.1 and
Python 3.13.13. Raw numbers: [results/sizes.json](results/sizes.json). Written by
`make sizes-record`; do not edit by hand.

| alg | token bytes | JWKS bytes (one key) | token under 4096 |
|---|---|---|---|
| ES256 | 377 | 203 | yes |
| ML-DSA-44 | 3523 | 1853 | yes |
| ML-DSA-65 | 4708 | 2706 | no, over by up to 612 |
| ML-DSA-44-ES256 | 3623 to 3627 | 1945 | yes |
| ML-DSA-65-ES256 | 4810 to 4812 | 2799 | no, over by up to 716 |

- A token is the whole compact JWS. Its header is `alg`, `typ` and `kid` (the 43-character key
  thumbprint). Each algorithm signed the same claims 200 times.
- A JWKS is compact JSON with one public key and its `kid`.
- The claims:

  ```json
  {"iss":"https://issuer.example","sub":"alice","aud":"api","iat":1798275600,"exp":1798279200,"jti":"3f1b6c2e-8a4d-4f0b-9c7a-2d5e1b9a6c40"}
  ```

## The cookie limit

[RFC 6265 section 6.1](https://www.rfc-editor.org/rfc/rfc6265#section-6.1) says a browser should allow **at least**
4096 bytes per cookie, counted over the name, value and attributes together. It is
the size to plan for, not a hard maximum in every client. A token that is under it here still has to
share it with the cookie's name and attributes, and with larger claims.

Server and proxy limits on header size were not measured.
