"""JSON Web Tokens (RFC 7519): signing, and verification against a JWKS under a policy.

A token is checked in this order, and the first failure ends it:

1. compact form and header;
2. the header's `alg` is one the policy allows, before any key is used;
3. `kid` names one key from the JWKS, and the header's `alg` is that key's `alg`;
4. the signature;
5. the claims.
"""

import json
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from twinsig import composite, es256, jwk, mldsa_jws
from twinsig._codec import loads_object
from twinsig.errors import InvalidKey, InvalidToken, Reason
from twinsig.jwk import PrivateKey, PublicKey
from twinsig.policy import Policy, allowed_algorithms


@dataclass(frozen=True)
class VerifiedJwt:
    header: dict[str, Any]
    claims: dict[str, Any]


def sign(claims: Mapping[str, object], key: PrivateKey, *, kid: str | None = None) -> str:
    """Sign `claims` as they are given. `kid` defaults to the key's thumbprint."""
    payload = json.dumps(dict(claims), separators=(",", ":"), allow_nan=False)
    headers = {"typ": "JWT", "kid": kid or key.public_key().thumbprint()}
    return mldsa_jws.sign(payload.encode(), key, headers=headers)


def _load_keys(
    jwks: Mapping[str, object], allowed: frozenset[str], enable_draft: str | None
) -> dict[str, PublicKey]:
    """The keys this verifier can use, by `kid`.

    As RFC 7517 section 5 advises, a key that is unknown, incomplete or invalid is skipped. So is a
    key without a `kid`, which no token could name, and a key that the policy does not allow.
    """
    entries = jwks.get("keys") if isinstance(jwks, Mapping) else None
    if not isinstance(entries, list):
        raise InvalidKey(Reason.BAD_KEY, "a JWKS is an object with a keys array")
    keys: dict[str, PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        key: PublicKey
        try:
            if entry.get("kty") == "AKP":
                key = jwk.import_public_jwk(entry, enable_draft=enable_draft)
            elif entry.get("kty") == "EC":
                key = es256.import_public_jwk(entry)
            else:
                continue
        except InvalidKey:
            continue
        if key.alg not in allowed:
            continue
        if kid in keys:
            raise InvalidKey(Reason.DUPLICATE_KID, "two usable keys share a kid")
        keys[kid] = key
    return keys


def _numeric_date(claims: dict[str, Any], name: str) -> int | float:
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise InvalidToken(Reason.BAD_CLAIM, f"{name} is not a number")
    return value


class Verifier:
    """Verifies tokens from one issuer for one audience.

    `exp`, `iss` and `aud` are required and `nbf` is honoured. `leeway` is in seconds. `clock`
    returns the current time as seconds since the epoch.

    Composite algorithms are still a draft, so they need `enable_draft="jose-composite-07"`. The
    default policy accepts nothing else, so building it without the opt-in is an error.
    """

    def __init__(
        self,
        jwks: Mapping[str, object],
        issuer: str,
        audience: str,
        policy: Policy | str = Policy.REQUIRE_HYBRID,
        *,
        enable_draft: str | None = None,
        leeway: float = 0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(issuer, str) or not isinstance(audience, str):
            raise TypeError("issuer and audience must be strings")
        if not 0 <= leeway < math.inf:
            raise ValueError("leeway must be zero or a positive number of seconds")
        self.policy = Policy(policy)
        if enable_draft not in (None, composite.DRAFT):
            raise InvalidKey(Reason.DRAFT_NOT_ENABLED, "enable_draft names an unsupported draft")
        if self.policy is Policy.REQUIRE_HYBRID and enable_draft is None:
            raise InvalidKey(
                Reason.DRAFT_NOT_ENABLED,
                f"require-hybrid accepts composite algorithms only, which need "
                f"enable_draft={composite.DRAFT!r}",
            )
        self._issuer = issuer
        self._audience = audience
        self._enable_draft = enable_draft
        self._leeway = leeway
        self._clock = clock
        self._allowed = allowed_algorithms(self.policy)
        self._keys = _load_keys(jwks, self._allowed, enable_draft)

    def verify(self, token: str) -> VerifiedJwt:
        """Return the header and claims of a valid token, or raise `InvalidToken`."""
        header, _ = mldsa_jws.parse_header(token)
        alg = header["alg"]
        if alg not in self._allowed:
            raise InvalidToken(Reason.ALG_NOT_ALLOWED, "the policy does not allow this alg")
        if alg in composite.ALGORITHMS and self._enable_draft is None:
            raise InvalidToken(Reason.DRAFT_NOT_ENABLED, "alg is from a draft that was not enabled")
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise InvalidToken(Reason.MISSING_KID, "header has no kid")
        key = self._keys.get(kid)
        if key is None:
            raise InvalidToken(Reason.UNKNOWN_KID, "no usable key has this kid")
        result = mldsa_jws.verify(token, key, allowed_algs=self._allowed)
        return VerifiedJwt(result.header, self._check_claims(result.payload))

    def _check_claims(self, payload: bytes) -> dict[str, Any]:
        try:
            claims = loads_object(payload)
        except ValueError:
            raise InvalidToken(Reason.BAD_JSON, "claims are not a strict JSON object") from None
        for name in ("exp", "iss", "aud"):
            if name not in claims:
                raise InvalidToken(Reason.MISSING_CLAIM, f"{name} is required")

        # The leeway moves `now`, never the claim: a claim can be an integer too big for a float.
        now = self._clock()
        if now - self._leeway >= _numeric_date(claims, "exp"):
            raise InvalidToken(Reason.EXPIRED, "the token has expired")
        if "nbf" in claims and now + self._leeway < _numeric_date(claims, "nbf"):
            raise InvalidToken(Reason.NOT_YET_VALID, "the token is not valid yet")
        if "iat" in claims:
            _numeric_date(claims, "iat")

        issuer = claims["iss"]
        if not isinstance(issuer, str):
            raise InvalidToken(Reason.BAD_CLAIM, "iss is not a string")
        if issuer != self._issuer:
            raise InvalidToken(Reason.WRONG_ISSUER, "iss is not the expected issuer")
        audience = claims["aud"]
        audiences = [audience] if isinstance(audience, str) else audience
        if not isinstance(audiences, list) or not all(isinstance(a, str) for a in audiences):
            raise InvalidToken(Reason.BAD_CLAIM, "aud is not a string or a list of strings")
        if self._audience not in audiences:
            raise InvalidToken(Reason.WRONG_AUDIENCE, "aud does not include this audience")
        return claims
