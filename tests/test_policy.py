"""Verifier: every policy against every algorithm family, key choice, and claims."""

import json
from functools import cache
from typing import Any

import pytest

from twinsig import composite, es256, jwk, jwt, mldsa_jws
from twinsig._codec import b64url_encode
from twinsig.errors import InvalidKey, InvalidToken, Reason
from twinsig.jwk import PrivateKey, PublicKey
from twinsig.policy import Policy

DRAFT = composite.DRAFT
HYBRID = tuple(composite.ALGORITHMS)
PURE_PQ = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
CLASSICAL = ("ES256",)
EVERY_ALG = HYBRID + PURE_PQ + CLASSICAL
ACCEPTS = {
    Policy.REQUIRE_HYBRID: HYBRID,
    Policy.PQ_OR_HYBRID: HYBRID + PURE_PQ,
    Policy.CLASSICAL_ALLOWED: EVERY_ALG,
}
ISSUER = "https://issuer.example"
AUDIENCE = "api"
NOW = 1_800_000_000


@cache
def key(alg: str) -> PrivateKey:
    if alg == "ES256":
        return es256.generate_private_key()
    return jwk.generate_private_key(alg, enable_draft=DRAFT)


def jwks(*algs: str) -> dict[str, Any]:
    return {"keys": [key(a).public_key().to_jwk() for a in algs]}


def claims(**changes: Any) -> dict[str, Any]:
    value: dict[str, Any] = {"iss": ISSUER, "aud": AUDIENCE, "exp": NOW + 60, **changes}
    return {k: v for k, v in value.items() if v is not ...}


def verifier(
    policy: Policy = Policy.REQUIRE_HYBRID, *algs: str, keys: Any = None, **kwargs: Any
) -> jwt.Verifier:
    kwargs.setdefault("enable_draft", DRAFT)
    kwargs.setdefault("clock", lambda: NOW)
    published = jwks(*(algs or EVERY_ALG)) if keys is None else keys
    return jwt.Verifier(published, ISSUER, AUDIENCE, policy, **kwargs)


def rejected(check: jwt.Verifier, token: Any, reason: Reason) -> None:
    with pytest.raises(InvalidToken) as caught:
        check.verify(token)
    assert caught.value.reason == reason


def signed(payload: bytes, alg: str = "ML-DSA-44-ES256", **headers: object) -> str:
    """A correctly signed token with any payload bytes and header members."""
    headers.setdefault("kid", key(alg).public_key().thumbprint())
    return mldsa_jws.sign(payload, key(alg), headers={k: v for k, v in headers.items() if v != ...})


# --- policy -------------------------------------------------------------------------------------


@pytest.mark.parametrize("policy", list(Policy))
@pytest.mark.parametrize("alg", EVERY_ALG)
def test_every_policy_against_every_algorithm(policy: Policy, alg: str) -> None:
    token = jwt.sign(claims(), key(alg))
    check = verifier(policy)
    if alg in ACCEPTS[policy]:
        result = check.verify(token)
        assert result.header["alg"] == alg
        assert result.claims == claims()
    else:
        rejected(check, token, Reason.ALG_NOT_ALLOWED)


def test_require_hybrid_is_the_default() -> None:
    check = jwt.Verifier(jwks(*EVERY_ALG), ISSUER, AUDIENCE, enable_draft=DRAFT)
    assert check.policy == Policy.REQUIRE_HYBRID


def test_es256_token_fails_although_the_issuer_also_publishes_a_composite_key() -> None:
    check = verifier(Policy.REQUIRE_HYBRID, "ES256", "ML-DSA-65-ES256")
    rejected(check, jwt.sign(claims(), key("ES256")), Reason.ALG_NOT_ALLOWED)
    check.verify(jwt.sign(claims(), key("ML-DSA-65-ES256")))


@pytest.mark.parametrize("alg", ["none", "HS256", "EdDSA", "ES256", "ML-DSA-44"])
def test_policy_is_checked_before_any_signature_work(
    alg: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    check = verifier(Policy.REQUIRE_HYBRID)
    calls: list[str] = []

    def must_not_run(self: PublicKey, signature: bytes, data: bytes) -> bool:
        calls.append(self.alg)
        return True

    monkeypatch.setattr(PublicKey, "verify", must_not_run)
    if alg in EVERY_ALG:
        # Plant the matching key, which key loading would have left out, so that the header, the
        # kid and the key all agree and only the policy stands in the way.
        public = key(alg).public_key()
        check._keys[public.thumbprint()] = public
        kid = public.thumbprint()
    else:
        kid = key("ML-DSA-44-ES256").public_key().thumbprint()
    header = json.dumps({"alg": alg, "kid": kid}).encode()
    token = ".".join(b64url_encode(part) for part in (header, b"{}", b"sig"))
    rejected(check, token, Reason.ALG_NOT_ALLOWED)
    assert calls == []

    # The patch does see the calls that are made: this policy allows the alg.
    check.verify(signed(json.dumps(claims()).encode()))
    assert calls == ["ML-DSA-44-ES256"]


@pytest.mark.parametrize("enable_draft", [None, "jose-composite-06", ""])
def test_require_hybrid_without_the_opt_in_fails_when_built(enable_draft: str | None) -> None:
    with pytest.raises(InvalidKey) as caught:
        verifier(Policy.REQUIRE_HYBRID, enable_draft=enable_draft)
    assert caught.value.reason == Reason.DRAFT_NOT_ENABLED


@pytest.mark.parametrize("policy", [Policy.PQ_OR_HYBRID, Policy.CLASSICAL_ALLOWED])
def test_other_policies_without_the_opt_in_refuse_composite(policy: Policy) -> None:
    check = verifier(policy, enable_draft=None)
    check.verify(jwt.sign(claims(), key("ML-DSA-44")))
    rejected(check, jwt.sign(claims(), key("ML-DSA-44-ES256")), Reason.DRAFT_NOT_ENABLED)
    with pytest.raises(InvalidKey):
        verifier(policy, enable_draft="jose-composite-08")


def test_unknown_policy() -> None:
    with pytest.raises(ValueError, match="not a valid Policy"):
        verifier("any")  # type: ignore[arg-type]


# --- keys ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("kid", [..., "", 7, None, ["a"]])
def test_token_without_a_usable_kid(kid: object) -> None:
    token = signed(json.dumps(claims()).encode(), kid=kid)
    rejected(verifier(), token, Reason.MISSING_KID)


def test_unknown_kid() -> None:
    token = signed(json.dumps(claims()).encode(), kid="someone-else")
    rejected(verifier(), token, Reason.UNKNOWN_KID)


def test_kid_picks_the_key_and_the_header_alg_must_match_it() -> None:
    kid = key("ML-DSA-65-ES256").public_key().thumbprint()
    token = signed(json.dumps(claims()).encode(), "ML-DSA-44-ES256", kid=kid)
    rejected(verifier(), token, Reason.ALG_MISMATCH)


def test_a_key_in_the_header_is_ignored() -> None:
    stranger = jwk.generate_private_key("ML-DSA-44-ES256", enable_draft=DRAFT)
    token = mldsa_jws.sign(
        json.dumps(claims()).encode(),
        stranger,
        headers={
            "kid": key("ML-DSA-44-ES256").public_key().thumbprint(),
            "jwk": stranger.public_key().to_jwk(),
            "jku": "http://127.0.0.1:0/keys",
        },
    )
    rejected(verifier(), token, Reason.BAD_SIGNATURE)


def test_duplicate_kid_is_rejected() -> None:
    first = key("ML-DSA-44-ES256").public_key().to_jwk()
    second = {**key("ML-DSA-65-ES256").public_key().to_jwk(), "kid": first["kid"]}
    for keys in ({"keys": [first, second]}, {"keys": [first, first]}):
        with pytest.raises(InvalidKey) as caught:
            verifier(keys=keys)
        assert caught.value.reason == Reason.DUPLICATE_KID


def test_unknown_and_broken_keys_are_skipped() -> None:
    good = key("ML-DSA-44-ES256").public_key().to_jwk()
    private = key("ML-DSA-65-ES256").to_private_jwk()
    others: list[Any] = [
        "not an object",
        {},
        {"kty": "RSA", "kid": good["kid"], "n": "AQAB", "e": "AQAB"},
        {"kty": "oct", "kid": good["kid"], "k": "c2VjcmV0"},
        {"kty": "AKP", "alg": "ML-DSA-99", "pub": "AA", "kid": "future"},
        {"kty": "EC", "crv": "P-521", "kid": "curve"},
        {**good, "kid": "short", "pub": "AA"},
        {**good, "kid": ["list"]},
        {k: v for k, v in good.items() if k != "kid"},
        {**good, "use": "enc"},
        private,  # published private material: the key is not trusted
    ]
    check = verifier(keys={"keys": [*others, good]})
    check.verify(jwt.sign(claims(), key("ML-DSA-44-ES256")))
    rejected(check, jwt.sign(claims(), key("ML-DSA-65-ES256")), Reason.UNKNOWN_KID)


@pytest.mark.parametrize("keys", [{}, {"keys": {}}, [], None, "keys"])
def test_a_jwks_must_have_a_keys_array(keys: Any) -> None:
    with pytest.raises(InvalidKey):
        jwt.Verifier(keys, ISSUER, AUDIENCE, enable_draft=DRAFT)


# --- claims -------------------------------------------------------------------------------------


def check_claims(reason: Reason | None, payload: bytes | dict[str, Any], **kwargs: Any) -> None:
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    token = signed(raw)
    if reason is None:
        verifier(**kwargs).verify(token)
    else:
        rejected(verifier(**kwargs), token, reason)


@pytest.mark.parametrize("name", ["exp", "iss", "aud"])
def test_required_claims(name: str) -> None:
    check_claims(Reason.MISSING_CLAIM, claims(**{name: ...}))


@pytest.mark.parametrize("name", ["exp", "nbf", "iat"])
@pytest.mark.parametrize("value", [True, False, "1800000060", None, [NOW + 60], {}])
def test_dates_must_be_numbers(name: str, value: object) -> None:
    check_claims(Reason.BAD_CLAIM, claims(**{name: value}))


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"exp": NOW + 1}, None),
        ({"exp": NOW + 0.5}, None),
        ({"exp": NOW}, Reason.EXPIRED),  # RFC 7519 4.1.4: "on or after"
        ({"exp": NOW - 1}, Reason.EXPIRED),
        ({"exp": -(10**400)}, Reason.EXPIRED),
        ({"exp": 10**400}, None),
        ({"nbf": NOW}, None),
        ({"nbf": NOW - 1}, None),
        ({"nbf": NOW + 1}, Reason.NOT_YET_VALID),
        ({"nbf": 10**400}, Reason.NOT_YET_VALID),
        ({"iss": "https://issuer.example/"}, Reason.WRONG_ISSUER),
        ({"iss": "HTTPS://issuer.example"}, Reason.WRONG_ISSUER),
        ({"iss": [ISSUER]}, Reason.BAD_CLAIM),
        ({"iss": None}, Reason.BAD_CLAIM),
        ({"aud": ["other", AUDIENCE]}, None),
        ({"aud": "other"}, Reason.WRONG_AUDIENCE),
        ({"aud": "api2"}, Reason.WRONG_AUDIENCE),
        ({"aud": ["other"]}, Reason.WRONG_AUDIENCE),
        ({"aud": []}, Reason.WRONG_AUDIENCE),
        ({"aud": [AUDIENCE, 1]}, Reason.BAD_CLAIM),
        ({"aud": {AUDIENCE: True}}, Reason.BAD_CLAIM),
        ({"aud": None}, Reason.BAD_CLAIM),
    ],
)
def test_claim_values(changes: dict[str, Any], reason: Reason | None) -> None:
    check_claims(reason, claims(**changes))


@pytest.mark.parametrize("leeway", [0.5, 30])
def test_leeway(leeway: float) -> None:
    check_claims(None, claims(exp=NOW - leeway + 0.25), leeway=leeway)
    check_claims(Reason.EXPIRED, claims(exp=NOW - leeway), leeway=leeway)
    check_claims(None, claims(nbf=NOW + leeway), leeway=leeway)
    check_claims(Reason.NOT_YET_VALID, claims(nbf=NOW + leeway + 0.25), leeway=leeway)
    check_claims(None, claims(exp=10**400), leeway=leeway)


@pytest.mark.parametrize("leeway", [-1, float("nan"), float("inf")])
def test_leeway_must_be_finite_and_not_negative(leeway: float) -> None:
    with pytest.raises(ValueError, match="leeway"):
        verifier(leeway=leeway)


def test_the_clock_is_read_at_each_verification() -> None:
    now = [NOW]
    check = verifier(clock=lambda: now[0])
    token = jwt.sign(claims(), key("ML-DSA-44-ES256"))
    check.verify(token)
    now[0] = NOW + 60
    rejected(check, token, Reason.EXPIRED)


BASE = f'"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":{NOW + 60}'


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not json",
        b"[]",
        b'"claims"',
        f'{{{BASE},"exp":{NOW + 9999}}}'.encode(),  # duplicate name
        f'{{{BASE},"a":{{"b":1,"b":2}}}}'.encode(),
        f'{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":NaN}}'.encode(),
        f'{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":Infinity}}'.encode(),
        f'{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":1e999}}'.encode(),
        f'{{{BASE},"deep":{"[" * 40}{"]" * 40}}}'.encode(),
        f"{{{BASE}}}".encode("utf-16"),
    ],
)
def test_claims_must_be_a_strict_json_object(payload: bytes) -> None:
    check_claims(Reason.BAD_JSON, payload)


def test_claims_are_read_only_after_the_signature() -> None:
    token = signed(json.dumps(claims(exp=NOW - 1)).encode())
    head, payload, signature = token.split(".")
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    rejected(verifier(), f"{head}.{payload}.{flipped}", Reason.BAD_SIGNATURE)


@pytest.mark.parametrize("token", [None, b"a.b.c", 1, "", "a.b", "a.b.c.d", "!.e30.AA"])
def test_anything_else_is_invalid_token(token: Any) -> None:
    with pytest.raises(InvalidToken):
        verifier().verify(token)


def test_sign_sets_the_header() -> None:
    header, _ = mldsa_jws.parse_header(jwt.sign(claims(), key("ML-DSA-44")))
    assert header == {
        "alg": "ML-DSA-44",
        "typ": "JWT",
        "kid": key("ML-DSA-44").public_key().thumbprint(),
    }
    header, _ = mldsa_jws.parse_header(jwt.sign(claims(), key("ML-DSA-44"), kid="mine"))
    assert header["kid"] == "mine"
    with pytest.raises(ValueError, match="not JSON compliant"):
        jwt.sign(claims(exp=float("nan")), key("ML-DSA-44"))
