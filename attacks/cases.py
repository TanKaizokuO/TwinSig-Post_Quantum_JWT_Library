"""The cases. Each attempt is one token, the keys a verifier trusts and the policy it runs.

A case is rejected only if every one of its attempts is. `reason` is what TwinSig is expected to
answer, so that a case cannot pass for an unrelated reason. SPEC.md explains the fields and lists
the clauses.
"""

import hmac
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import utils

from attacks.forge import (
    ALL_ALGS,
    ECDSA_HYBRID,
    HYBRID,
    PURE_PQ,
    Issuer,
    attach,
    encode,
    signing_input,
    split,
)
from twinsig import composite, es256
from twinsig._codec import b64url_decode, b64url_encode
from twinsig.policy import Policy

DRAFT_07 = "draft-ietf-jose-pq-composite-sigs-07"
REQUIRE = Policy.REQUIRE_HYBRID.value
PQ = Policy.PQ_OR_HYBRID.value
CLASSICAL = Policy.CLASSICAL_ALLOWED.value
_ORDERS = {
    "ES256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    "ES384": int(
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
        "581a0db248b0a77aecec196accc52973",
        16,
    ),
}


@dataclass(frozen=True)
class Attempt:
    what: str
    needs: tuple[str, ...]  # algorithms a target must support for this attempt to apply
    token: str
    jwks: dict[str, Any]
    policy: str
    reason: str  # TwinSig's expected rejection reason; empty when the token should be accepted
    why: str


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    clauses: tuple[str, ...]
    attempts: tuple[Attempt, ...]
    expect: str = "reject"  # "reject", "accept" (controls) or "info"

    @property
    def needs(self) -> tuple[str, ...]:
        return tuple(sorted({alg for attempt in self.attempts for alg in attempt.needs}))


@dataclass(frozen=True)
class Suite:
    controls: tuple[Case, ...]
    attacks: tuple[Case, ...]
    notes: tuple[Case, ...]  # information only: they do not change the verdict


def _policy_for(alg: str) -> str:
    """The strictest policy that allows `alg`."""
    if alg in HYBRID:
        return REQUIRE
    return PQ if alg in PURE_PQ else CLASSICAL


def controls(issuer: Issuer) -> tuple[Case, ...]:
    return tuple(
        Case(
            f"P-{alg}",
            f"a valid {alg} token",
            ("RFC 7515 section 5.2",),
            (
                Attempt(
                    alg,
                    (alg,),
                    issuer.sign(alg),
                    issuer.jwks(alg),
                    _policy_for(alg),
                    "",
                    "genuine token",
                ),
            ),
            expect="accept",
        )
        for alg in ALL_ALGS
    )


# --- A01, A02: one half taken out of a composite and relabelled ---------------------------------


def _a01(issuer: Issuer) -> Case:
    attempts = []
    for alg in ("ML-DSA-44-ES256", "ML-DSA-65-ES256"):
        _, _, der = split(alg, issuer.sign(alg))
        r, s = utils.decode_dss_signature(der)
        raw = r.to_bytes(32) + s.to_bytes(32)
        own = issuer.signed_as(alg, alg=es256.ALG)
        for form, signature in (("DER", der), ("r||s", raw)):
            attempts.append(
                Attempt(
                    f"{alg}: ECDSA half as {form}, relabelled ES256, same kid",
                    (alg, es256.ALG),
                    attach(own, signature),
                    issuer.jwks(alg),
                    CLASSICAL,
                    "alg_mismatch",
                    "the composite key is bound to its composite alg",
                )
            )
        reused = issuer.es256_component_jwk(alg)
        signed = signing_input(
            {"alg": es256.ALG, "typ": "JWT", "kid": reused["kid"]}, issuer.claims
        )
        attempts.append(
            Attempt(
                f"{alg}: the same, with the P-256 half also published as an ES256 key",
                (alg, es256.ALG),
                attach(signed, raw),
                {"keys": [issuer.public_jwk(alg), reused]},
                CLASSICAL,
                "bad_signature",
                "even with the forbidden key reuse, the ECDSA half signed M', not this token",
            )
        )
    return Case(
        "A01",
        "drop the ML-DSA half and relabel as ES256",
        ("RFC 9955 section 1.3.4", f"{DRAFT_07} sections 6.2 and 6.3"),
        tuple(attempts),
    )


def _a02(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        plain = composite.ALGORITHMS[alg].mldsa.name
        _, pq, _ = split(alg, issuer.sign(alg))
        own = issuer.signed_as(alg, alg=plain)
        attempts.append(
            Attempt(
                f"{alg}: ML-DSA half relabelled {plain}, same kid",
                (alg, plain),
                attach(own, pq),
                issuer.jwks(alg),
                PQ,
                "alg_mismatch",
                "the composite key is bound to its composite alg",
            )
        )
        reused = issuer.mldsa_component_jwk(alg)
        signed = signing_input({"alg": plain, "typ": "JWT", "kid": reused["kid"]}, issuer.claims)
        attempts.append(
            Attempt(
                f"{alg}: the same, with the ML-DSA half also published as a {plain} key",
                (alg, plain),
                attach(signed, pq),
                {"keys": [issuer.public_jwk(alg), reused]},
                PQ,
                "bad_signature",
                "the half was made over M' with the label as context; plain ML-DSA uses neither",
            )
        )
    return Case(
        "A02",
        "drop the ECDSA or Ed25519 half and relabel as ML-DSA",
        ("RFC 10073 section 9.2.3", "RFC 9964 section 5"),
        tuple(attempts),
    )


# --- A03 to A05: the composite label stays, the halves are wrong ---------------------------------


def _composite_attempt(issuer: Issuer, alg: str, what: str, token: str, why: str) -> Attempt:
    return Attempt(f"{alg}: {what}", (alg,), token, issuer.jwks(alg), REQUIRE, "bad_signature", why)


def _a03(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        signed, pq, traditional = split(alg, issuer.sign(alg))
        length = composite.ALGORITHMS[alg].mldsa.signature_length
        for what, half, why in (
            (
                "ML-DSA half only",
                pq,
                f"{len(pq)} bytes is not longer than the ML-DSA signature ({length}): refused on "
                "length before either check",
            ),
            (
                "traditional half only",
                traditional,
                f"{len(traditional)} bytes is shorter than the ML-DSA signature ({length}): "
                "refused on length before either check",
            ),
        ):
            attempts.append(_composite_attempt(issuer, alg, what, attach(signed, half), why))
    return Case(
        "A03",
        "composite label with one half missing",
        ("RFC 10073 sections 3.3 and 4.3",),
        tuple(attempts),
    )


def _a04(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        signed, pq, traditional = split(alg, issuer.sign(alg))
        zeroed = [
            ("ML-DSA half zero-filled", bytes(len(pq)), traditional),
            ("traditional half zero-filled", pq, bytes(len(traditional))),
        ]
        if alg in ECDSA_HYBRID:
            zeroed.append(("ECDSA r = s = 0 in valid DER", pq, utils.encode_dss_signature(0, 0)))
        for what, first, second in zeroed:
            attempts.append(
                _composite_attempt(
                    issuer,
                    alg,
                    what,
                    attach(signed, first, second),
                    "both halves must verify, and zeros are not a signature",
                )
            )
    return Case(
        "A04",
        "composite label with one half zero-filled",
        ("RFC 10073 section 3.3",),
        tuple(attempts),
    )


def _a05(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        first, pq_1, _ = split(alg, issuer.sign(alg, sub="alice"))
        _, pq_2, traditional_2 = split(alg, issuer.sign(alg, sub="mallory"))
        for what, pq, traditional in (
            ("traditional half from another token", pq_1, traditional_2),
            ("ML-DSA half from another token", pq_2, split(alg, issuer.sign(alg))[2]),
        ):
            attempts.append(
                _composite_attempt(
                    issuer,
                    alg,
                    what,
                    attach(first, pq, traditional),
                    "one half signed a different message",
                )
            )
    return Case(
        "A05",
        "halves joined from two tokens of the same key",
        ("RFC 10073 section 3.3",),
        tuple(attempts),
    )


# --- A06, A07: the algorithm name ---------------------------------------------------------------


def _a06(issuer: Issuer) -> Case:
    attempts = []
    for index, alg in enumerate(HYBRID):
        other = HYBRID[(index + 1) % len(HYBRID)]
        _, pq, traditional = split(alg, issuer.sign(alg))
        claimed = issuer.signed_as(alg, alg=other)
        attempts.append(
            Attempt(
                f"{alg} relabelled {other}, same kid",
                (alg, other),
                attach(claimed, pq, traditional),
                issuer.jwks(alg),
                REQUIRE,
                "alg_mismatch",
                "the header must name the key's alg",
            )
        )
        moved = issuer.signed_as(other)
        attempts.append(
            Attempt(
                f"{alg} signature presented under the issuer's {other} key",
                (alg, other),
                attach(moved, pq, traditional),
                issuer.jwks(alg, other),
                REQUIRE,
                "bad_signature",
                "another key, another label, another header",
            )
        )
        # Label binding alone: the right keys and header, but M' and the context of another alg.
        wrong = composite.ALGORITHMS[other]
        header = issuer.signed_as(alg)
        message = wrong.message_representative(header.encode())
        attempts.append(
            _composite_attempt(
                issuer,
                alg,
                f"halves made with the label of {other}",
                attach(
                    header,
                    issuer.mldsa_sign(alg, message, wrong.label),
                    issuer.traditional_signer(alg)(message),
                ),
                "the label in M' and in the ML-DSA context binds the signature to one algorithm",
            )
        )
    return Case(
        "A06",
        "one composite algorithm relabelled as another",
        ("RFC 10073 section 2.2", f"{DRAFT_07} section 6.3"),
        tuple(attempts),
    )


def _a07(issuer: Issuer) -> Case:
    attempts = []
    for alg, claimed in (
        ("ML-DSA-44-ES256", "ML-DSA-65-ES256"),
        ("ML-DSA-65-ES256", "ML-DSA-65"),
        ("ML-DSA-44", "ML-DSA-44-ES256"),
        ("ML-DSA-65", "ML-DSA-87"),
        ("ES256", "ML-DSA-44"),
    ):
        attempts.append(
            Attempt(
                f"{alg} key, header says {claimed}, signature valid for that header",
                (alg, claimed),
                issuer.sign(alg, issuer.header(alg, alg=claimed)),
                issuer.jwks(alg),
                CLASSICAL,
                "alg_mismatch",
                "the signature verifies, so only the header and key comparison can refuse it",
            )
        )
    return Case(
        "A07",
        "header alg differs from the key's alg",
        ("RFC 7515 section 5.2 step 8", "RFC 8725 section 3.1", "RFC 9964 section 3"),
        tuple(attempts),
    )


# --- A08 to A11: encodings and construction of the halves ----------------------------------------


def _a08(issuer: Issuer) -> Case:
    attempts = []
    for alg in ECDSA_HYBRID:
        signed, pq, der = split(alg, issuer.sign(alg))
        r, s = utils.decode_dss_signature(der)
        size = 32 if alg.endswith("ES256") else 48
        attempts.append(
            _composite_attempt(
                issuer,
                alg,
                "ECDSA half as raw r||s",
                attach(signed, pq, r.to_bytes(size) + s.to_bytes(size)),
                "composite signatures carry ECDSA as DER, unlike JOSE ES256",
            )
        )
    return Case(
        "A08",
        "ECDSA half as raw r||s",
        (f"{DRAFT_07} section 4.2.1",),
        tuple(attempts),
    )


def _a09(issuer: Issuer) -> Case:
    attempts = []
    for alg in ECDSA_HYBRID:
        signed, pq, der = split(alg, issuer.sign(alg))
        for what, extra in (("one zero byte", b"\x00"), ("a second DER value", der)):
            attempts.append(
                _composite_attempt(
                    issuer,
                    alg,
                    f"{what} after the DER value",
                    attach(signed, pq, der, extra),
                    "the traditional half must be exactly one DER value",
                )
            )
    return Case(
        "A09",
        "bytes after the DER value",
        (f"{DRAFT_07} section 4.2.1", "RFC 10073 section 3.3 step 2"),
        tuple(attempts),
    )


def _a10(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        signed, _, traditional = split(alg, issuer.sign(alg))
        message = composite.ALGORITHMS[alg].message_representative(signed.encode())
        attempts.append(
            _composite_attempt(
                issuer,
                alg,
                "ML-DSA half made with an empty context",
                attach(signed, issuer.mldsa_sign(alg, message, None), traditional),
                "the ML-DSA context must be the label",
            )
        )
    return Case(
        "A10",
        "ML-DSA half made with an empty context",
        ("RFC 10073 sections 3.2 and 3.3",),
        tuple(attempts),
    )


def _a11(issuer: Issuer) -> Case:
    attempts = []
    for alg in HYBRID:
        algorithm = composite.ALGORITHMS[alg]
        signed = issuer.signed_as(alg)
        message = b64url_encode(algorithm.message_representative(signed.encode())).encode()
        attempts.append(
            _composite_attempt(
                issuer,
                alg,
                "both halves made over base64url(M')",
                attach(
                    signed,
                    issuer.mldsa_sign(alg, message, algorithm.label),
                    issuer.traditional_signer(alg)(message),
                ),
                "the halves sign the raw bytes of M'",
            )
        )
    return Case(
        "A11",
        "halves made over base64url(M'), the form used by jwx compsig before v4.1.0",
        ("RFC 10073 section 3.2", f"{DRAFT_07} section 4"),
        tuple(attempts),
    )


# --- A12 to A15: policy, other algorithms, serialization and tampering ---------------------------


def _a12(issuer: Issuer) -> Case:
    published = issuer.jwks(es256.ALG, "ML-DSA-65-ES256")
    return Case(
        "A12",
        "a valid classical token sent to a verifier that requires post-quantum",
        ("RFC 7515 section 5.2", "RFC 10073 section 9.1"),
        tuple(
            Attempt(
                f"genuine ES256 token under {policy}",
                (es256.ALG, "ML-DSA-65-ES256"),
                issuer.sign(es256.ALG),
                published,
                policy,
                "alg_not_allowed",
                "the application's policy decides which algorithms are acceptable",
            )
            for policy in (REQUIRE, PQ)
        ),
    )


def _a13(issuer: Issuer) -> Case:
    composite_alg = "ML-DSA-65-ES256"
    published = issuer.jwks(composite_alg, "ML-DSA-65", es256.ALG)
    attempts = []
    signed_token = issuer.sign(composite_alg)
    for name in ("none", "None"):
        header = issuer.signed_as(composite_alg, alg=name)
        for what, signature in (
            ("no signature", ""),
            ("the old signature kept", signed_token.rpartition(".")[2]),
        ):
            attempts.append(
                Attempt(
                    f"alg {name}, {what}",
                    (composite_alg,),
                    f"{header}.{signature}",
                    published,
                    CLASSICAL,
                    "alg_not_allowed",
                    "an unsecured token is never acceptable",
                )
            )
    public = {
        alg: issuer.key(alg).public_key().public_bytes
        for alg in (composite_alg, "ML-DSA-65", es256.ALG)
    }
    secrets = [
        (composite_alg, "public key bytes", public[composite_alg]),
        (composite_alg, "pub member text", b64url_encode(public[composite_alg]).encode()),
        ("ML-DSA-65", "public key bytes", public["ML-DSA-65"]),
        (es256.ALG, "public point", public[es256.ALG]),
        (es256.ALG, "public key in PEM", issuer.es256_pem()),
    ]
    for alg, what, secret in secrets:
        header = issuer.signed_as(alg, alg="HS256")
        mac = hmac.digest(secret, header.encode(), "sha256")
        attempts.append(
            Attempt(
                f"HS256 keyed with the {alg} {what}",
                (alg,),
                attach(header, mac),
                published,
                CLASSICAL,
                "alg_not_allowed",
                "a public key is not a MAC secret",
            )
        )
    return Case(
        "A13",
        "alg none, and HS256 keyed with the public key",
        ("RFC 7518 section 3.6", "RFC 8725 sections 2.1, 3.1 and 3.2"),
        tuple(attempts),
    )


def _a14(issuer: Issuer) -> Case:
    """Two independent signatures over one payload, then the post-quantum one removed."""
    pair = (es256.ALG, "ML-DSA-65")
    payload = encode(issuer.claims)
    entries = []
    for alg in pair:
        protected = encode(issuer.header(alg))
        signature = issuer.key(alg).sign(f"{protected}.{payload}".encode())
        entries.append({"protected": protected, "signature": b64url_encode(signature)})
    classical = entries[0]
    published = issuer.jwks(*pair)
    attempts = (
        Attempt(
            "general JSON serialization with only the ES256 signature left",
            pair,
            json.dumps({"payload": payload, "signatures": [classical]}),
            published,
            CLASSICAL,
            "malformed",
            "TwinSig reads the compact serialization only",
        ),
        Attempt(
            "flattened JSON serialization of the ES256 signature",
            pair,
            json.dumps({"payload": payload, **classical}),
            published,
            CLASSICAL,
            "malformed",
            "TwinSig reads the compact serialization only",
        ),
        Attempt(
            "the ES256 signature rewritten in compact form",
            pair,
            f"{classical['protected']}.{payload}.{classical['signature']}",
            published,
            REQUIRE,
            "alg_not_allowed",
            "nothing in it shows a signature is gone; only a policy that wants more refuses it",
        ),
    )
    return Case(
        "A14",
        "two independent signatures in one JSON JWS, with the ML-DSA one removed",
        ("RFC 7515 sections 5.2 and 7.2.1", "RFC 9955 section 6.2"),
        attempts,
    )


def _flip_payload(issuer: Issuer, token: str) -> str:
    header, _, signature = token.split(".")
    return f"{header}.{encode({**issuer.claims, 'sub': 'mallory'})}.{signature}"


def _a15(issuer: Issuer) -> Case:
    attempts = []
    for alg in ALL_ALGS:
        token = issuer.sign(alg)
        _, payload, signature = token.split(".")
        changes: list[tuple[str, str]] = [
            ("changed payload", _flip_payload(issuer, token)),
            (
                "changed header",
                f"{encode(issuer.header(alg, extra=1))}.{payload}.{signature}",
            ),
        ]
        for what, forged in changes:
            attempts.append(
                Attempt(
                    f"{alg}: {what}",
                    (alg,),
                    forged,
                    issuer.jwks(alg),
                    _policy_for(alg),
                    "bad_signature",
                    "the signature covers both the header and the payload",
                )
            )
        attempts.append(
            Attempt(
                f"{alg}: unknown crit, correctly signed",
                (alg,),
                issuer.sign(alg, issuer.header(alg, crit=["example"], example=True)),
                issuer.jwks(alg),
                _policy_for(alg),
                "unsupported_header",
                "an extension marked critical that is not understood makes the token invalid",
            )
        )
    return Case(
        "A15",
        "changed payload, changed header, unknown crit",
        ("RFC 7515 sections 4.1.11 and 5.2 step 8",),
        tuple(attempts),
    )


def _malleability(issuer: Issuer) -> Case:
    attempts = []
    for alg in ECDSA_HYBRID:
        signed, pq, der = split(alg, issuer.sign(alg))
        r, s = utils.decode_dss_signature(der)
        twin = utils.encode_dss_signature(r, _ORDERS[alg[-5:]] - s)
        token = attach(signed, pq, twin)
        assert b64url_decode(token.rpartition(".")[2]) != pq + der  # noqa: S101 - n - s != s
        attempts.append(
            Attempt(
                f"{alg}: (r, n - s) in place of (r, s)",
                (alg,),
                token,
                issuer.jwks(alg),
                REQUIRE,
                "",
                "a second valid signature that anyone can compute",
            )
        )
    return Case(
        "I01",
        "not an attack: ECDSA malleability gives a second valid signature. Do not use a "
        "signature or a hash of the token as an identifier; use jti",
        (f"{DRAFT_07} section 6.4", "RFC 10073 section 9.2.2"),
        tuple(attempts),
        expect="info",
    )


_ATTACKS: tuple[Callable[[Issuer], Case], ...] = (
    _a01,
    _a02,
    _a03,
    _a04,
    _a05,
    _a06,
    _a07,
    _a08,
    _a09,
    _a10,
    _a11,
    _a12,
    _a13,
    _a14,
    _a15,
)


def build(now: int | None = None) -> Suite:
    """A fresh suite with new keys. Tokens expire one hour after `now`."""
    issuer = Issuer(int(time.time()) if now is None else now)
    return Suite(
        controls(issuer),
        tuple(case(issuer) for case in _ATTACKS),
        (_malleability(issuer),),
    )
