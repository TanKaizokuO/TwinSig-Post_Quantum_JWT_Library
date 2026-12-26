"""Which algorithms a verifier accepts. The policy is fixed by the application, never by a token."""

from enum import StrEnum

from twinsig import _mldsa, composite, es256

HYBRID = frozenset(composite.ALGORITHMS)
PURE_PQ = frozenset(a.name for a in (_mldsa.ML_DSA_44, _mldsa.ML_DSA_65, _mldsa.ML_DSA_87))
CLASSICAL = frozenset({es256.ALG})


class Policy(StrEnum):
    REQUIRE_HYBRID = "require-hybrid"
    PQ_OR_HYBRID = "pq-or-hybrid"
    CLASSICAL_ALLOWED = "classical-allowed"


_ALLOWED = {
    Policy.REQUIRE_HYBRID: HYBRID,
    Policy.PQ_OR_HYBRID: HYBRID | PURE_PQ,
    Policy.CLASSICAL_ALLOWED: HYBRID | PURE_PQ | CLASSICAL,
}


def allowed_algorithms(policy: Policy) -> frozenset[str]:
    return _ALLOWED[policy]
