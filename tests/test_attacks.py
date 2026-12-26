"""The attack suite: TwinSig passes it, the unsafe verifier fails it, and the runner is honest."""

import json
from functools import cache
from pathlib import Path

import pytest

from attacks import cases, naive, runner
from attacks.forge import ALL_ALGS
from tests.support import ROOT
from twinsig.jwk import import_public_jwk

CASE_IDS = tuple(f"A{n:02}" for n in range(1, 16))
NAIVE_ACCEPTS = ("A03", "A04", "A05", "A07", "A08", "A09", "A10", "A12", "A14", "A15")


@cache
def suite() -> cases.Suite:
    return cases.build()


@cache
def report(target: str) -> runner.Report:
    return runner.run(runner.TARGETS[target], suite())


def test_the_suite_has_every_case_and_control() -> None:
    assert tuple(c.id for c in suite().attacks) == CASE_IDS
    assert tuple(c.id for c in suite().controls) == tuple(f"P-{a}" for a in ALL_ALGS)
    assert all(c.clauses and c.needs and c.attempts for c in suite().attacks)


@pytest.mark.parametrize("target", ["twinsig", "naive"])
def test_positive_controls_are_accepted(target: str) -> None:
    assert [c.outcome for c in report(target).controls] == ["accept"] * len(ALL_ALGS)
    assert not report(target).void


def test_twinsig_rejects_every_attempt_for_the_stated_reason() -> None:
    result = report("twinsig")
    wrong = [
        (case.id, a.what, a.outcome, a.reason, a.expected_reason)
        for case in result.cases
        for a in case.attempts
        if (a.outcome, a.reason) != ("reject", a.expected_reason)
    ]
    assert wrong == []
    assert result.passed
    assert [a.outcome for a in result.notes[0].attempts] == ["accept"] * 4


def test_the_naive_verifier_fails_the_expected_cases() -> None:
    result = report("naive")
    assert result.failed == NAIVE_ACCEPTS
    assert {c.outcome for c in result.cases} == {"accept", "reject"}
    a14 = next(c for c in result.cases if c.id == "A14")
    assert [a.outcome for a in a14.attempts] == ["accept"] * 3
    assert not result.passed


def test_a14_starts_from_two_valid_signatures() -> None:
    a14 = suite().attacks[CASE_IDS.index("A14")]
    stripped = json.loads(a14.attempts[1].token)  # the flattened ES256 entry
    keys = a14.attempts[1].jwks
    assert naive.verify(a14.attempts[1].token, {"keys": keys["keys"][:1]})
    assert not naive.verify(a14.attempts[1].token, {"keys": keys["keys"][1:]})
    assert import_public_jwk(keys["keys"][1]).alg == "ML-DSA-65"
    assert set(stripped) == {"payload", "protected", "signature"}


def target(check: object, supports: tuple[str, ...] = ALL_ALGS) -> runner.Target:
    return runner.Target("fake", "0", frozenset(supports), check)  # type: ignore[arg-type]


def test_a_crash_is_not_a_rejection() -> None:
    def check(attempt: cases.Attempt) -> tuple[str, str]:
        if attempt.reason:
            raise RuntimeError("boom")
        return "accept", ""

    result = runner.run(target(check), suite())
    assert {c.outcome for c in result.cases} == {"crash"}
    assert result.failed == CASE_IDS
    assert not result.passed


def test_a_target_that_refuses_everything_is_void() -> None:
    result = runner.run(target(lambda _: ("reject", "no")), suite())
    assert result.void
    assert not result.passed
    assert "VOID" in runner.render(result)


def test_unsupported_algorithms_are_not_applicable() -> None:
    only_es256 = runner.run(target(lambda _: ("accept", ""), ("ES256",)), suite())
    assert {c.outcome for c in only_es256.cases} <= {"accept", "not-applicable"}
    assert "not-applicable" in {c.outcome for c in only_es256.cases}
    nothing = runner.run(target(lambda _: ("accept", ""), ()), suite())
    assert {c.outcome for c in nothing.cases} == {"not-applicable"}
    assert not nothing.passed  # nothing was tested, so nothing passed


@pytest.mark.parametrize(("name", "status"), [("twinsig", 0), ("naive", 1)])
def test_exit_code_and_json(
    name: str, status: int, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "results.json"
    assert runner.main([name, "--json", str(path), "--verbose"]) == status
    saved = json.loads(path.read_text())
    assert saved["passed"] is (status == 0)
    assert saved["date"] and saved["target_version"] and saved["cryptography"]
    assert "positive controls: 9/9 accepted" in capsys.readouterr().out


def test_spec_lists_every_case_and_clause() -> None:
    spec = (ROOT / "attacks" / "SPEC.md").read_text()
    for case in (*suite().attacks, *suite().notes):
        row = next(line for line in spec.splitlines() if line.startswith(f"| {case.id} |"))
        for clause in case.clauses:
            assert clause.replace(cases.DRAFT_07, "draft -07") in row, case.id


def test_the_library_does_not_depend_on_the_attack_code() -> None:
    project = (ROOT / "pyproject.toml").read_text()
    assert 'packages = ["src/twinsig"]' in project
    for path in (ROOT / "src").rglob("*.py"):
        assert "attacks" not in path.read_text(), path
