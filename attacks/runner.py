"""Run the attack suite against one target and print what happened.

python -m attacks.runner twinsig|naive [-v] [--json FILE]

Outcomes are `reject`, `accept`, `crash` and `not-applicable`. A crash is never a rejection.
Exit code 0: every positive control was accepted and every applicable case rejected. Otherwise 1.
"""

import argparse
import json
import platform
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import date
from importlib.metadata import version

from attacks import cases, naive
from attacks.cases import Attempt, Case, Suite
from attacks.forge import ALL_ALGS, AUDIENCE, DRAFT, ISSUER
from twinsig import __version__
from twinsig.errors import InvalidToken
from twinsig.jwt import Verifier


@dataclass(frozen=True)
class Target:
    name: str
    version: str
    supports: frozenset[str]
    # Returns ("accept", "reject" or "crash", reason). Any exception is a crash.
    check: Callable[[Attempt], tuple[str, str]]
    # Which attempts to run. By default, those whose algorithms are all in `supports`.
    applies: Callable[[Case, Attempt], bool] | None = None

    def runs(self, case: Case, attempt: Attempt) -> bool:
        if self.applies is not None:
            return self.applies(case, attempt)
        return self.supports.issuperset(attempt.needs)


def _twinsig(attempt: Attempt) -> tuple[str, str]:
    verifier = Verifier(attempt.jwks, ISSUER, AUDIENCE, attempt.policy, enable_draft=DRAFT)
    try:
        verifier.verify(attempt.token)
    except InvalidToken as error:
        return "reject", error.reason.value
    return "accept", ""


def _naive(attempt: Attempt) -> tuple[str, str]:
    return ("accept" if naive.verify(attempt.token, attempt.jwks) else "reject"), ""


TARGETS = {
    "twinsig": Target("twinsig", __version__, frozenset(ALL_ALGS), _twinsig),
    "naive": Target("naive", "deliberately unsafe", frozenset(ALL_ALGS), _naive),
}


@dataclass(frozen=True)
class AttemptResult:
    what: str
    outcome: str
    reason: str
    expected_reason: str
    why: str


@dataclass(frozen=True)
class CaseResult:
    id: str
    title: str
    expect: str
    outcome: str
    clauses: tuple[str, ...]
    attempts: tuple[AttemptResult, ...]


def _run_attempt(target: Target, case: Case, attempt: Attempt) -> AttemptResult:
    if not target.runs(case, attempt):
        outcome, reason = "not-applicable", ""
    else:
        try:
            outcome, reason = target.check(attempt)
        except Exception as error:  # whatever a target raises, it is a crash and not a rejection
            outcome, reason = "crash", type(error).__name__
    return AttemptResult(attempt.what, outcome, reason, attempt.reason, attempt.why)


def run_case(target: Target, case: Case) -> CaseResult:
    attempts = tuple(_run_attempt(target, case, attempt) for attempt in case.attempts)
    outcomes = {a.outcome for a in attempts}
    # The worst outcome wins: one wrong or crashing attempt decides the whole case.
    wrong = ("reject", "accept") if case.expect == "accept" else ("accept", "reject")
    outcome = next((o for o in ("crash", *wrong) if o in outcomes), "not-applicable")
    return CaseResult(case.id, case.title, case.expect, outcome, case.clauses, attempts)


@dataclass(frozen=True)
class Report:
    target: str
    target_version: str
    date: str
    python: str
    cryptography: str
    controls: tuple[CaseResult, ...]
    cases: tuple[CaseResult, ...]
    notes: tuple[CaseResult, ...]

    @property
    def void(self) -> bool:
        """A target that refuses a genuine token says nothing by refusing a forged one."""
        return any(c.outcome not in ("accept", "not-applicable") for c in self.controls)

    @property
    def failed(self) -> tuple[str, ...]:
        return tuple(c.id for c in self.cases if c.outcome in ("accept", "crash"))

    @property
    def passed(self) -> bool:
        rejected = any(c.outcome == "reject" for c in self.cases)
        return rejected and not self.void and not self.failed


def run(target: Target, suite: Suite) -> Report:
    return Report(
        target.name,
        target.version,
        date.today().isoformat(),
        platform.python_version(),
        version("cryptography"),
        tuple(run_case(target, c) for c in suite.controls),
        tuple(run_case(target, c) for c in suite.attacks),
        tuple(run_case(target, c) for c in suite.notes),
    )


def _summary(result: CaseResult) -> str:
    applicable = [a for a in result.attempts if a.outcome != "not-applicable"]
    expected = sum(a.outcome == result.outcome for a in applicable)
    reasons = ",".join(sorted({a.reason for a in applicable if a.reason}))
    return (
        f"{result.id}  {result.outcome:<14} {expected:>2}/{len(applicable):<2} "
        f"{reasons:<34} {result.title}"
    )


def render(report: Report, *, verbose: bool = False) -> str:
    accepted = sum(c.outcome == "accept" for c in report.controls)
    applicable = sum(c.outcome != "not-applicable" for c in report.controls)
    lines = [
        "TwinSig attack suite. Experimental. Not audited. Not for production use.",
        f"target {report.target} ({report.target_version}), {report.date}, "
        f"Python {report.python}, cryptography {report.cryptography}",
        f"positive controls: {accepted}/{applicable} accepted",
        "",
        "id   outcome        n     reason                             case",
    ]
    for result in (*report.cases, *report.notes):
        lines.append(_summary(result))
        if verbose:
            lines.append(f"       clauses: {'; '.join(result.clauses)}")
            lines.extend(
                f"       {a.outcome:<8} {a.reason:<18} {a.what}: {a.why}" for a in result.attempts
            )
    lines.append("")
    if report.void:
        refused = ", ".join(c.id for c in report.controls if c.outcome != "accept")
        lines.append(f"VOID: genuine tokens were not accepted ({refused})")
    elif report.passed:
        lines.append("PASS: every applicable attack was rejected")
    else:
        lines.append(f"FAIL: accepted or crashed on {', '.join(report.failed) or 'nothing ran'}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="attacks.runner", description=__doc__)
    parser.add_argument("target", choices=sorted(TARGETS))
    parser.add_argument("-v", "--verbose", action="store_true", help="show every attempt")
    parser.add_argument("--json", metavar="FILE", help="also write the results as JSON")
    args = parser.parse_args(argv)
    report = run(TARGETS[args.target], cases.build())
    print(render(report, verbose=args.verbose))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as file:
            json.dump({**asdict(report), "passed": report.passed}, file, indent=2)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
