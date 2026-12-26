"""The matrix runner, with stand-in adapters. Nothing here needs Node or Go."""

import json
import sys
import time
from pathlib import Path

import pytest

from attacks import matrix
from attacks.forge import ALL_ALGS, HYBRID
from tests.support import ROOT

PLAIN = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256")

# A stand-in that accepts genuine tokens and rejects the rest, with one fault chosen by argv[1].
ADAPTER = """
import json, sys, time
fault = sys.argv[1]
if sys.argv[2:] == ["--info"]:
    print(json.dumps({"library": "stand-in", "version": "0", "runtime": "test",
                      "algorithms": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"]}))
    raise SystemExit
for line in sys.stdin:
    request = json.loads(line)
    if fault == "die" and request["id"] == "A07#1":
        raise SystemExit(3)
    if fault == "hang" and request["id"] == "A07#1":
        time.sleep(60)
    genuine = request["id"].startswith(("P-", "M-", "load"))
    outcome = "accept" if genuine or fault == "accept-all" else "reject"
    print(json.dumps({"id": request["id"], "outcome": outcome, "detail": ""}), flush=True)
"""


def stand_in(folder: Path, fault: str) -> matrix.Adapter:
    path = folder / "adapter.py"
    path.write_text(ADAPTER)
    return matrix.Adapter("stand-in", (sys.executable, "-I", str(path), fault))


def outcomes(report: object) -> dict[str, str]:
    return {c.id: c.outcome for c in report.cases}  # type: ignore[attr-defined]


def test_saved_adapter_output_parses() -> None:
    saved = (ROOT / "tests" / "data" / "adapter_sample.jsonl").read_text()
    answers = matrix._answers(f"a warning on stdout\n{saved}{{}}\n")
    assert {k: v[0] for k, v in answers.items()} == {"P-ML-DSA-65#0": "accept", "A15#0": "reject"}
    assert answers["A15#0"][1].startswith("JWSSignatureVerificationFailed")


def test_an_unknown_outcome_is_not_an_answer() -> None:
    assert matrix._answers('{"id": "A01#0", "outcome": "ok", "detail": ""}\n') == {}


def test_a_well_behaved_adapter_passes(tmp_path: Path) -> None:
    report, about = matrix.run_adapter(stand_in(tmp_path, "none"), matrix.full_suite())
    assert report.passed
    assert about["composite"] is False
    assert about["loads_mixed_jwks"] is True


def test_a_library_without_composites_runs_only_single_algorithm_tokens(tmp_path: Path) -> None:
    built = matrix.full_suite()
    report, _ = matrix.run_adapter(stand_in(tmp_path, "none"), built)
    ran = {c.id for c in report.cases if c.outcome != "not-applicable"}
    assert ran == set(matrix.SINGLE_ALGORITHM_CASES)
    for case, result in zip(built.attacks, report.cases, strict=True):
        for attempt, done in zip(case.attempts, result.attempts, strict=True):
            if done.outcome != "not-applicable":
                assert matrix._header_alg(attempt.token) not in HYBRID, attempt.what
    accepted = {c.id for c in report.controls if c.outcome == "accept"}
    assert accepted == {f"P-{a}" for a in PLAIN} | {"M-ML-DSA-65", "M-ES256"}


def test_the_allow_list_is_the_policy_cut_to_what_the_library_supports() -> None:
    a12 = next(c for c in matrix.full_suite().attacks if c.id == "A12")
    request = matrix._request("A12#1", a12.attempts[1], frozenset(ALL_ALGS))
    assert set(request["algorithms"]) == {*HYBRID, *PLAIN} - {"ES256"}
    request = matrix._request("A12#1", a12.attempts[1], frozenset(PLAIN))
    assert request["algorithms"] == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


@pytest.mark.parametrize(("fault", "ended"), [("die", "exit status 3"), ("hang", "timed out")])
def test_an_adapter_that_stops_midway_gives_a_crash_not_a_pass(
    tmp_path: Path, fault: str, ended: str
) -> None:
    report, _ = matrix.run_adapter(stand_in(tmp_path, fault), matrix.full_suite(), timeout=5)
    assert outcomes(report)["A07"] == "crash"
    assert report.failed == ("A07",)
    assert not report.passed
    a07 = next(c for c in report.cases if c.id == "A07")
    crashed = [a for a in a07.attempts if a.outcome == "crash"]
    assert [a.reason for a in crashed] == [f"no answer from the adapter: {ended}"]
    # The requests after the one that stopped it were still asked.
    assert outcomes(report)["A15"] == "reject"


def test_an_adapter_that_never_answers_crashes_on_everything(tmp_path: Path) -> None:
    command = (sys.executable, "-I", "-c", "raise SystemExit(4)")
    answers = matrix.exchange(command, [{"id": "1"}, {"id": "2"}])
    assert [outcome for outcome, _ in answers.values()] == ["crash", "crash"]


def test_a_missing_adapter_names_the_setup_command() -> None:
    adapter = matrix.Adapter("absent", (str(ROOT / "adapters" / "no-such-program"),))
    with pytest.raises(RuntimeError, match="make matrix-setup"):
        matrix.run_adapter(adapter, matrix.full_suite())


def test_another_librarys_failure_is_not_written_to_the_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    default = tmp_path / "docs" / "results" / "matrix.json"
    monkeypatch.setattr(matrix, "OUTPUT", default)
    monkeypatch.setattr(matrix, "ROOT", tmp_path)
    others = (stand_in(tmp_path, "accept-all"),)
    assert matrix.main([], others) == 1
    assert not default.exists()
    assert "NOT WRITTEN" in capsys.readouterr().out
    private = tmp_path / "private.json"
    assert matrix.main(["--output", str(private)], others) == 1
    assert json.loads(private.read_text())["targets"][1]["passed"] is False


def test_a_passing_run_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    default = tmp_path / "docs" / "results" / "matrix.json"
    monkeypatch.setattr(matrix, "OUTPUT", default)
    monkeypatch.setattr(matrix, "ROOT", tmp_path)
    assert matrix.main([], (stand_in(tmp_path, "none"),)) == 0
    saved = json.loads(default.read_text())
    assert [t["name"] for t in saved["targets"]] == ["twinsig", "stand-in"]
    assert saved["date"] == time.strftime("%Y-%m-%d")


def test_the_committed_matrix_has_five_targets_with_passing_controls() -> None:
    saved = json.loads(matrix.OUTPUT.read_text())
    assert [t["name"] for t in saved["targets"]] == [
        "twinsig",
        "jwcrypto",
        "panva-jose",
        "go-jose",
        "jwx-compsig",
    ]
    for target in saved["targets"]:
        assert not target["void"], target["name"]
        assert {c["outcome"] for c in target["controls"]} <= {"accept", "not-applicable"}
    assert len(saved["interop"]) == 2
    for verdicts in saved["interop"].values():
        assert verdicts == dict.fromkeys(HYBRID, "accept")
