"""Run the downloaded jose-pq-interop grader on our adapter: all vectors pass, nothing leaks."""

import json
import shlex
import subprocess
import sys
from pathlib import Path

from tests.support import CORPUS, ROOT, corpus, vector_path

GRADER = ".vectors/jose-pq-interop/tools/grade.py"


def test_grader_passes_every_vector_without_leaks(tmp_path: Path) -> None:
    grader = vector_path(GRADER)
    vector_path(".vectors/jose-pq-interop/reference/jpi_ref.py")
    adapter = ROOT / "adapters" / "python" / "interop_adapter.py"
    report = tmp_path / "graded.json"
    command = f"{shlex.quote(sys.executable)} -I {shlex.quote(str(adapter))} {{vectors}}"
    run = subprocess.run(  # noqa: S603
        [
            *(sys.executable, "-I", str(grader)),
            *("--vectors", str(vector_path(CORPUS))),
            *("--json", str(report)),
            *("--run", command),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    graded = json.loads(report.read_text())
    assert graded["leaks"] == []
    assert {r["id"] for r in graded["results"]} == set(corpus())
    # "unsupported" and "ungraded" do not fail the grader, so require "pass" here.
    assert {r["id"]: r["grade"] for r in graded["results"] if r["grade"] != "pass"} == {}
