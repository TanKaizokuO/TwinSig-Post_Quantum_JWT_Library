"""Run the jose-pq-interop grader on our adapter and record its counts.

python -m scripts.interop_record     (or `make interop-record`)

Writes docs/results/interop.json. Exit code: the grader's.
"""

import json
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from datetime import date
from importlib.metadata import version
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "docs" / "results" / "interop.json"
GRADER = ROOT / ".vectors" / "jose-pq-interop" / "tools" / "grade.py"
VECTORS = ROOT / "tests" / "vectors" / "jose-pq-interop" / "mldsa-jose.json"
ADAPTER = ROOT / "adapters" / "python" / "interop_adapter.py"


def summary(graded: dict[str, Any]) -> dict[str, Any]:
    levels = {}
    for level in ("must", "should"):
        results = [r for r in graded["results"] if r["level"] == level]
        levels[level] = {
            "passed": sum(r["grade"] == "pass" for r in results),
            "vectors": len(results),
        }
    return {
        "date": date.today().isoformat(),
        "twinsig": graded["version"],
        "cryptography": version("cryptography"),
        "corpus": graded["corpus"],
        **levels,
        "leaks": len(graded["leaks"]),
    }


def main(argv: Sequence[str] | None = None) -> int:
    command = f"{shlex.quote(sys.executable)} -I {shlex.quote(str(ADAPTER))} {{vectors}}"
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "graded.json"
        run = subprocess.run(
            [
                *(sys.executable, "-I", str(GRADER), "--vectors", str(VECTORS)),
                *("--json", str(report), "--run", command),
            ],
            check=False,
        )
        if not report.is_file():
            return run.returncode or 1
        counts = summary(json.loads(report.read_text()))
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps(counts, indent=1) + "\n", encoding="utf-8")
    print(f"written: {RESULTS.relative_to(ROOT)}")
    return run.returncode


if __name__ == "__main__":
    sys.exit(main())
