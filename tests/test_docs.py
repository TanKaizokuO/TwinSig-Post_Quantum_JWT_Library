"""The documents say what the committed result files say, and name what they must."""

import json
from typing import Any

from attacks import matrix
from scripts import interop_record, sizes
from tests.support import ROOT

README = (ROOT / "README.md").read_text()


def load(name: str) -> Any:
    return json.loads((ROOT / "docs" / "results" / name).read_text())


def test_sizes_document_is_written_from_its_result_file() -> None:
    assert sizes.TABLE.read_text() == sizes.document(load("sizes.json"))


def test_the_readme_sizes_match_the_result_file() -> None:
    assert sizes.table(load("sizes.json")) in README


def test_the_readme_matrix_matches_the_result_file() -> None:
    # Not the date: running `make matrix` again must not fail the checks.
    data = load("matrix.json")
    assert matrix.summary_table(data) in README
    assert all(set(way.values()) == {"accept"} for way in data["interop"].values())


def test_the_readme_vector_counts_match_the_result_file() -> None:
    data = load("interop.json")
    for level in ("must", "should"):
        assert f"{level.upper()} {data[level]['passed']}/{data[level]['vectors']}" in README
    assert f"corpus {data['corpus']} on" in README


def test_the_interop_summary_counts_only_passes() -> None:
    graded = {
        "version": "1",
        "corpus": "2",
        "leaks": ["x"],
        "results": [
            {"level": "must", "grade": "pass"},
            {"level": "must", "grade": "unsupported"},
            {"level": "should", "grade": "fail"},
        ],
    }
    counts = interop_record.summary(graded)
    assert counts["must"] == {"passed": 1, "vectors": 2}
    assert counts["should"] == {"passed": 0, "vectors": 1}
    assert counts["leaks"] == 1


def test_the_readme_has_the_warning_the_draft_and_the_credits() -> None:
    assert README.splitlines()[2] == "Experimental. Not audited. Not for production use."
    for needed in (
        "draft-ietf-jose-pq-composite-sigs-07",
        "jose-pq-interop",
        "compsig",
        "Lucas Prabel",
        "harvest-now-decrypt-later",
        "docs/limitations.md",
    ):
        assert needed in README, needed


def test_each_token_is_measured_many_times_and_the_limit_is_compared() -> None:
    data = sizes.collect(samples=3)
    assert [r["alg"] for r in data["rows"]] == list(sizes.ALGORITHMS)
    assert all(r["token_min"] <= r["token_max"] for r in data["rows"])
    text = sizes.table(data)
    assert "| ES256 |" in text and "no, over by up to" in text
