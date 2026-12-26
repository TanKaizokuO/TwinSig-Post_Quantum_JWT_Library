"""Access to the test vector files. A missing file is a test failure, never a skip."""

import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "vectors" / "manifest.json"
CORPUS = "tests/vectors/jose-pq-interop/mldsa-jose.json"


def manifest() -> list[dict[str, Any]]:
    files: list[dict[str, Any]] = json.loads(MANIFEST.read_text())["files"]
    return files


def vector_path(relative: str) -> Path:
    path = ROOT / relative
    if not path.is_file():
        raise AssertionError(
            f"missing vector file {relative}: run `make vectors` (needs the network once)"
        )
    return path


def corpus() -> dict[str, dict[str, Any]]:
    """The jose-pq-interop vectors by id."""
    return {v["id"]: v for v in json.loads(vector_path(CORPUS).read_text())["vectors"]}


ML_DSA = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def non_canonical(text: str) -> str:
    """The same bytes spelled with an unused bit set in the last base64url character."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    assert len(text) % 4 in (2, 3), "this length has no unused bits"
    return text[:-1] + alphabet[alphabet.index(text[-1]) + 1]
