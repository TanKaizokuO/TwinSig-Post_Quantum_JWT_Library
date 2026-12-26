import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from tests.support import ROOT, manifest, vector_path


def test_ml_dsa_65_sizes() -> None:
    key = mldsa.MLDSA65PrivateKey.generate()
    assert len(key.private_bytes_raw()) == 32
    assert len(key.sign(b"message")) == 3309


@pytest.mark.parametrize("entry", manifest(), ids=lambda e: str(e["path"]))
def test_vector_hash(entry: dict[str, str]) -> None:
    data = vector_path(entry["path"]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == entry["sha256"]


def test_sources_file_lists_every_hash() -> None:
    sources = (ROOT / "tests" / "vectors" / "SOURCES.md").read_text()
    for entry in manifest():
        assert entry["sha256"] in sources, entry["path"]
        assert entry["commit"] in entry["url"]


def test_missing_vector_fails_with_a_clear_message() -> None:
    with pytest.raises(AssertionError, match="make vectors"):
        vector_path(".vectors/not-there.json")
