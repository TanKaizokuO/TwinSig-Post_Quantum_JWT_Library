"""The demo shows what it says it shows, and fails if it does not."""

import pytest

from attacks import naive
from scripts import demo


def test_the_naive_verifier_accepts_and_twinsig_rejects(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert demo.main() == 0
    out = capsys.readouterr().out
    rows = {line[:40].strip(): line[40:].split() for line in out.splitlines() if len(line) > 40}
    assert rows["two signatures, ML-DSA one removed"][:2] == ["ACCEPT", "reject"]
    assert rows["composite, ML-DSA half removed"][:2] == ["ACCEPT", "reject"]
    assert "under classical-allowed,\nTwinSig says of the compact form: ACCEPT." in out


def test_the_demo_fails_if_the_result_is_not_the_one_it_claims(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(naive, "verify", lambda token, jwks: False)
    assert demo.main() == 1
    assert "UNEXPECTED RESULT" in capsys.readouterr().out
