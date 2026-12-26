"""The command line, run as a user would run it: in a new process and a temporary folder."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from twinsig import composite

ALG = "ML-DSA-65-ES256"
DRAFT = ["--enable-draft", composite.DRAFT]
CLAIMS = ["--iss", "https://issuer.example", "--aud", "api"]


def run(folder: Path, *args: str, stdin: str = "") -> "subprocess.CompletedProcess[str]":
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "twinsig", *args],
        cwd=folder,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
    )


def keygen(folder: Path, alg: str = ALG, *extra: str) -> "subprocess.CompletedProcess[str]":
    paths = ["--private", "key.priv.json", "--jwks", "jwks.json"]
    return run(folder, "keygen", "--alg", alg, *paths, *extra)


@pytest.mark.parametrize(
    ("alg", "extra", "policy"),
    [
        (ALG, DRAFT, "require-hybrid"),
        ("ML-DSA-44", [], "pq-or-hybrid"),
        ("ES256", [], "classical-allowed"),
    ],
)
def test_round_trip(tmp_path: Path, alg: str, extra: list[str], policy: str) -> None:
    made = keygen(tmp_path, alg, *extra)
    assert made.returncode == 0, made.stderr

    signed = run(tmp_path, "sign", "--key", "key.priv.json", *CLAIMS, "--sub", "me", *extra)
    assert signed.returncode == 0, signed.stderr
    token = signed.stdout.strip()

    verify = ["verify", "--jwks", "jwks.json", *CLAIMS, "--policy", policy, *extra]
    for checked in (run(tmp_path, *verify, token), run(tmp_path, *verify, stdin=signed.stdout)):
        assert checked.returncode == 0, checked.stderr
        assert json.loads(checked.stdout)["sub"] == "me"

    seen = run(tmp_path, "inspect", stdin=signed.stdout)
    assert seen.returncode == 0, seen.stderr
    assert "NOT VERIFIED" in seen.stderr
    report = json.loads(seen.stdout)
    assert report["verified"] is False
    assert report["header"]["alg"] == alg

    private = json.loads((tmp_path / "key.priv.json").read_text())
    secret = private["d" if alg == "ES256" else "priv"]
    for output in (made, signed, seen):
        assert secret not in output.stdout + output.stderr
    assert secret not in (tmp_path / "jwks.json").read_text()


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o277])
def test_private_file_mode_is_0600(tmp_path: Path, umask: int) -> None:
    previous = os.umask(umask)
    try:
        assert keygen(tmp_path, ALG, *DRAFT).returncode == 0
    finally:
        os.umask(previous)
    assert stat.S_IMODE((tmp_path / "key.priv.json").stat().st_mode) == 0o600


@pytest.mark.parametrize("existing", ["key.priv.json", "jwks.json"])
def test_keygen_never_overwrites(tmp_path: Path, existing: str) -> None:
    (tmp_path / existing).write_text("keep")
    result = keygen(tmp_path, ALG, *DRAFT)
    assert result.returncode == 2
    assert (tmp_path / existing).read_text() == "keep"
    assert sorted(p.name for p in tmp_path.iterdir()) == [existing]


def test_keygen_does_not_follow_a_link(tmp_path: Path) -> None:
    (tmp_path / "key.priv.json").symlink_to(tmp_path / "elsewhere")
    assert keygen(tmp_path, ALG, *DRAFT).returncode == 2
    assert not (tmp_path / "elsewhere").exists()


def test_failures(tmp_path: Path) -> None:
    no_opt_in = keygen(tmp_path)
    assert no_opt_in.returncode == 2
    assert "--enable-draft jose-composite-07" in no_opt_in.stderr
    assert list(tmp_path.iterdir()) == []

    assert keygen(tmp_path, ALG, *DRAFT).returncode == 0
    token = run(tmp_path, "sign", "--key", "key.priv.json", *CLAIMS, "--ttl", "-10", *DRAFT).stdout
    verify = ["verify", "--jwks", "jwks.json", *CLAIMS]
    expired = run(tmp_path, *verify, *DRAFT, stdin=token)
    assert (expired.returncode, expired.stdout) == (1, "")
    assert "rejected: expired" in expired.stderr
    assert run(tmp_path, *verify, *DRAFT, "--leeway", "60", stdin=token).returncode == 0

    assert run(tmp_path, *verify, stdin=token).returncode == 2  # default policy, no opt-in
    assert run(tmp_path, *verify, *DRAFT, stdin="junk").returncode == 1
    assert run(tmp_path, "inspect", "junk").returncode == 1
    missing = run(tmp_path, "verify", "--jwks", "no.json", *CLAIMS, *DRAFT, stdin=token)
    assert missing.returncode == 2
    assert "Traceback" not in missing.stderr


def test_version_says_experimental(tmp_path: Path) -> None:
    assert "Experimental. Not audited. Not for production use." in run(tmp_path, "--version").stdout
