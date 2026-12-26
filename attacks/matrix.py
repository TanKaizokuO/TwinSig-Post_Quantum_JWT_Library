"""Run the attack suite against TwinSig and four other JOSE libraries, and record what happened.

python -m attacks.matrix [--output FILE]     (or `make matrix`, after `make matrix-setup`)

Each other library is driven by an adapter in `adapters/`, in its own process. Requests go in as
JSON lines on stdin and `{id, outcome, detail}` lines come back, with `outcome` one of `accept`,
`reject` or `crash`. An adapter that stops before it answers is a crash, never a pass.

A library without composite support runs only the cases that end in a single-algorithm token.

Exit code 0: every target accepted its genuine tokens, rejected every applicable attack and
interoperated. If **another** library accepts or crashes on an attack, nothing is written to the
default path: tell the owner privately (AGENTS.md) and save the report outside the repository with
`--output`.
"""

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import date
from importlib.metadata import version
from pathlib import Path
from typing import Any

from attacks import cases, runner
from attacks.cases import CLASSICAL, Attempt, Case, Suite
from attacks.forge import AUDIENCE, DRAFT, HYBRID, ISSUER, Issuer
from twinsig import es256
from twinsig._codec import b64url_decode
from twinsig.errors import InvalidKey, InvalidToken
from twinsig.jwt import Verifier
from twinsig.policy import Policy, allowed_algorithms

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "results" / "matrix.json"
# The cases that a library without composite support can be asked: they end in one plain signature.
SINGLE_ALGORITHM_CASES = ("A01", "A02", "A07", "A13", "A15")
# A key set as an issuer in the middle of a migration would publish it.
MIXED = ("ML-DSA-65-ES256", "ML-DSA-65", es256.ALG)
TIMEOUT = 300.0
DETAIL_LENGTH = 400


@dataclass(frozen=True)
class Adapter:
    name: str
    command: tuple[str, ...]


def adapters(node: str) -> tuple[Adapter, ...]:
    folder = ROOT / "adapters"
    return (
        Adapter("jwcrypto", (sys.executable, "-I", str(folder / "python/jwcrypto_adapter.py"))),
        Adapter("panva-jose", (node, str(folder / "node/jose_adapter.mjs"))),
        Adapter("go-jose", (str(folder / "go/bin/gojose"),)),
        Adapter("jwx-compsig", (str(folder / "go/bin/jwx"),)),
    )


def _call(command: Sequence[str], text: str = "", timeout: float = TIMEOUT) -> tuple[str, str]:
    """Standard output, and why the program ended."""
    try:
        done = subprocess.run(
            command, input=text, capture_output=True, text=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as error:
        out = error.stdout or ""
        return out.decode() if isinstance(out, bytes) else out, "timed out"
    last = done.stderr.strip().splitlines()[-1:]
    return done.stdout, " ".join([f"exit status {done.returncode}", *last])


def _query(adapter: Adapter, flag: str) -> Any:
    ended = "could not be started"
    try:
        out, ended = _call((*adapter.command, flag))
        return json.loads(out)
    except (OSError, ValueError) as error:
        raise RuntimeError(
            f"the {adapter.name} adapter did not answer {flag} ({ended}): run "
            "`make matrix-setup`, then `make matrix`"
        ) from error


def _answers(out: str) -> dict[str, tuple[str, str]]:
    found: dict[str, tuple[str, str]] = {}
    for line in out.splitlines():
        try:
            value = json.loads(line)
            identifier, outcome, detail = value["id"], value["outcome"], str(value["detail"])
        except (ValueError, KeyError, TypeError):
            continue  # not an answer, so the request stays unanswered
        if outcome in ("accept", "reject", "crash"):
            found[str(identifier)] = (outcome, detail[:DETAIL_LENGTH])
    return found


def exchange(
    command: Sequence[str], requests: Sequence[dict[str, Any]], timeout: float = TIMEOUT
) -> dict[str, tuple[str, str]]:
    """An answer for every request.

    If the adapter stops before it answers one, that request is a crash, and the adapter is started
    again for the ones after it.
    """
    result: dict[str, tuple[str, str]] = {}
    pending = list(requests)
    while pending:
        text = "".join(f"{json.dumps(r)}\n" for r in pending)
        out, ended = _call(command, text, timeout)
        answered = _answers(out)
        result.update({r["id"]: answered[r["id"]] for r in pending if r["id"] in answered})
        pending = [r for r in pending if r["id"] not in result]
        if pending:
            result[pending.pop(0)["id"]] = ("crash", f"no answer from the adapter: {ended}")
    return result


def mixed_controls(issuer: Issuer) -> tuple[Case, ...]:
    """Genuine tokens checked against a mixed key set.

    Without them, a library that cannot use the set at all would seem to reject every attack that
    publishes a composite key next to the others.
    """
    published = issuer.jwks(*MIXED)
    return tuple(
        Case(
            f"M-{alg}",
            f"a valid {alg} token, from a key set that also holds other kinds of key",
            ("RFC 7517 section 5",),
            (Attempt(alg, (alg,), issuer.sign(alg), published, CLASSICAL, "", "genuine token"),),
            expect="accept",
        )
        for alg in MIXED
    )


def full_suite(now: int | None = None) -> Suite:
    """The attack suite with the mixed key set controls added."""
    now = int(time.time()) if now is None else now
    suite = cases.build(now)
    return Suite(suite.controls + mixed_controls(Issuer(now)), suite.attacks, suite.notes)


def _header_alg(token: str) -> str:
    header = json.loads(b64url_decode(token.split(".")[0]))
    return str(header["alg"])


def _applies(case: Case, attempt: Attempt, supports: frozenset[str]) -> bool:
    if supports.issuperset(HYBRID):
        return supports.issuperset(attempt.needs)
    if case.expect == "accept":
        return supports.issuperset(attempt.needs)
    return case.id in SINGLE_ALGORITHM_CASES and _header_alg(attempt.token) not in HYBRID


def _request(identifier: str, attempt: Attempt, supports: frozenset[str]) -> dict[str, Any]:
    return {
        "id": identifier,
        "token": attempt.token,
        "jwks": attempt.jwks,
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "algorithms": sorted(allowed_algorithms(Policy(attempt.policy)) & supports),
    }


def run_adapter(
    adapter: Adapter, suite: Suite, timeout: float = TIMEOUT
) -> tuple[runner.Report, dict[str, Any]]:
    info = _query(adapter, "--info")
    supports = frozenset(info["algorithms"])
    mixed = next(c for c in suite.controls if c.id.startswith("M-")).attempts[0].jwks
    requests: list[dict[str, Any]] = [{"id": "load", "op": "load_jwks", "jwks": mixed}]
    identifiers: dict[int, str] = {}
    for case in (*suite.controls, *suite.attacks, *suite.notes):
        for index, attempt in enumerate(case.attempts):
            if _applies(case, attempt, supports):
                identifiers[id(attempt)] = f"{case.id}#{index}"
                requests.append(_request(f"{case.id}#{index}", attempt, supports))
    answered = exchange(adapter.command, requests, timeout)
    target = runner.Target(
        adapter.name,
        str(info["version"]),
        supports,
        lambda attempt: answered[identifiers[id(attempt)]],
        lambda case, attempt: id(attempt) in identifiers,
    )
    loaded, detail = answered["load"]
    about = {
        "library": info["library"],
        "runtime": info["runtime"],
        "composite": supports.issuperset(HYBRID),
        "loads_mixed_jwks": loaded == "accept",
        "load_detail": detail,
    }
    return runner.run(target, suite), about


def _twinsig_verdict(token: str, jwk: dict[str, Any]) -> str:
    try:
        Verifier({"keys": [jwk]}, ISSUER, AUDIENCE, enable_draft=DRAFT).verify(token)
    except (InvalidToken, InvalidKey) as error:
        return f"reject: {error.reason.value}"
    return "accept"


def interop(adapter: Adapter, report: runner.Report) -> dict[str, dict[str, str]]:
    """Composite tokens both ways: ours verified there, and theirs verified here."""
    there = {c.id[2:]: c.outcome for c in report.controls if c.id in {f"P-{a}" for a in HYBRID}}
    signed = _query(adapter, "--sign")
    here = {s["alg"]: _twinsig_verdict(s["token"], s["jwk"]) for s in signed}
    return {
        f"signed by twinsig, verified by {adapter.name}": there,
        f"signed by {adapter.name}, verified by twinsig": {a: here.get(a, "none") for a in HYBRID},
    }


def _record(name: str, report: runner.Report, about: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "version": report.target_version,
        **about,
        "void": report.void,
        "passed": report.passed,
        "controls": [asdict(c) for c in report.controls],
        "cases": [asdict(c) for c in report.cases],
        "notes": [asdict(c) for c in report.notes],
    }


@dataclass(frozen=True)
class Matrix:
    data: dict[str, Any]
    failed: dict[str, tuple[str, ...]]  # other libraries only
    ok: bool


def build(others: Sequence[Adapter], now: int | None = None) -> Matrix:
    suite = full_suite(now)
    ours = runner.run(runner.TARGETS["twinsig"], suite)
    records = [
        _record(
            "twinsig",
            ours,
            {
                "library": "TwinSig",
                "runtime": f"Python {ours.python}, cryptography {ours.cryptography}",
                "composite": True,
                "loads_mixed_jwks": True,
                "load_detail": "",
            },
        )
    ]
    failed: dict[str, tuple[str, ...]] = {}
    exchanged: dict[str, dict[str, str]] = {}
    ok = ours.passed
    for adapter in others:
        report, about = run_adapter(adapter, suite)
        records.append(_record(adapter.name, report, about))
        ok = ok and report.passed
        if report.failed:
            failed[adapter.name] = report.failed
        if about["composite"]:
            exchanged.update(interop(adapter, report))
    ok = ok and all(v == "accept" for way in exchanged.values() for v in way.values())
    data = {
        "about": "Experimental. Not audited. Not for production use.",
        "date": date.today().isoformat(),
        "harness": {
            "python": platform.python_version(),
            "cryptography": version("cryptography"),
            "twinsig": version("twinsig"),
        },
        "targets": records,
        "interop": exchanged,
    }
    return Matrix(data, failed, ok)


def render(data: dict[str, Any]) -> str:
    targets = data["targets"]
    lines = [f"TwinSig matrix, {data['date']}. Experimental. Not audited.", ""]
    lines += [f"  {t['name']:<12} {t['version']}  ({t['runtime']})" for t in targets]
    lines += ["", "id    " + "".join(f"{t['name']:<16}" for t in targets)]
    rows = [case["id"] for case in targets[0]["cases"]]
    for index, row in enumerate(rows):
        outcomes = (t["cases"][index]["outcome"] for t in targets)
        lines.append(f"{row:<6}" + "".join(f"{o:<16}" for o in outcomes))
    for name, key in (("controls", "controls"),):
        counts = []
        for target in targets:
            run = [c for c in target[key] if c["outcome"] != "not-applicable"]
            counts.append(f"{sum(c['outcome'] == 'accept' for c in run)}/{len(run)}")
        lines.append(f"{name[:4]:<6}" + "".join(f"{c:<16}" for c in counts))
    lines.append("")
    lines += [
        f"{t['name']}: does not load the mixed key set as a whole: {t['load_detail']}"
        for t in targets
        if not t["loads_mixed_jwks"]
    ]
    for way, verdicts in data["interop"].items():
        good = sum(v == "accept" for v in verdicts.values())
        lines.append(f"{way}: {good}/{len(verdicts)}")
    return "\n".join(lines)


def summary_table(data: dict[str, Any]) -> str:
    """The Markdown table in the README."""
    targets = data["targets"]

    def count(target: dict[str, Any], key: str, outcome: str) -> str:
        ran = [c for c in target[key] if c["outcome"] != "not-applicable"]
        return f"{sum(c['outcome'] == outcome for c in ran)}/{len(ran)}"

    rows = [
        ["", *(t["library"] for t in targets)],
        ["---"] * (len(targets) + 1),
        [
            "version",
            *(t["version"].replace("github.com/jwx-go/compsig/v4", "compsig") for t in targets),
        ],
        ["genuine tokens accepted", *(count(t, "controls", "accept") for t in targets)],
        ["attack cases rejected", *(count(t, "cases", "reject") for t in targets)],
        [
            "attack cases not applicable",
            *(str(sum(c["outcome"] == "not-applicable" for c in t["cases"])) for t in targets),
        ],
    ]
    return "\n".join(f"| {' | '.join(row)} |" for row in rows)


def main(argv: Sequence[str] | None = None, others: Sequence[Adapter] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="attacks.matrix", description=__doc__)
    parser.add_argument("--output", type=Path, help=f"default: {OUTPUT.relative_to(ROOT)}")
    args = parser.parse_args(argv)
    matrix = build(adapters(os.environ.get("NODE", "/usr/bin/node")) if others is None else others)
    print(render(matrix.data))
    if matrix.failed and args.output is None:
        print(
            f"\nNOT WRITTEN: another library accepted or crashed on an attack: {matrix.failed}\n"
            "Check the adapter first. If it stands, tell the owner privately and save the report "
            "outside the repository with --output."
        )
        return 1
    output = args.output or OUTPUT
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix.data, indent=1) + "\n", encoding="utf-8")
    print(f"\nwritten: {output}\n{'PASS' if matrix.ok else 'FAIL'}")
    return 0 if matrix.ok else 1


if __name__ == "__main__":
    sys.exit(main())
