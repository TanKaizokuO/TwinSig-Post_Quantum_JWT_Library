# TwinSig build log

## T0: scaffold and vectors (2026-12-26) — DONE

Acceptance:
- `make check`: pass. ruff format, ruff check and mypy clean; 12 tests passed.

Deviations and decisions:
- Draft examples are not committed. Their licence (IETF Trust terms) does not clearly cover test
  vectors as code. `make vectors` downloads them at commit `ba1b1f9` and checks SHA-256.
- The interop grader and reference verifier (Apache-2.0) are downloaded the same way, not committed.
  The corpus (CC0) is committed.
- `make check` does not download. A clean clone needs `make setup` once.
- Added `tests/vectors/manifest.json` as the single list of files and hashes, and `tests/support.py`.
- Removed `[project.scripts]` from `pyproject.toml`: `twinsig.__main__` arrives in T3, and until then
  the installed command would only crash. T3 has to add it back.
- LICENSE is MIT, as the plan's default.

## T1: ML-DSA JWS and AKP keys, RFC 9964 (2026-12-26) — DONE

Acceptance:
- `make interop` (grader on `adapters/python/interop_adapter.py`, corpus 1.1.0, 148 vectors): exit 0,
  MUST 129/129 pass, SHOULD 19/19 pass, LEAKS 0. twinsig 0.1.0, cryptography 51.0.1, Python 3.13.
- `make check`: pass, 98 tests. `tests/test_interop.py` runs the grader and requires every vector to
  pass, so "unsupported" or "ungraded" cannot count.

Deviations and decisions:
- Added `src/twinsig/_codec.py` (strict base64url and JSON), which the plan's layout does not list.
- Strict parsing: duplicate names, NaN, infinity, numbers that overflow, nesting over 32 levels,
  non-UTF-8 and tokens over 65536 characters are rejected. `b64` and any `crit` cannot be produced,
  and any `crit` is rejected.
- `use` and `key_ops` are honoured when present (RFC 7517 sections 4.2 and 4.3).
- `mldsa_jws.verify` returns header and payload bytes. Claims and their JSON rules belong to T3.
- Exported keys carry `kid` set to the RFC 7638 thumbprint.
- Added `make interop` to print the grader's report.
