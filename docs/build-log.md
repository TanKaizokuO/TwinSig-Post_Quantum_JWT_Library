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
