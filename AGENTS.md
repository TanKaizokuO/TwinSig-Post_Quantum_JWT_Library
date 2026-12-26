# TwinSig: agent guide

ML-DSA and composite ML-DSA JSON Web Tokens. Experimental. Not audited. Not for production use.
The plan is `../BUILD_PLAN.md` sections 3 and 6. Read the last entry of `docs/build-log.md` first.

## Commands
- `make setup`: dependencies and pinned test vectors (network, once).
- `make check`: format, lint, `mypy --strict`, tests. Must pass offline before a phase is done.
- `make interop`: the jose-pq-interop grader report for our adapter.
- `make demo`, `make sizes`: offline. `make sizes-record` and `make interop-record` rewrite the result
  files that the README quotes; update the README to match.
- `make matrix-setup`, then `make matrix`: the attack suite on four other libraries (Go, a Node with ML-DSA).

## Layout
- `src/twinsig/`: the library. `tests/`: tests; `tests/vectors/`: committed vectors and `SOURCES.md`.
- `.vectors/`: downloaded vectors, ignored by git. `adapters/`: programs that drive JOSE libraries.
- `attacks/`: attack suite and matrix. `docs/`: notes, results and the build log. `scripts/`: demo, sizes.

## Safety rules
- Tests and demos connect only to servers they start themselves on `127.0.0.1`, port 0.
- Never implement a cryptographic primitive. Compose `cryptography` calls only.
- Keys are generated at run time or come from published vectors. Never commit any other key, and never
  log or print private keys or seeds.
- If another library fails an attack test, do not name it in a file, an issue or a commit. Tell the
  owner privately and wait for the decision on disclosure.
- Never weaken or delete a test to get a pass.
- Results are reported as measured, with version and date. Do not claim to be first or only.
- Do not push or add a remote without the owner's approval.
