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

## T2: composite signatures, draft -07 and RFC 10073 (2026-12-26) — DONE

Acceptance:
- `uv run pytest tests/test_composite.py -v`: 70 passed. `test_published_example` passes for
  ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384 and ML-DSA-44-Ed25519.
- `make check`: pass, 168 tests. `make interop` again: MUST 129/129, SHOULD 19/19, LEAKS 0.
- Checked that the tests can fail: on a copy, accepting either half alone, and signing the ML-DSA
  half with an empty context, each made `tests/test_composite.py` fail. Removing the explicit DER
  re-encode comparison did not, because `cryptography` rejects those encodings itself.
- Clean clone: before `make vectors`, the tests fail (not skip) with "run `make vectors`"; after
  `make setup`, `make check` passes with 168 tests.

Not done: T3 to T6. No remote was added and nothing was pushed.

Deviations and decisions:
- Added `src/twinsig/_mldsa.py` so that plain and composite keys share one ML-DSA parameter table.
  Composite tokens go through `mldsa_jws`, the same JWS checks as plain ML-DSA.
- The opt-in `enable_draft="jose-composite-07"` is on the key calls (import, thumbprint, generate).
  Without a composite key object there is nothing to sign or verify with.
- The draft repository does not explain `low_s_ecdsa_replacement_der_hex`. Its meaning was checked
  arithmetically; see `composite-notes.md`. TwinSig does not force low-S when it signs or verifies.
- Removed `addopts = "-q"` from `pyproject.toml`: it cancelled `-v`, so the acceptance command did not
  name the vectors.

## T3: JWT claims, JWKS and verifier policy (2026-12-26) — DONE

Acceptance:
- `uv run pytest tests/test_policy.py -v`: 124 passed.
- CLI round trip in a temporary folder with `ML-DSA-65-ES256`: `keygen`, `sign`, `verify` and
  `inspect` exit 0; `key.priv.json` has mode 600; a wrong `--aud` exits 1 and leaving out
  `--enable-draft` exits 2.
- `make check`: pass, 319 tests. `make interop`: MUST 129/129, SHOULD 19/19, LEAKS 0.
- Checked that the tests can fail: on a copy without the Verifier's policy check and allow list, the
  five "policy before any signature work" cases failed.

Deviations and decisions:
- ES256 is in its own module, `es256.py`. `jwk.py` is unchanged and still takes `AKP` only.
- An EC P-256 key without `alg` is read as ES256. Any other `alg` is refused.
- `require-hybrid` without `enable_draft` raises `InvalidKey(draft_not_enabled)` when the `Verifier`
  is built. So does an unknown draft name, under any policy.
- JWKS: a key that is unknown, incomplete or invalid is skipped, as RFC 7517 section 5 advises. That
  includes a key published with its private member, and a key without `kid`. Two usable keys with one
  `kid` fail when the `Verifier` is built.
- Claims: `exp` is expired when `now >= exp + leeway`. `iat` must be a number if present. `typ`,
  `sub` and `jti` are not checked; replay protection is left to the application.
- `mldsa_jws.parse_header` is split out of `verify` so that the policy check and `inspect` use the
  same strict parsing.
- CLI exit codes: 0 success, 1 token rejected, 2 usage, file or key error. `keygen` refuses to
  overwrite either file.
- More files than the plan's guide of 10, mostly tests.

## T4: attack suite (2026-12-26) — DONE

Acceptance, twinsig 0.1.0, cryptography 51.0.1, Python 3.13.13:
- `make attack TARGET=twinsig`: exit 0. 9/9 positive controls accepted; A01 to A15 rejected, each
  attempt for the reason the suite expects.
- `make attack TARGET=naive`: the runner exits 1 and `make` reports `Error 1`. `make` itself then
  exits 2, as GNU make does for any failed recipe. 9/9 controls accepted; A03, A04, A05, A07, A08,
  A09, A10, A12, A14 and A15 accepted.
- `make check`: pass, 332 tests. `make interop`: MUST 129/129, SHOULD 19/19, LEAKS 0.
- Checked that the suite can fail on TwinSig itself. On copies of the library: accepting either half
  (A03, A04, A05, A08, A09, A10 fail), also accepting base64url(M') (A11), no header and key `alg`
  comparison (A07), no `crit` check (A15), and a policy that allows everything (A12, A14).
- The built wheel holds `src/twinsig` only, so no attack code is installed.

TwinSig failed no case, so the library did not change in this phase.

Clause numbers were read in the published RFCs and draft -07. None is left unconfirmed. The A11
history comes from the release notes of `compsig` v4.1.0, not from running it.

Deviations and decisions:
- Added `attacks/__init__.py`. Cases cite RFC 8725 and RFC 7518 as well as the plan's five sources.
- A case is made of attempts, and one accepted or crashing attempt fails it. Each attempt names the
  algorithms it needs, the policy it runs and TwinSig's expected reason.
- A14 includes the stripped signature rewritten in compact form under `require-hybrid`. It is a
  genuine ES256 token, so `classical-allowed` would accept it; SPEC.md says so.
- I01 (ECDSA malleability) is reported and does not change the verdict.
- T5 needs the other libraries driven over JSON lines; `Attempt` is already plain data.

## T5: adapters for other libraries (2026-12-26) — DONE

Acceptance:
- `make matrix`: exit 0, wrote `results/matrix.json` with 5 targets: TwinSig 0.1.0, jwcrypto 1.6.4,
  panva/jose 6.3.1, go-jose v4.1.9 and jwx v4.8.0 with `compsig` v4.1.0. Positive controls: 12/12
  for TwinSig and jwx, 6/6 for the other three. Every applicable attack was rejected, with no crash.
- Composite interop with `compsig`, all five algorithms: TwinSig to jwx 5/5, jwx to TwinSig 5/5.
- `make check`: pass, 344 tests. `make interop`: MUST 129/129, SHOULD 19/19, LEAKS 0.
  `make attack TARGET=twinsig` passes; `TARGET=naive` fails as before.

Versions used: Node v24.24.0 (`/usr/bin/node`, OpenSSL 3.5.10), Go 1.27.3, Python 3.13.13,
cryptography 51.0.1. All four pins exist and were used unchanged.

Deviations and decisions:
- `make matrix-setup` is new: it is the only step of the matrix that needs the network.
- The two Go programs share `adapters/go/protocol/`, which the plan's file list does not name.
- jwx has no algorithm list on `jwt.Parse`. Its adapter passes it only the keys whose `alg` the
  attempt's policy allows.
- go-jose v4.1.9 does not load a key set that holds a composite key: one unknown key fails the whole
  set. That fails closed and is not an attack result. The adapter then reads key by key, and
  `matrix.json` records it (`loads_mixed_jwks: false`). Without this its A01, A02, A07 and A13
  rejections would have meant nothing.
- Added three `M-<alg>` controls: genuine tokens against that mixed key set.
- A14 and A12 are not run on libraries without composite support, as the plan's list says. Only the
  JWT APIs were tested, not the libraries' JSON serialization APIs.
- jwcrypto reports most failures from a key set as `JWTMissingKey`, so its `detail` does not show
  which check refused a token.
- The matrix does not write its default file if another library accepts or crashes.
- `attacks/runner.py` gained `Target.applies`, so that the matrix reuses the runner's rule that the
  worst attempt decides a case.

## T6: demo, sizes and README (2026-12-26) — DONE

Acceptance, run with `uv --offline` (no network is used; the machine's network was not cut):
- `make demo`: exit 0. The unsafe verifier accepts both stripped forms; TwinSig rejects the stripped
  two-signature token and the composite token with its ML-DSA half removed.
- `make sizes`: exit 0. `make sizes-record` wrote `sizes.md` and `results/sizes.json`.
- `make interop-record`: MUST 129/129, SHOULD 19/19, LEAKS 0, in `results/interop.json`.
- `make check`: pass, 353 tests.

Deviations and decisions:
- `make sizes` only prints, so that it leaves the tree clean. `make sizes-record` writes the files.
- `make interop-record` is new, so that the README's vector counts come from a committed file.
- `tests/test_docs.py` fails if a table in the README differs from its result file. It does not check
  dates, so that running `make matrix` again does not fail the checks.
- A composite token varies by a few bytes because DER does, so each size is a minimum and maximum of
  200 signatures.
- In the demo, TwinSig rejects the stripped two-signature JSON token only because it reads the compact
  form. Rewritten as compact, that token is a genuine ES256 token: `require-hybrid` refuses it and
  `classical-allowed` accepts it. The demo and the README say so.
- The cookie limit is RFC 6265 section 6.1, read on 2026-12-26. The draft's authors were read on the
  datatracker the same day.
- The Node adapter refuses to start on a Node without ML-DSA (22.23.3 here), where before it would
  have looked like crashes of the library.
