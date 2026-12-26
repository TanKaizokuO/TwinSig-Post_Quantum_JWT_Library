"""Command line: keygen, sign, verify and inspect.

Exit codes: 0 for success, 1 when a token is rejected, 2 for a usage, file or key error.
"""

import argparse
import contextlib
import json
import os
import sys
import time
from collections.abc import Sequence
from typing import Any

from twinsig import __version__, composite, es256, jwk, jwt, mldsa_jws, policy
from twinsig._codec import b64url_decode, loads_object
from twinsig.errors import InvalidKey, InvalidToken, Reason
from twinsig.jwk import PrivateKey

_WARNING = "Experimental. Not audited. Not for production use."
_ALGORITHMS = sorted(policy.HYBRID | policy.PURE_PQ | policy.CLASSICAL)
_MAX_FILE = 1 << 20


def _read_object(path: str) -> dict[str, Any]:
    with open(path, "rb") as file:
        data = file.read(_MAX_FILE + 1)
    if len(data) > _MAX_FILE:
        raise ValueError("file is too large")
    return loads_object(data)


def _write_new(path: str, value: object, mode: int) -> None:
    """Create a new file. An existing file or link is never overwritten."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        if mode == 0o600:
            os.fchmod(file.fileno(), mode)  # exactly 0600, whatever the umask is
        file.write(json.dumps(value, indent=2) + "\n")


def _read_token(argument: str) -> str:
    if argument != "-":
        return argument
    return sys.stdin.read(mldsa_jws.MAX_TOKEN_LENGTH + 1024).strip()


def _keygen(args: argparse.Namespace) -> int:
    key: PrivateKey
    if args.alg == es256.ALG:
        key = es256.generate_private_key()
    else:
        key = jwk.generate_private_key(args.alg, enable_draft=args.enable_draft)
    if os.path.lexists(args.jwks):
        raise FileExistsError(17, "File exists", args.jwks)
    _write_new(args.private, key.to_private_jwk(), 0o600)
    try:
        _write_new(args.jwks, {"keys": [key.public_key().to_jwk()]}, 0o644)
    except OSError:
        os.unlink(args.private)
        raise
    print(f"kid: {key.public_key().thumbprint()}")
    print(f"private key (keep secret): {args.private}")
    print(f"public JWKS: {args.jwks}")
    return 0


def _sign(args: argparse.Namespace) -> int:
    value = _read_object(args.key)
    key: PrivateKey
    if value.get("kty") == "EC":
        key = es256.import_private_jwk(value)
    else:
        key = jwk.import_private_jwk(value, enable_draft=args.enable_draft)
    claims = _read_object(args.claims) if args.claims else {}
    now = int(time.time())
    claims |= {"iss": args.iss, "aud": args.aud, "iat": now, "exp": now + args.ttl}
    if args.sub is not None:
        claims["sub"] = args.sub
    kid = value.get("kid")
    print(jwt.sign(claims, key, kid=kid if isinstance(kid, str) else None))
    return 0


def _verify(args: argparse.Namespace) -> int:
    verifier = jwt.Verifier(
        _read_object(args.jwks),
        args.iss,
        args.aud,
        args.policy,
        enable_draft=args.enable_draft,
        leeway=args.leeway,
    )
    result = verifier.verify(_read_token(args.token))
    print(json.dumps(result.claims, indent=2))
    return 0


def _inspect(args: argparse.Namespace) -> int:
    header, (_, payload, signature) = mldsa_jws.parse_header(_read_token(args.token))
    claims: dict[str, Any] | None = None
    with contextlib.suppress(ValueError):
        claims = loads_object(b64url_decode(payload))
    try:
        length = len(b64url_decode(signature))
    except ValueError:
        raise InvalidToken(Reason.BAD_ENCODING, "segment is not canonical base64url") from None
    report: dict[str, Any] = {
        "verified": False,
        "header": header,
        "claims": claims,
        "signature_bytes": length,
    }
    algorithm = composite.ALGORITHMS.get(header["alg"])
    if algorithm is not None and length > algorithm.mldsa.signature_length:
        report["ml_dsa_bytes"] = algorithm.mldsa.signature_length
        report["traditional_bytes"] = length - algorithm.mldsa.signature_length
    print("NOT VERIFIED: do not trust anything below.", file=sys.stderr)
    print(json.dumps(report, indent=2))  # ASCII output: no control characters from the token
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="twinsig", description=f"ML-DSA and composite ML-DSA JSON Web Tokens. {_WARNING}"
    )
    parser.add_argument("--version", action="version", version=f"twinsig {__version__} {_WARNING}")
    commands = parser.add_subparsers(dest="command", required=True)

    draft = argparse.ArgumentParser(add_help=False)
    draft.add_argument(
        "--enable-draft",
        choices=[composite.DRAFT],
        help="opt in to the composite algorithms, which are still an IETF draft",
    )

    keygen = commands.add_parser("keygen", parents=[draft], help="make a key pair")
    keygen.add_argument("--alg", required=True, choices=_ALGORITHMS)
    keygen.add_argument("--private", required=True, help="new private JWK file, mode 0600")
    keygen.add_argument("--jwks", required=True, help="new public JWKS file")
    keygen.set_defaults(run=_keygen)

    sign = commands.add_parser("sign", parents=[draft], help="sign a JWT")
    sign.add_argument("--key", required=True, help="private JWK file")
    sign.add_argument("--iss", required=True)
    sign.add_argument("--aud", required=True)
    sign.add_argument("--sub")
    sign.add_argument("--ttl", type=int, default=300, help="lifetime in seconds (default 300)")
    sign.add_argument("--claims", help="JSON file with more claims")
    sign.set_defaults(run=_sign)

    verify = commands.add_parser("verify", parents=[draft], help="verify a JWT")
    verify.add_argument("--jwks", required=True, help="public JWKS file of the issuer")
    verify.add_argument("--iss", required=True)
    verify.add_argument("--aud", required=True)
    verify.add_argument(
        "--policy", choices=[p.value for p in policy.Policy], default="require-hybrid"
    )
    verify.add_argument("--leeway", type=float, default=0, help="clock skew in seconds")
    verify.add_argument("token", nargs="?", default="-", help="the token, or - for stdin")
    verify.set_defaults(run=_verify)

    inspect = commands.add_parser("inspect", help="decode a token WITHOUT verifying it")
    inspect.add_argument("token", nargs="?", default="-", help="the token, or - for stdin")
    inspect.set_defaults(run=_inspect)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        status: int = args.run(args)
    except InvalidToken as error:
        print(f"rejected: {error}", file=sys.stderr)
        return 1
    except InvalidKey as error:
        print(f"error: {error}", file=sys.stderr)
        if error.reason == Reason.DRAFT_NOT_ENABLED:
            print(f"pass --enable-draft {composite.DRAFT}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"error: {error.strerror}: {error.filename}", file=sys.stderr)
        return 2
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return status


if __name__ == "__main__":
    sys.exit(main())
