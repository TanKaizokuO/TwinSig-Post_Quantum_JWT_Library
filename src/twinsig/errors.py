"""Exceptions. Every message is a fixed string, so no error can carry key material or input."""

from enum import StrEnum


class Reason(StrEnum):
    """Why a key or a token was rejected."""

    # tokens
    TOO_LARGE = "too_large"
    MALFORMED = "malformed"
    BAD_ENCODING = "bad_encoding"
    BAD_JSON = "bad_json"
    ALG_NOT_ALLOWED = "alg_not_allowed"
    ALG_MISMATCH = "alg_mismatch"
    UNSUPPORTED_HEADER = "unsupported_header"
    BAD_SIGNATURE = "bad_signature"
    MISSING_KID = "missing_kid"
    UNKNOWN_KID = "unknown_kid"
    # claims
    MISSING_CLAIM = "missing_claim"
    BAD_CLAIM = "bad_claim"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    WRONG_ISSUER = "wrong_issuer"
    WRONG_AUDIENCE = "wrong_audience"
    # keys
    BAD_KEY_TYPE = "bad_key_type"
    UNSUPPORTED_ALG = "unsupported_alg"
    DRAFT_NOT_ENABLED = "draft_not_enabled"
    MISSING_MEMBER = "missing_member"
    BAD_KEY = "bad_key"
    PRIVATE_IN_PUBLIC = "private_in_public"
    KEY_MISMATCH = "key_mismatch"
    KEY_USE = "key_use"
    DUPLICATE_KID = "duplicate_kid"


class TwinSigError(Exception):
    def __init__(self, reason: Reason, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason


class InvalidKey(TwinSigError):
    """A key could not be imported or used."""


class InvalidToken(TwinSigError):
    """A token was rejected. This is the only exception that verification raises."""
