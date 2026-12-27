"""Resilient per-key JWK Set processing and the processing/verification boundary.

This example performs structural public-key checks only and does not assert or
enforce an algorithm policy. Cryptographic signature verification and algorithm,
key-use and assurance policy enforcement remain the caller's responsibility,
including when the optional ``alg`` restriction is not supplied.
"""
from __future__ import annotations

import base64
import json
import unicodedata
from dataclasses import dataclass
from typing import Any, Callable, Optional, Sequence

MAX_PAYLOAD_BYTES = 1_048_576
MAX_KID_LENGTH = 256
PRIVATE_MEMBERS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
BAD_KID_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})


class JWKSetError(Exception):
    """Base error with a stable machine-readable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        super().__init__(message or code)


class InvalidJWKSet(JWKSetError):
    """The response cannot be treated as a JWK Set at all."""


class VerificationError(JWKSetError):
    """Verification could not succeed after JWKS processing."""


class NoEligibleKey(VerificationError):
    """No usable key matches the requested selection."""


class AmbiguousKid(VerificationError):
    """More than one usable key carries the requested kid."""


@dataclass(frozen=True)
class SkippedKey:
    index: int
    kid: Optional[str]
    reason: str


@dataclass(frozen=True)
class ProcessedJWKS:
    keys: tuple[dict, ...]
    skipped: tuple[SkippedKey, ...]

    @property
    def usable_kids(self) -> tuple[str, ...]:
        return tuple(key["kid"] for key in self.keys)

    @property
    def skipped_reasons(self) -> tuple[tuple[Optional[str], str], ...]:
        return tuple((item.kid, item.reason) for item in self.skipped)


@dataclass(frozen=True)
class VerifyResult:
    verified: bool
    kid: str
    skipped: int


Verifier = Callable[[dict, bytes, bytes], bool]


def _decode_b64url(value: Any) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("not a non-empty string")
    if "=" in value or "+" in value or "/" in value or any(ch.isspace() for ch in value):
        raise ValueError("not unpadded base64url")
    if len(value) % 4 == 1:
        raise ValueError("invalid base64url length")
    padded = value + "=" * (-len(value) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValueError("non-canonical base64url")
    return raw


def _no_duplicate_members(pairs: list[tuple[str, Any]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise InvalidJWKSet("duplicate_member", f"duplicate member {key!r}")
        out[key] = value
    return out


def _reject_json_constant(value: str) -> Any:
    raise InvalidJWKSet("invalid_json", f"non-standard JSON constant {value!r}")


def _evaluate_key(jwk: Any) -> tuple[Optional[dict], Optional[str]]:
    if not isinstance(jwk, dict):
        return None, "not_object"
    kid = jwk.get("kid")
    if not isinstance(kid, str) or not kid:
        return None, "missing_kid"
    if len(kid) > MAX_KID_LENGTH or any(unicodedata.category(ch) in BAD_KID_CATEGORIES for ch in kid):
        return None, "invalid_kid"
    kty = jwk.get("kty")
    if not isinstance(kty, str) or not kty:
        return None, "missing_kty"
    if PRIVATE_MEMBERS.intersection(jwk):
        return None, "private_material"
    if kty not in ("OKP", "EC"):
        return None, "unsupported_kty"
    use = jwk.get("use")
    if use is not None and use != "sig":
        return None, "unsupported_use"
    key_ops = jwk.get("key_ops")
    if key_ops is not None:
        if not isinstance(key_ops, list) or not all(isinstance(op, str) for op in key_ops) or "verify" not in key_ops:
            return None, "unsupported_key_ops"
    alg = jwk.get("alg")
    if alg is not None and not isinstance(alg, str):
        return None, "invalid_alg"

    if kty == "OKP":
        if alg is not None and alg != "EdDSA":
            return None, "unsupported_alg"
        crv = jwk.get("crv")
        if crv is None:
            return None, "missing_member"
        if crv != "Ed25519":
            return None, "unsupported_crv"
        if "x" not in jwk:
            return None, "missing_member"
        try:
            x = _decode_b64url(jwk.get("x"))
        except (ValueError, TypeError):
            return None, "invalid_base64url"
        if len(x) != 32:
            return None, "invalid_key_length"
        return jwk, None

    # EC
    if alg is not None and alg != "ES256":
        return None, "unsupported_alg"
    crv = jwk.get("crv")
    if crv is None:
        return None, "missing_member"
    if crv != "P-256":
        return None, "unsupported_crv"
    if "x" not in jwk or "y" not in jwk:
        return None, "missing_member"
    try:
        x = _decode_b64url(jwk.get("x"))
        y = _decode_b64url(jwk.get("y"))
    except (ValueError, TypeError):
        return None, "invalid_base64url"
    if len(x) != 32 or len(y) != 32:
        return None, "invalid_key_length"
    if x == bytes(32) and y == bytes(32):
        return None, "invalid_key_value"
    return jwk, None


def process_jwks(payload: bytes | str | dict) -> ProcessedJWKS:
    """Validate the set envelope and evaluate each JWK independently."""
    if isinstance(payload, (bytes, bytearray)):
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise InvalidJWKSet("payload_too_large", "JWK Set payload exceeds size limit")
        try:
            payload = bytes(payload).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidJWKSet("invalid_utf8", str(exc)) from exc
    if isinstance(payload, str):
        if len(payload) > MAX_PAYLOAD_BYTES:
            raise InvalidJWKSet("payload_too_large", "JWK Set payload exceeds size limit")
        try:
            encoded_size = len(payload.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise InvalidJWKSet("invalid_utf8", str(exc)) from exc
        if encoded_size > MAX_PAYLOAD_BYTES:
            raise InvalidJWKSet("payload_too_large", "JWK Set payload exceeds size limit")
        try:
            document = json.loads(
                payload,
                object_pairs_hook=_no_duplicate_members,
                parse_constant=_reject_json_constant,
            )
        except InvalidJWKSet:
            raise
        except RecursionError as exc:
            raise InvalidJWKSet("invalid_json", "JSON nesting is too deep") from exc
        except json.JSONDecodeError as exc:
            raise InvalidJWKSet("invalid_json", str(exc)) from exc
    elif isinstance(payload, dict):
        document = payload
    else:
        raise InvalidJWKSet("invalid_root", "payload must be JSON bytes, text or object")

    if not isinstance(document, dict):
        raise InvalidJWKSet("invalid_root", "root value is not an object")
    if "keys" not in document:
        raise InvalidJWKSet("missing_keys", "keys member is absent")
    keys = document["keys"]
    if not isinstance(keys, list):
        raise InvalidJWKSet("invalid_keys", "keys member is not an array")

    usable: list[dict] = []
    skipped: list[SkippedKey] = []
    for index, jwk in enumerate(keys):
        key, reason = _evaluate_key(jwk)
        if key is not None:
            usable.append(key)
        else:
            kid = jwk.get("kid") if isinstance(jwk, dict) and isinstance(jwk.get("kid"), str) else None
            skipped.append(SkippedKey(index=index, kid=kid, reason=reason or "invalid_key"))
    return ProcessedJWKS(keys=tuple(usable), skipped=tuple(skipped))


def select_key(
    processed: ProcessedJWKS,
    kid: str,
    *,
    alg: Optional[str] = None,
) -> dict:
    """Select exactly one usable key; zero or multiple matches are failures.

    ``alg`` is an optional exact filter on a usable key's ``alg`` member. It is
    not a substitute for the caller's algorithm policy; when omitted, no
    algorithm filter is applied.
    """
    candidates = []
    for key in processed.keys:
        if key.get("kid") != kid:
            continue
        if alg is not None and key.get("alg") != alg:
            continue
        candidates.append(key)
    if not candidates:
        raise NoEligibleKey("no_eligible_key", f"no eligible key for kid {kid!r}")
    if len(candidates) > 1:
        raise AmbiguousKid("ambiguous_kid", f"multiple usable keys for kid {kid!r}")
    return candidates[0]


def verify_with_jwks(
    jwks_payload: bytes | str | dict,
    kid: str,
    verifier: Verifier,
    *,
    message: bytes = b"",
    signature: bytes = b"",
    alg: Optional[str] = None,
) -> VerifyResult:
    """Process the set, select a key, then call the supplied verifier.

    A successfully processed set with no eligible key raises NoEligibleKey and
    never reports successful verification. The optional ``alg`` argument filters
    keys by their advertised ``alg`` member before the verifier runs.

    The caller remains responsible for enforcing its algorithm, key-use and
    assurance policy. When ``alg`` is omitted, or the selected key does not
    carry an ``alg`` member, the verifier must enforce the permitted algorithm
    itself; successful JWKS processing does not establish that an algorithm is
    acceptable. The Accept signal never selects or overrides that policy.
    """
    processed = process_jwks(jwks_payload)
    key = select_key(processed, kid, alg=alg)
    ok = bool(verifier(key, message, signature))
    return VerifyResult(verified=ok, kid=key["kid"], skipped=len(processed.skipped))


def make_jwks_object(keys: Sequence[dict]) -> dict:
    return {"keys": list(keys)}
