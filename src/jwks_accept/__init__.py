"""Accept-based JWKS transition negotiation and resilient per-key processing example."""

from .negotiation import (
    JWKS_MEDIA,
    JWK_SET_MEDIA,
    PARAM_NAME,
    PARAM_VALUE,
    AcceptRange,
    Representation,
    parse_accept,
    select_representation,
    signal_profile,
)
from .processing import (
    AmbiguousKid,
    InvalidJWKSet,
    NoEligibleKey,
    ProcessedJWKS,
    SkippedKey,
    VerifyResult,
    process_jwks,
    select_key,
    verify_with_jwks,
)

__all__ = [
    "JWKS_MEDIA",
    "JWK_SET_MEDIA",
    "PARAM_NAME",
    "PARAM_VALUE",
    "AcceptRange",
    "Representation",
    "parse_accept",
    "select_representation",
    "signal_profile",
    "AmbiguousKid",
    "InvalidJWKSet",
    "NoEligibleKey",
    "ProcessedJWKS",
    "SkippedKey",
    "VerifyResult",
    "process_jwks",
    "select_key",
    "verify_with_jwks",
]
