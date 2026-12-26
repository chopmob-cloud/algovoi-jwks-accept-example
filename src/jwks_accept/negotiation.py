"""HTTP Accept negotiation for the JWKS transition signal.

Implements the media type in draft-campbell-accept-jwks-00 and, separately, the
candidate parameter form proposed in AlgoVoi's OAUTH-WG position. The parameter
name is illustrative and is not a registered media type parameter.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional, Sequence

JWKS_MEDIA = "application/jwks+json"
JWK_SET_MEDIA = "application/jwk-set+json"
PARAM_NAME = "processing"
PARAM_VALUE = "per-key"
MAX_ACCEPT_CHARS = 16_384
_QVALUE = re.compile(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\Z")


@dataclass(frozen=True)
class AcceptRange:
    """One parsed media range from an Accept header."""

    media_type: str
    params: tuple[tuple[str, str], ...]
    q: float

    def param(self, name: str) -> Optional[str]:
        lname = name.lower()
        for key, value in self.params:
            if key == lname:
                return value
        return None


@dataclass(frozen=True)
class Representation:
    """A selected JWKS response representation."""

    profile: Optional[str]
    content_type: str
    keys: tuple[dict, ...]
    vary_accept: bool = True


def _split_quoted(value: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quoted = False
    escaped = False
    for ch in value:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quoted:
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            quoted = not quoted
            buf.append(ch)
            continue
        if ch == sep and not quoted:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def _parse_q(raw: str) -> float:
    if not _QVALUE.fullmatch(raw.strip()):
        return 0.0
    return float(raw.strip())


def _looks_like_q(token: str) -> bool:
    name = token.strip().lower()
    if name == "q":
        return True
    return len(name) > 1 and name[0] == "q" and not name[1].isalnum()


def parse_accept(header: Optional[str]) -> list[AcceptRange]:
    """Parse an Accept header into media ranges.

    A missing, blank or oversized header yields an empty list. Invalid q values,
    quoted q values, repeated q parameters and bare q tokens are treated as q=0
    so they cannot activate a signal.
    """
    if not header or not header.strip() or len(header) > MAX_ACCEPT_CHARS:
        return []
    ranges: list[AcceptRange] = []
    for item in _split_quoted(header, ","):
        item = item.strip()
        if not item:
            continue
        pieces = _split_quoted(item, ";")
        media = pieces[0].strip().lower()
        if not media:
            continue
        params: list[tuple[str, str]] = []
        q = 1.0
        q_seen = False
        q_invalid = False
        for piece in pieces[1:]:
            piece = piece.strip()
            if not piece:
                continue
            if "=" not in piece:
                if _looks_like_q(piece):
                    q_seen = True
                    q_invalid = True
                    q = 0.0
                continue
            key, value = piece.split("=", 1)
            key = key.strip().lower()
            value = value.strip()
            if _looks_like_q(key):
                if q_seen or key != "q":
                    q_invalid = True
                q_seen = True
                if len(value) >= 2 and value[0] == value[-1] == '"':
                    q_invalid = True
                q = 0.0 if q_invalid else _parse_q(value)
                continue
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            params.append((key, value))
        ranges.append(AcceptRange(media_type=media, params=tuple(params), q=q))
    return ranges


def _has_draft_signal(ranges: Iterable[AcceptRange]) -> tuple[bool, float]:
    best = 0.0
    found = False
    for item in ranges:
        if item.media_type == JWKS_MEDIA and item.q > 0:
            found = True
            best = max(best, item.q)
    return found, best


def _has_parameter_signal(ranges: Iterable[AcceptRange]) -> tuple[bool, float]:
    best = 0.0
    found = False
    for item in ranges:
        if (
            item.media_type == JWK_SET_MEDIA
            and item.q > 0
            and (item.param(PARAM_NAME) or "").lower() == PARAM_VALUE
        ):
            found = True
            best = max(best, item.q)
    return found, best


def signal_profile(header: Optional[str]) -> Optional[str]:
    """Return ``draft``, ``parameter`` or ``None`` for an Accept header.

    Wildcards never signal resilience, and an explicit signal with q=0 is
    ignored. If both signal forms are present, the higher q wins; a tie prefers
    the draft media type.
    """
    ranges = parse_accept(header)
    draft, draft_q = _has_draft_signal(ranges)
    param, param_q = _has_parameter_signal(ranges)
    if draft and param:
        return "draft" if draft_q >= param_q else "parameter"
    if draft:
        return "draft"
    if param:
        return "parameter"
    return None


def select_representation(
    accept: Optional[str],
    classical_keys: Sequence[dict],
    modern_keys: Sequence[dict],
) -> Representation:
    """Choose the full or compatibility-conservative JWKS representation."""
    profile = signal_profile(accept)
    if profile == "draft":
        return Representation(
            profile=profile,
            content_type=JWKS_MEDIA,
            keys=tuple(classical_keys) + tuple(modern_keys),
            vary_accept=True,
        )
    if profile == "parameter":
        return Representation(
            profile=profile,
            content_type=f"{JWK_SET_MEDIA}; {PARAM_NAME}={PARAM_VALUE}",
            keys=tuple(classical_keys) + tuple(modern_keys),
            vary_accept=True,
        )
    return Representation(
        profile=None,
        content_type=JWK_SET_MEDIA,
        keys=tuple(classical_keys),
        vary_accept=True,
    )
