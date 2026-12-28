"""Semantic version precedence for guardrails release tags."""

from __future__ import annotations

import re

type SemverKey = tuple[int, int, int, int, int, tuple[tuple[int, int, str], ...], str]

_NUMBER = r"([0-9]{1,18})"
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_SEMVER_RE = re.compile(
    rf"v?{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?"
)


def is_semver(tag: str) -> bool:
    """Report whether a tag is a semantic version, with or without a leading `v`.

    Args:
        tag: Version tag.

    Returns:
        True when the whole tag matches.
    """
    return _SEMVER_RE.fullmatch(tag) is not None


def _identifier_key(identifier: str) -> tuple[int, int, str]:
    """Order one prerelease identifier: numbers by value, and below any text.

    Args:
        identifier: Text between two dots.

    Returns:
        Sortable tuple.
    """
    if identifier.isdecimal() and len(identifier) <= 18:
        return (0, int(identifier), "")
    return (1, 0, identifier)


def semver_sort_key(tag: str) -> SemverKey:
    """Build an ordering key that follows the precedence rules of SemVer 2.0.0.

    Args:
        tag: Version tag (e.g. `1.21.0`, `v2.0.0-rc.1`).

    Returns:
        Sortable tuple. A tag that is no version sorts below every version, and the
        tag text settles a tie.
    """
    match = _SEMVER_RE.fullmatch(tag.strip())
    if match is None:
        return (0, 0, 0, 0, 0, (), tag)
    prerelease = match.group(4)
    identifiers = tuple(_identifier_key(part) for part in (prerelease or "").split(".") if part)
    is_final = 1 if prerelease is None else 0
    major, minor, patch = (int(match.group(index)) for index in (1, 2, 3))
    return (1, major, minor, patch, is_final, identifiers, tag)
