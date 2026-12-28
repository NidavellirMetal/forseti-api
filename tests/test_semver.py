"""Version tags sort by the precedence rules of SemVer 2.0.0."""

from __future__ import annotations

from itertools import pairwise

import pytest

from forseti.semver import is_semver, semver_sort_key


def test_precedence_example_of_the_specification() -> None:
    """The ordered list of section 11, with some numbers that text order gets wrong."""
    ordered = [
        "not-a-version",
        "1.0.0-2",
        "1.0.0-10",
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0-rc-1.1",
        "1.0.0",
        "v1.2.0",
        "1.10.0",
    ]
    keys = [semver_sort_key(tag) for tag in ordered]
    assert all(lower < higher for lower, higher in pairwise(keys))


@pytest.mark.parametrize("tag", ["1.0.0", "v1.0.0", "1.0.0-rc.1", "1.0.0-x-y.2", "1.0.0+build.5"])
def test_valid_tags(tag: str) -> None:
    """A leading v, a hyphen in a prerelease, and build metadata are accepted."""
    assert is_semver(tag)


@pytest.mark.parametrize(
    "tag", ["", "1.0", "vv1.0.0", "../1.0.0", "1.0.0-", "1.0.0/..", "1.0.0\n", "1.0.0-a..b"]
)
def test_invalid_tags(tag: str) -> None:
    """Anything that could change the request path is refused."""
    assert not is_semver(tag)
