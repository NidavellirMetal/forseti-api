"""Public routes and release requests are decided from the input alone."""

from __future__ import annotations

from pathlib import Path

import httpx2
import pytest

from forseti.guardrails.fetcher import download_release_index
from forseti.guardrails.importer import ImportErrorDetail
from forseti.settings import Settings
from tests.conftest import build_test_settings


def test_public_routes_are_parsed() -> None:
    """Methods are upper case, a path may contain a colon, and a bare path has a default."""
    value = " post : /api/v1/reports/ ,, /api/v1/healthz, GET:/a:b , /api/v1/reports"
    assert Settings(public_paths=value).public_route_set() == {
        ("POST", "/api/v1/reports"),
        ("GET", "/api/v1/healthz"),
        ("GET", "/a:b"),
    }


@pytest.mark.parametrize(
    ("tag", "asked"), [("1.2.3", ["1.2.3", "v1.2.3"]), ("v1.2.3", ["v1.2.3", "1.2.3"])]
)
def test_both_spellings_of_a_tag_are_asked(tmp_path: Path, tag: str, asked: list[str]) -> None:
    """The requested spelling goes first."""
    seen: list[str] = []

    def _missing(request: httpx2.Request) -> httpx2.Response:
        seen.append(request.url.path.rsplit("/", 1)[-1])
        return httpx2.Response(404)

    settings = build_test_settings(tmp_path, guardrails_token="read-token")
    with pytest.raises(ImportErrorDetail, match="not found") as caught:
        download_release_index(tag, settings, httpx2.MockTransport(_missing))
    assert (caught.value.code, seen) == ("upstream_error", asked)


@pytest.mark.parametrize(
    ("tag", "repo", "token", "code"),
    [
        ("latest", "o/r", "t", "invalid_tag"),
        ("1.0.0", "o/r/../x", "t", "upstream_error"),
        ("1.0.0", "o/r", " ", "token_not_configured"),
    ],
)
def test_bad_input_sends_no_request(
    tmp_path: Path, tag: str, repo: str, token: str, code: str
) -> None:
    """A wrong tag, repository, or token is refused before the first request."""
    seen: list[httpx2.Request] = []

    def _record(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(404)

    settings = build_test_settings(tmp_path, guardrails_token=token, guardrails_repo=repo)
    with pytest.raises(ImportErrorDetail) as caught:
        download_release_index(tag, settings, httpx2.MockTransport(_record))
    assert (caught.value.code, seen) == (code, [])
