"""A public entry point reaches report ingest and the health check, and nothing else."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from forseti.jsonutil import loads_object
from forseti.settings import normalize_host
from tests.support import make_client

_PUBLIC_HOST = "ingest.example.net"
_ENTRIES = (
    {"cf-ray": "1", "cf-connecting-ip": "203.0.113.9"},
    {"host": _PUBLIC_HOST},
    {"host": "INGEST.example.net.:443"},
)


def _documented_operations() -> Iterator[tuple[str, str]]:
    """Read every operation of the committed OpenAPI document.

    Yields:
        `(method, path)` with path parameters filled in.

    Raises:
        TypeError: When the document has an unexpected shape.
    """
    document = loads_object(Path("openapi.json").read_text("utf-8"))
    paths = document.get("paths") if isinstance(document, dict) else None
    if not isinstance(paths, dict):
        raise TypeError("openapi.json has no paths")
    for path, item in paths.items():
        for method in item:
            yield method.upper(), str(path).replace("{", "").replace("}", "")


@pytest.fixture(name="public_client")
def _public_client(clean_db: Engine, web_root: Path) -> TestClient:
    """Return a client of an app that serves one public host name.

    Args:
        clean_db: Clean test engine.
        web_root: Temporary SPA directory.

    Returns:
        Configured TestClient.
    """
    return make_client(clean_db, web_root, public_hosts=f"{_PUBLIC_HOST}, ")


@pytest.mark.parametrize("entry", _ENTRIES)
def test_only_the_allowlist_is_reachable(public_client: TestClient, entry: dict[str, str]) -> None:
    """Every documented operation outside the allowlist answers 404, and so does the SPA."""
    reachable = {
        (method, path)
        for method, path in _documented_operations()
        if public_client.request(method, path, headers=entry).status_code != 404
    }
    assert reachable == {("POST", "/api/v1/reports"), ("GET", "/api/v1/healthz")}
    for path in ("/", "/index.html", "/app.js", "/api/v1/reports/", "//api/v1/readyz"):
        assert public_client.get(path, headers=entry).status_code == 404


def test_private_host_is_not_limited(public_client: TestClient) -> None:
    """A LAN name reaches the SPA, and a forwarded host header changes nothing."""
    lan = {"host": "forseti.int.example.net", "x-forwarded-host": _PUBLIC_HOST}
    assert public_client.get("/", headers=lan).status_code == 200
    assert public_client.get("/api/v1/readyz", headers=lan).status_code == 200


def test_health_check_answers_head(public_client: TestClient) -> None:
    """Monitors can use HEAD, on the LAN and from outside."""
    for headers in ({}, {"cf-ray": "1"}):
        response = public_client.head("/api/v1/healthz", headers=headers)
        assert (response.status_code, response.content) == (200, b"")
    assert public_client.head("/api/v1/reports", headers={"cf-ray": "1"}).status_code == 404


@pytest.mark.parametrize("secure", [True, False])
def test_hsts_follows_the_cookie_setting(clean_db: Engine, web_root: Path, secure: bool) -> None:
    """The header is sent with HTTPS-only cookies, and on refusals of the gate too."""
    client = make_client(clean_db, web_root, cookie_secure=secure)
    expected = "max-age=31536000" if secure else None
    for headers in ({}, {"cf-ray": "1"}):
        answer = client.get("/api/v1/guardrails", headers=headers)
        assert answer.headers.get("strict-transport-security") == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("A.example:8443", "a.example"), ("[::1]:80", "[::1]"), ("[::1]", "[::1]"), ("", "")],
)
def test_host_normalization(raw: str, expected: str) -> None:
    """Ports, case, and a trailing dot do not matter."""
    assert normalize_host(raw) == expected
