"""Search reads the rationale, pages stay in one version, and links point at the source."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from forseti.db import make_session_factory
from forseti.guardrails.importer import import_index_bytes
from forseti.guardrails.search import SearchCursor, encode_search_cursor
from forseti.guardrails.source_links import source_url
from tests.conftest import seed_admin_and_login
from tests.support import edited_index, json_of, make_client

_SHA = "1" * 40


@pytest.fixture(name="reader")
def _reader(clean_db: Engine, web_root: Path, synthetic_index_bytes: bytes) -> TestClient:
    """Return a signed-in client of an app with the synthetic catalog.

    Args:
        clean_db: Clean test engine.
        web_root: Temporary SPA directory.
        synthetic_index_bytes: Index fixture.

    Returns:
        Signed-in TestClient.
    """
    with make_session_factory(clean_db)() as db:
        import_index_bytes(db, synthetic_index_bytes)
    client = make_client(clean_db, web_root)
    seed_admin_and_login(client, clean_db)
    return client


def test_search_finds_words_of_the_rationale(reader: TestClient) -> None:
    """A word that only the rationale contains finds its guardrail."""
    found = json_of(reader.get("/api/v1/guardrails", params={"q": "fixture rationale"}))
    assert [item["gid"] for item in found["items"]] == ["PY-TEST-002"]


def test_cursor_belongs_to_one_version(
    clean_db: Engine, reader: TestClient, synthetic_index_bytes: bytes
) -> None:
    """A page started before an import cannot continue in the new version."""
    first = json_of(reader.get("/api/v1/guardrails", params={"limit": 2}))
    following = {"limit": "2", "cursor": str(first["next_cursor"])}
    second = json_of(reader.get("/api/v1/guardrails", params=following))
    seen = [item["gid"] for page in (first, second) for item in page["items"]]
    assert len(set(seen)) == 4 and second["next_cursor"].value is None

    newer = edited_index(synthetic_index_bytes, guardrails_version="0.1.0", commit="2" * 40)
    with make_session_factory(clean_db)() as db:
        import_index_bytes(db, json.dumps(newer).encode())
    stale = reader.get("/api/v1/guardrails", params=following)
    assert (stale.status_code, str(json_of(stale)["code"])) == (422, "invalid_cursor")
    pinned = reader.get("/api/v1/guardrails", params={**following, "version": "0.0.0-synthetic"})
    assert json_of(pinned)["items"] == second["items"]


def test_cursor_without_a_version_is_refused(reader: TestClient) -> None:
    """An unknown version answers the cursor with an error, not with an empty page."""
    cursor = encode_search_cursor(SearchCursor(0.0, "PY-TEST-002", 1))
    query = {"cursor": cursor, "version": "9.9.9"}
    assert json_of(reader.get("/api/v1/guardrails", params=query))["code"] == "invalid_cursor"


def test_language_facet_counts(reader: TestClient) -> None:
    """Languages are counted, and the language filter does not hide the others."""
    facets = json_of(reader.get("/api/v1/guardrails/facets", params={"language": "ci"}))
    assert facets["languages"] == [
        {"value": "ci", "count": 1},
        {"value": "docker", "count": 1},
        {"value": "python", "count": 2},
    ]
    assert facets["packs"] == [{"value": "ci", "count": 1}]


def test_source_links_follow_the_setting(
    clean_db: Engine, reader: TestClient, web_root: Path
) -> None:
    """The API builds the link of each version, or none without a repository."""
    url = f"https://github.com/pirlruc/guardrails/blob/{_SHA}/python/guardrails.md#L12"
    detail = json_of(reader.get("/api/v1/guardrails/PY-TEST-002"))
    assert detail["guardrail"]["source_url"] == detail["history"][0]["source_url"] == url
    listed = json_of(reader.get("/api/v1/guardrails", params={"q": "PY-TEST-002"}))
    assert listed["items"][0]["source_url"] == url

    unlinked = make_client(clean_db, web_root, guardrails_repo="")
    unlinked.cookies = reader.cookies
    detail = json_of(unlinked.get("/api/v1/guardrails/PY-TEST-002"))
    assert detail["guardrail"]["source_url"].value is None


@pytest.mark.parametrize(
    ("repo", "path", "expected"),
    [
        ("o/r", "a b/c#d.md", f"https://github.com/o/r/blob/{_SHA}/a%20b/c%23d.md#L3"),
        ("o/r", "../secret.md", None),
        ("o/r", "/abs.md", None),
        ("o/r", "", None),
        ("", "a.md", None),
        ("javascript:alert(1)", "a.md", None),
    ],
)
def test_source_url_quoting(repo: str, path: str, expected: str | None) -> None:
    """Each segment is quoted, and a path that could leave the repository has no link."""
    assert source_url(repo, _SHA, path, 3) == expected
