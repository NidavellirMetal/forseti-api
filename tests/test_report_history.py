"""Unpinned reports, reused repository names, and pages of the report history."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from forseti.db import make_session_factory
from forseti.guardrails.importer import import_index_bytes
from forseti.reports.ingest import IngestOutcome, ingest_report
from forseti.reports.queries import get_report_detail, list_repos, query_current_deviations
from tests.conftest import seed_admin_and_login
from tests.support import json_of, make_claims, make_client, make_deviation, make_payload

_NOW = datetime(2026, 12, 27, tzinfo=UTC)
_REVIEW = date(2027, 12, 1)


def _ingest(
    engine: Engine,
    *,
    commit: str | None = "1" * 40,
    at: datetime = _NOW,
    entry: dict[str, object] | None = None,
    **claims: str,
) -> IngestOutcome:
    """Store one report.

    Args:
        engine: Clean test engine.
        commit: Reported guardrails commit, or None for a repository that pins none.
        at: Time of the report.
        entry: Deviation, or None for the default one.
        **claims: Claim overrides.

    Returns:
        Ingest outcome.
    """
    payload = make_payload([entry or make_deviation("PY-TEST-002", _REVIEW)])
    payload["guardrails"] = {"commit": commit, "path": "docs/guardrails"}
    with make_session_factory(engine)() as db:
        return ingest_report(
            db, claims=make_claims(**claims), payload=payload, raw_body=b"", now=at
        )


def test_unpinned_report_uses_the_latest_version(
    clean_db: Engine, synthetic_index_bytes: bytes
) -> None:
    """A report without a commit is judged at once, and earlier ones at the first import."""
    early = _ingest(clean_db, commit=None, tag="v1.0.0")
    assert (early.http_status, early.status) == (202, "pending_version")
    with make_session_factory(clean_db)() as db:
        assert import_index_bytes(db, synthetic_index_bytes).resolved_reports == 1
    unknown = make_deviation("SYN-DEP-001", _REVIEW)
    late = _ingest(clean_db, commit=None, tag="v1.1.0", entry=unknown)
    assert (late.http_status, late.status) == (201, "accepted")
    assert late.findings_summary == {"deprecated_id": 1}
    with make_session_factory(clean_db)() as db:
        for outcome in (early, late):
            detail = get_report_detail(db, outcome.report_id)
            assert detail is not None
            assert detail.guardrails_commit is None
            assert detail.guardrails_version_tag == "0.0.0-synthetic"


def test_unpinned_report_ignores_an_older_import(
    clean_db: Engine, synthetic_index_bytes: bytes
) -> None:
    """A pinned report of an unknown commit still waits for its own version."""
    with make_session_factory(clean_db)() as db:
        import_index_bytes(db, synthetic_index_bytes)
    assert _ingest(clean_db, commit="9" * 40).status == "pending_version"


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"key": "branch_coverage"}, {"threshold_mismatch": 1}),
        ({"key": "branch_coverage", "org_default": 95}, {}),
        ({"key": "some_tool"}, {}),
        ({}, {}),
    ],
)
def test_missing_org_default_is_a_mismatch(
    clean_db: Engine,
    synthetic_index_bytes: bytes,
    fields: dict[str, object],
    expected: dict[str, int],
) -> None:
    """A key with a catalog default must state that default."""
    with make_session_factory(clean_db)() as db:
        import_index_bytes(db, synthetic_index_bytes)
    entry = make_deviation("PY-TEST-002", _REVIEW, **fields)
    assert _ingest(clean_db, entry=entry).findings_summary == expected


def test_reused_name_is_listed_once(clean_db: Engine) -> None:
    """A repository that took over a name replaces the old one everywhere."""
    old = _ingest(clean_db, repository="pirlruc/app", repository_id="1")
    new = _ingest(
        clean_db, repository="pirlruc/app", repository_id="2", at=_NOW + timedelta(days=1)
    )
    _ingest(clean_db, repository="pirlruc/other", repository_id="3")
    with make_session_factory(clean_db)() as db:
        repos, following = list_repos(db)
        assert [repo.full_name for repo in repos] == ["pirlruc/app", "pirlruc/other"]
        assert repos[0].latest_report_id == new.report_id and following is None
        reports = {item.report_id for item in query_current_deviations(db).items}
    assert new.report_id in reports and old.report_id not in reports


@pytest.fixture(name="reader")
def _reader(clean_db: Engine, web_root: Path) -> TestClient:
    """Return a signed-in client of an app with five reports in one repository.

    Args:
        clean_db: Clean test engine.
        web_root: Temporary SPA directory.

    Returns:
        Signed-in TestClient.
    """
    for number in range(5):
        # Two reports share a time, so the ID has to break the tie.
        at = _NOW + timedelta(minutes=number // 2)
        _ingest(clean_db, at=at, tag=f"v1.0.{number}")
    for number in range(2):
        _ingest(clean_db, repository=f"pirlruc/r{number}", repository_id=str(number))
    client = make_client(clean_db, web_root)
    seed_admin_and_login(client, clean_db)
    return client


@pytest.mark.parametrize(
    ("path", "field", "expected"),
    [
        ("/api/v1/repos/pirlruc/sample/reports", "tag", [f"v1.0.{n}" for n in (4, 3, 2, 1, 0)]),
        ("/api/v1/repos", "full_name", ["pirlruc/r0", "pirlruc/r1", "pirlruc/sample"]),
    ],
)
def test_lists_can_be_read_in_pages(
    reader: TestClient, path: str, field: str, expected: list[str]
) -> None:
    """Following the header returns every row once, and the default returns all of them."""
    everything = reader.get(path)
    assert [row[field] for row in json_of(everything)] == expected
    assert "x-next-cursor" not in everything.headers

    seen: list[str] = []
    query: dict[str, str] = {"limit": "2"}
    for _ in range(3):
        page = reader.get(path, params=query)
        seen += [str(row[field]) for row in json_of(page)]
        if "x-next-cursor" not in page.headers:
            break
        query["cursor"] = page.headers["x-next-cursor"]
    assert seen == expected


@pytest.mark.parametrize("path", ["/api/v1/repos", "/api/v1/repos/pirlruc/sample/reports"])
@pytest.mark.parametrize("cursor", ["%%%", "e30=", "eyJ0IjoiMjAyNi0xMi0yNyIsImlkIjoxfQ=="])
def test_broken_page_cursor(reader: TestClient, path: str, cursor: str) -> None:
    """A cursor that was not issued for the list is refused."""
    answer = reader.get(path, params={"cursor": cursor})
    assert (answer.status_code, str(json_of(answer)["code"])) == (422, "invalid_cursor")
    assert json_of(reader.get(path, params={"limit": "0"}))["code"] == "invalid_request"
