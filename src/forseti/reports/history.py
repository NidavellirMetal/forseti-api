"""Paged report history of one repository."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import date

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session

from forseti.auth.service import utc_now
from forseti.models import Deviation, GuardrailVersion, Report
from forseti.reports.cursor import ReportCursor, encode_report_cursor
from forseti.reports.findings import effective_findings
from forseti.reports.queries import ReportFields, find_repo


class ReportListItem(ReportFields):
    """Summary of one tag report in repository history."""

    deviation_count: int
    findings_count: int


def _load_version_tags(db: Session, reports: Sequence[Report]) -> dict[int, str]:
    """Batch-load GuardrailVersion tags referenced by a list of reports.

    Args:
        db: Active database session.
        reports: Report ORM rows.

    Returns:
        Mapping from version_id to tag string.
    """
    version_ids = {r.guardrails_version_id for r in reports if r.guardrails_version_id is not None}
    if not version_ids:
        return {}
    rows = db.scalars(select(GuardrailVersion).where(GuardrailVersion.id.in_(version_ids))).all()
    return {ver.id: ver.tag for ver in rows}


def _load_deviations(db: Session, reports: Sequence[Report]) -> dict[int, list[Deviation]]:
    """Batch-load the deviations of a list of reports.

    Args:
        db: Active database session.
        reports: Report ORM rows.

    Returns:
        Mapping from report_id to its deviations.
    """
    grouped: dict[int, list[Deviation]] = defaultdict(list)
    report_ids = [report.id for report in reports]
    for row in db.scalars(select(Deviation).where(Deviation.report_id.in_(report_ids))):
        grouped[row.report_id].append(row)
    return grouped


def _to_report_list_item(
    repo_full_name: str,
    report: Report,
    devs: Sequence[Deviation],
    version_tags: dict[int, str],
    today: date,
) -> ReportListItem:
    """Build a ReportListItem DTO from a report and its preloaded deviations.

    Args:
        repo_full_name: Repository full name.
        report: Report ORM row.
        devs: Deviations belonging to the report.
        version_tags: Preloaded GuardrailVersion id-to-tag map.
        today: Current UTC date.

    Returns:
        Populated ReportListItem DTO.
    """
    ver_id = report.guardrails_version_id
    return ReportListItem(
        id=report.id,
        repo_full_name=repo_full_name,
        tag=report.tag,
        sha=report.sha,
        ref=report.ref,
        workflow_ref=report.workflow_ref,
        run_id=report.run_id,
        run_attempt=report.run_attempt,
        guardrails_commit=report.guardrails_commit,
        guardrails_version_tag=version_tags.get(ver_id) if ver_id is not None else None,
        status=report.status,
        received_at=report.received_at.isoformat(),
        deviation_count=len(devs),
        findings_count=sum(len(effective_findings(d.findings, d.review, today)) for d in devs),
    )


def list_repo_reports(
    db: Session,
    full_name: str,
    *,
    cursor: ReportCursor | None = None,
    limit: int = 100,
) -> tuple[list[ReportListItem], str | None] | None:
    """List tag reports for a repository newest first.

    Args:
        db: Active database session.
        full_name: Repository full name (`owner/name`).
        cursor: Optional position of the last row already served.
        limit: Largest number of reports to return.

    Returns:
        Reports and the next cursor, or None when the repository does not exist.
    """
    repo = find_repo(db, full_name)
    if repo is None:
        return None
    stmt = select(Report).where(Report.repo_id == repo.id)
    if cursor is not None:
        stmt = stmt.where(
            tuple_(Report.received_at, Report.id) < tuple_(cursor.received_at, cursor.row_id)
        )
    rows = db.scalars(
        stmt.order_by(Report.received_at.desc(), Report.id.desc()).limit(limit + 1)
    ).all()
    reports = rows[:limit]
    version_tags = _load_version_tags(db, reports)
    devs_by_report = _load_deviations(db, reports)
    today = utc_now().date()
    items = [
        _to_report_list_item(
            repo.full_name, report, devs_by_report.get(report.id, []), version_tags, today
        )
        for report in reports
    ]
    if len(rows) <= limit:
        return items, None
    last = reports[-1]
    return items, encode_report_cursor(ReportCursor(last.received_at, last.id))
