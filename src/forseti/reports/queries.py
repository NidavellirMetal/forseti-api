"""Read queries for repositories, report history, report details, diffs, and deviations."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta

from pydantic import BaseModel, ConfigDict
from sqlalchemy import ColumnElement, func, literal, select
from sqlalchemy.orm import Session

from forseti.models import (
    CurrentDeviationView,
    CurrentRepoView,
    Deviation,
    GuardrailVersion,
    Repo,
    Report,
)
from forseti.reports.cursor import (
    DeviationCursor,
    DeviationSort,
    after_cursor,
    encode_deviation_cursor,
    encode_name_cursor,
    order_columns,
)
from forseti.reports.diff import (
    DeviationFields,
    DeviationSummary,
    ReportDiffResponse,
    compute_diff,
    deviation_fields_from_row,
    to_summary,
)
from forseti.reports.findings import DUE_SOON_DAYS, effective_findings


class RepoSummary(BaseModel):
    """Repository overview with latest tag, deviation count, and findings count."""

    id: int
    github_repository_id: str
    full_name: str
    first_seen: str
    last_report_at: str | None
    latest_report_id: int | None
    latest_tag: str | None
    latest_status: str | None
    deviation_count: int
    findings_count: int


class ReportFields(BaseModel):
    """Metadata shared by the report list and the report detail."""

    id: int
    repo_full_name: str
    tag: str
    sha: str
    ref: str
    workflow_ref: str
    run_id: str
    run_attempt: str
    guardrails_commit: str | None
    guardrails_version_tag: str | None = None
    status: str
    received_at: str


class ReportDetail(ReportFields):
    """Full tag report metadata with all deviations and findings."""

    deviations: list[DeviationSummary]


class CurrentDeviationItem(DeviationFields):
    """Single row returned by GET /api/v1/deviations."""

    id: int
    report_id: int
    repo_full_name: str
    report_tag: str
    report_received_at: str
    report_status: str


class DeviationsPage(BaseModel):
    """Cursor-paginated list of current deviations."""

    total: int = 0
    items: list[CurrentDeviationItem]
    next_cursor: str | None


def _utc_today() -> date:
    """Return the current UTC calendar date.

    Returns:
        Current UTC date.
    """
    return datetime.now(UTC).date()


def _build_repo_summary(
    repo: Repo,
    latest: Report | None,
    devs: Sequence[Deviation],
    today: date,
) -> RepoSummary:
    """Build RepoSummary from preloaded latest report and deviations.

    Args:
        repo: Persisted Repo row.
        latest: Latest Report row for the repository, if any.
        devs: Deviations belonging to the latest report.
        today: Current UTC date.

    Returns:
        Populated RepoSummary DTO.
    """
    finding_count = sum(len(effective_findings(d.findings, d.review, today)) for d in devs)
    return RepoSummary(
        id=repo.id,
        github_repository_id=repo.github_repository_id,
        full_name=repo.full_name,
        first_seen=repo.first_seen.isoformat(),
        last_report_at=repo.last_report_at.isoformat() if repo.last_report_at else None,
        latest_report_id=latest.id if latest is not None else None,
        latest_tag=latest.tag if latest is not None else None,
        latest_status=latest.status if latest is not None else None,
        deviation_count=len(devs),
        findings_count=finding_count,
    )


def _latest_reports(
    db: Session, repos: Sequence[Repo]
) -> dict[int, tuple[Report, list[Deviation]]]:
    """Load the newest report of each repository with its deviations.

    Args:
        db: Active database session.
        repos: Repositories to look up.

    Returns:
        Report and deviations by repository ID. A repository without a report is missing.
    """
    reports = db.scalars(
        select(Report)
        .prefix_with("DISTINCT ON (reports.repo_id)")
        .where(Report.repo_id.in_([repo.id for repo in repos]))
        .order_by(Report.repo_id.asc(), Report.received_at.desc(), Report.id.desc())
    ).all()
    found: dict[int, tuple[Report, list[Deviation]]] = {r.id: (r, []) for r in reports}
    for dev in db.scalars(select(Deviation).where(Deviation.report_id.in_(found))):
        found[dev.report_id][1].append(dev)
    return {report.repo_id: (report, devs) for report, devs in found.values()}


def list_repos(
    db: Session, *, after_name: str | None = None, limit: int = 500
) -> tuple[list[RepoSummary], str | None]:
    """List tracked repositories ordered by full_name, one row per name.

    Args:
        db: Active database session.
        after_name: Name of the last repository already served.
        limit: Largest number of repositories to return.

    Returns:
        Repository summaries and the next cursor.
    """
    names = select(CurrentRepoView.id)
    if after_name is not None:
        names = names.where(CurrentRepoView.full_name > after_name)
    names = names.order_by(CurrentRepoView.full_name.asc()).limit(limit + 1)
    rows = db.scalars(select(Repo).where(Repo.id.in_(names)).order_by(Repo.full_name.asc())).all()
    repos = rows[:limit]
    latest = _latest_reports(db, repos)
    today = _utc_today()
    items: list[RepoSummary] = []
    for repo in repos:
        report, devs = latest.get(repo.id, (None, []))
        items.append(_build_repo_summary(repo, report, devs, today))
    has_more = len(rows) > limit
    return items, encode_name_cursor(repos[-1].full_name) if has_more else None


def find_repo(db: Session, full_name: str) -> Repo | None:
    """Resolve a repository name, preferring the one that reported last.

    A name can belong to several rows after a rename or delete, because rows are
    keyed by the GitHub repository ID.

    Args:
        db: Active database session.
        full_name: Repository full name (`owner/name`).

    Returns:
        Matching Repo row or None.
    """
    return db.scalar(
        select(Repo)
        .where(Repo.full_name == full_name)
        .order_by(Repo.last_report_at.desc().nulls_last(), Repo.id.desc())
        .limit(1)
    )


def get_repo_by_name(db: Session, full_name: str) -> RepoSummary | None:
    """Fetch a single repository summary by owner/name.

    Args:
        db: Active database session.
        full_name: Repository full name (`owner/name`).

    Returns:
        RepoSummary when found, otherwise None.
    """
    repo = find_repo(db, full_name)
    if repo is None:
        return None
    latest = db.scalar(
        select(Report)
        .where(Report.repo_id == repo.id)
        .order_by(Report.received_at.desc(), Report.id.desc())
        .limit(1)
    )
    devs = (
        db.scalars(select(Deviation).where(Deviation.report_id == latest.id)).all()
        if latest is not None
        else []
    )
    return _build_repo_summary(repo, latest, devs, _utc_today())


def get_report_detail(db: Session, report_id: int) -> ReportDetail | None:
    """Fetch a single report and all of its deviations.

    Args:
        db: Active database session.
        report_id: Report primary key.

    Returns:
        ReportDetail or None when missing.
    """
    report = db.get(Report, report_id)
    if report is None:
        return None
    repo = db.get(Repo, report.repo_id)
    if repo is None:
        return None
    devs = db.scalars(
        select(Deviation).where(Deviation.report_id == report.id).order_by(Deviation.id.asc())
    ).all()
    version_tag: str | None = None
    if report.guardrails_version_id is not None:
        ver = db.get(GuardrailVersion, report.guardrails_version_id)
        version_tag = ver.tag if ver is not None else None
    today = _utc_today()
    summaries = [to_summary(dev, today) for dev in devs]
    return ReportDetail(
        id=report.id,
        repo_full_name=repo.full_name,
        tag=report.tag,
        sha=report.sha,
        ref=report.ref,
        workflow_ref=report.workflow_ref,
        run_id=report.run_id,
        run_attempt=report.run_attempt,
        guardrails_commit=report.guardrails_commit,
        guardrails_version_tag=version_tag,
        status=report.status,
        received_at=report.received_at.isoformat(),
        deviations=summaries,
    )


def get_report_diff(
    db: Session,
    *,
    target_id: int,
    against_id: int,
) -> ReportDiffResponse | None:
    """Compute the deviation diff between two reports.

    Args:
        db: Active database session.
        target_id: Newer or target report ID.
        against_id: Baseline report ID to compare against.

    Returns:
        ReportDiffResponse or None when either report does not exist.
    """
    target = db.get(Report, target_id)
    base = db.get(Report, against_id)
    if target is None or base is None or target.repo_id != base.repo_id:
        return None
    base_rows = db.scalars(select(Deviation).where(Deviation.report_id == base.id)).all()
    target_rows = db.scalars(select(Deviation).where(Deviation.report_id == target.id)).all()
    added, removed, changed = compute_diff(list(base_rows), list(target_rows), _utc_today())
    return ReportDiffResponse(
        base_report_id=base.id,
        base_tag=base.tag,
        target_report_id=target.id,
        target_tag=target.tag,
        added=added,
        removed=removed,
        changed=changed,
    )


class DeviationFilter(BaseModel):
    """Filter parameters for querying current deviations."""

    model_config = ConfigDict(frozen=True)

    gid: str | None = None
    repo: str | None = None
    finding: str | None = None
    review_before: date | None = None
    review_after: date | None = None
    sort: DeviationSort = "id_asc"


def _finding_predicate(finding: str, today: date) -> ColumnElement[bool]:
    """Build SQL predicate for a deviation finding filter.

    Args:
        finding: Finding code string.
        today: Current UTC date.

    Returns:
        SQLAlchemy boolean predicate.
    """
    view = CurrentDeviationView
    if finding == "review_expired":
        return view.review < today
    if finding == "review_due_30d":
        return (view.review >= today) & (view.review <= today + timedelta(days=DUE_SOON_DAYS))
    return literal(finding) == func.any(view.findings)


def _deviation_predicates(
    flt: DeviationFilter,
    today: date,
) -> list[ColumnElement[bool]]:
    """Build optional WHERE predicates for a current_deviations query.

    Args:
        flt: Deviation filter parameters.
        today: Current UTC date for dynamic review findings.

    Returns:
        List of SQLAlchemy boolean column expressions.
    """
    view = CurrentDeviationView
    preds: list[ColumnElement[bool]] = []
    if flt.gid:
        preds.append(view.gid == flt.gid)
    if flt.repo:
        preds.append(view.repo_full_name == flt.repo)
    if flt.finding:
        preds.append(_finding_predicate(flt.finding, today))
    if flt.review_before is not None:
        preds.append(view.review <= flt.review_before)
    if flt.review_after is not None:
        preds.append(view.review >= flt.review_after)
    return preds


def query_current_deviations(
    db: Session,
    flt: DeviationFilter | None = None,
    *,
    cursor: DeviationCursor | None = None,
    limit: int = 50,
) -> DeviationsPage:
    """Query the current_deviations SQL view with filters and cursor pagination.

    Args:
        db: Active database session.
        flt: Optional deviation filter parameters.
        cursor: Optional position of the last row already served.
        limit: Maximum page size (1..200).

    Returns:
        DeviationsPage with items, total count, and optional next_cursor.
    """
    active = flt or DeviationFilter()
    today = _utc_today()
    preds = _deviation_predicates(active, today)
    total = int(db.scalar(select(func.count(CurrentDeviationView.id)).where(*preds)) or 0)
    if cursor is not None:
        preds.append(after_cursor(cursor))
    rows = db.scalars(
        select(CurrentDeviationView)
        .where(*preds)
        .order_by(*order_columns(active.sort))
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    items = [
        CurrentDeviationItem.model_validate({
            "id": row.id,
            "report_id": row.report_id,
            "repo_full_name": row.repo_full_name,
            "report_tag": row.report_tag,
            "report_received_at": row.report_received_at.isoformat(),
            "report_status": row.report_status,
            **deviation_fields_from_row(row, today),
        })
        for row in rows[:limit]
    ]
    next_cursor: str | None = None
    if has_more:
        last = rows[limit - 1]
        next_cursor = encode_deviation_cursor(DeviationCursor(active.sort, last.id, last.review))
    return DeviationsPage(total=total, items=items, next_cursor=next_cursor)
