"""Full-text ranked search, facet counts, detail, and version history for guardrails."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from math import isfinite
from typing import Literal

from pydantic import BaseModel
from sqlalchemy import ColumnElement, Float, Numeric, Text, case, cast, func, literal, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from forseti.guardrails.source_links import source_url
from forseti.jsonutil import decode_cursor_object
from forseti.models import (
    Category,
    CurrentDeviationView,
    Guardrail,
    GuardrailVersion,
    Pack,
    Threshold,
)
from forseti.reports.diff import DeviationCore, deviation_core_from_row
from forseti.semver import semver_sort_key


class GuardrailVersionItem(BaseModel):
    """Imported guardrails version summary."""

    id: int
    tag: str
    commit_sha: str
    index_sha256: str
    imported_at: str
    is_latest: bool


class PackItem(BaseModel):
    """Guardrail pack metadata."""

    dir: str
    prefix: str
    kind: str
    title: str
    languages: list[str]


class CategoryItem(BaseModel):
    """Guardrail category token and label."""

    token: str
    label: str


class ThresholdItem(BaseModel):
    """Threshold default attached to a guardrail or pack."""

    pack_dir: str
    key: str
    default_value: str
    gid: str | None


class GuardrailListItem(BaseModel):
    """Guardrail search result row."""

    id: int
    gid: str
    version_tag: str
    pack_dir: str
    kind: str
    prefix: str
    category: str
    section: str
    text: str
    rationale: str | None
    languages: list[str]
    deprecated: bool
    source_path: str
    source_line: int
    source_url: str | None = None
    rank: float


class FacetBucket(BaseModel):
    """Single facet value and matching count."""

    value: str
    count: int


class FacetsResponse(BaseModel):
    """Facet counts across pack, kind, language, and category."""

    version_tag: str | None
    packs: list[FacetBucket]
    kinds: list[FacetBucket]
    languages: list[FacetBucket]
    categories: list[FacetBucket]


class GuardrailSearchPage(BaseModel):
    """Cursor-paginated search response for guardrails."""

    version_tag: str | None
    total: int = 0
    items: list[GuardrailListItem]
    next_cursor: str | None


class GuardrailHistoryEntry(BaseModel):
    """Text snapshot of a guardrail across an imported version."""

    version_tag: str
    commit_sha: str
    section: str
    text: str
    rationale: str | None
    deprecated: bool
    source_path: str
    source_line: int
    source_url: str | None = None


class GuardrailDeviationRef(DeviationCore):
    """Current deviation reference shown on a guardrail detail page."""

    repo_full_name: str
    report_id: int
    report_tag: str


class GuardrailDetailResponse(BaseModel):
    """Full guardrail detail with thresholds, current deviations, and version history."""

    guardrail: GuardrailListItem
    thresholds: list[ThresholdItem]
    current_deviations: list[GuardrailDeviationRef]
    history: list[GuardrailHistoryEntry]


class SearchFilters(BaseModel):
    """Filter inputs for guardrail catalog queries."""

    q: str | None = None
    pack: str | None = None
    kind: str | None = None
    language: str | None = None
    category: str | None = None
    version: str | None = None
    deprecated: bool | None = None


@dataclass(frozen=True)
class SearchCursor:
    """Position of the last served row, valid for one catalog version."""

    rank: float
    gid: str
    version_id: int


def encode_search_cursor(cursor: SearchCursor) -> str:
    """Encode a page position into an opaque base64 cursor.

    Args:
        cursor: Position of the last returned row.

    Returns:
        URL-safe base64 cursor string.
    """
    body = {"r": round(float(cursor.rank), 8), "g": cursor.gid, "v": cursor.version_id}
    return base64.urlsafe_b64encode(json.dumps(body).encode("utf-8")).decode("ascii")


def decode_search_cursor(raw: str) -> SearchCursor:
    """Decode an opaque search cursor.

    Args:
        raw: URL-safe base64 cursor string.

    Returns:
        Decoded page position.

    Raises:
        ValueError: When cursor is malformed.
    """
    parsed = decode_cursor_object(raw)
    rank, gid, version_id = parsed.get("r"), parsed.get("g"), parsed.get("v")
    if not isinstance(rank, float) or not isfinite(rank):
        raise ValueError("invalid_cursor")
    if not isinstance(gid, str) or type(version_id) is not int:
        raise ValueError("invalid_cursor")
    return SearchCursor(rank=rank, gid=gid, version_id=version_id)


def resolve_version(db: Session, version_tag: str | None) -> GuardrailVersion | None:
    """Resolve an explicit version tag or fall back to the latest imported version.

    Args:
        db: Active database session.
        version_tag: Optional requested version tag.

    Returns:
        Matching GuardrailVersion row or None when catalog is empty or tag missing.
    """
    if version_tag:
        return db.scalar(select(GuardrailVersion).where(GuardrailVersion.tag == version_tag))
    return db.scalar(select(GuardrailVersion).where(GuardrailVersion.is_latest.is_(True)))


def _escape_ilike(value: str) -> str:
    r"""Escape SQL LIKE/ILIKE wildcard characters using backslash.

    Args:
        value: Raw user search string.

    Returns:
        Escaped string safe for `ilike(f"%{escaped}%", escape="\\")`.
    """
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _rank_expression(query: str) -> ColumnElement[float]:
    """Build SQLAlchemy search relevance expression for query.

    Args:
        query: Trimmed search query string (may be empty).

    Returns:
        Float SQL expression computing combined exact/prefix GID and ts_rank_cd score.
    """
    if not query:
        return cast(literal(0.0), Float)
    tsq = func.websearch_to_tsquery("english", query)
    pattern = f"%{_escape_ilike(query)}%"
    boost = case(
        (func.upper(Guardrail.gid) == query.upper(), literal(10.0)),
        (Guardrail.gid.ilike(pattern, escape="\\"), literal(2.0)),
        else_=literal(0.0),
    )
    return cast(boost + func.ts_rank_cd(Guardrail.search, tsq), Float)


def _search_predicates(
    version_id: int,
    filters: SearchFilters,
) -> list[ColumnElement[bool]]:
    """Build version and optional filter predicates for a Guardrail query.

    Args:
        version_id: Target GuardrailVersion ID.
        filters: SearchFilters instance.

    Returns:
        List of SQLAlchemy boolean column expressions.
    """
    preds: list[ColumnElement[bool]] = [Guardrail.version_id == version_id]
    query = (filters.q or "").strip()
    if query:
        tsq = func.websearch_to_tsquery("english", query)
        pattern = f"%{_escape_ilike(query)}%"
        preds.append(
            or_(
                Guardrail.search.op("@@")(tsq),
                Guardrail.gid.ilike(pattern, escape="\\"),
            )
        )
    if filters.pack:
        preds.append(Guardrail.pack_dir == filters.pack)
    if filters.kind:
        preds.append(Guardrail.kind == filters.kind)
    if filters.language:
        preds.append(literal(filters.language) == func.any(Guardrail.languages))
    if filters.category:
        preds.append(Guardrail.category == filters.category)
    if filters.deprecated is not None:
        preds.append(Guardrail.deprecated == filters.deprecated)
    return preds


def _to_guardrail_item(
    row: Guardrail, version: GuardrailVersion, rank: float, source_repo: str
) -> GuardrailListItem:
    """Convert a Guardrail ORM row and rank into a GuardrailListItem DTO.

    Args:
        row: Persisted Guardrail row.
        version: Version the row belongs to.
        rank: Computed relevance score.
        source_repo: Repository for source links, empty for none.

    Returns:
        Populated GuardrailListItem DTO.
    """
    return GuardrailListItem(
        id=row.id,
        gid=row.gid,
        version_tag=version.tag,
        pack_dir=row.pack_dir,
        kind=row.kind,
        prefix=row.prefix,
        category=row.category,
        section=row.section,
        text=row.text,
        rationale=row.rationale,
        languages=list(row.languages),
        deprecated=row.deprecated,
        source_path=row.source_path,
        source_line=row.source_line,
        source_url=source_url(source_repo, version.commit_sha, row.source_path, row.source_line),
        rank=rank,
    )


def _version_of_page(
    db: Session, version_tag: str | None, cursor: SearchCursor | None
) -> GuardrailVersion | None:
    """Resolve the version of a page and check that the cursor belongs to it.

    Args:
        db: Active database session.
        version_tag: Optional requested version tag.
        cursor: Optional continuation cursor.

    Returns:
        Matching version, or None when the catalog is empty or the tag is missing.

    Raises:
        ValueError: When the cursor was issued for another catalog version.
    """
    version = resolve_version(db, version_tag)
    if cursor is not None and (version is None or cursor.version_id != version.id):
        raise ValueError("invalid_cursor")
    return version


def _after_cursor(rank: ColumnElement[Decimal], cursor: SearchCursor) -> ColumnElement[bool]:
    """Select the rows that follow a cursor in rank and ID order.

    Args:
        rank: Rounded relevance expression of the query.
        cursor: Position of the last served row.

    Returns:
        SQL predicate.
    """
    last_rank = func.round(cast(literal(cursor.rank), Numeric), 8)
    return or_(rank < last_rank, (rank == last_rank) & (Guardrail.gid > cursor.gid))


def search_guardrails(
    db: Session,
    filters: SearchFilters,
    *,
    cursor: SearchCursor | None = None,
    limit: int = 50,
    source_repo: str = "",
) -> GuardrailSearchPage:
    """Search guardrails with full-text ranking, filters, and cursor pagination.

    Args:
        db: Active database session.
        filters: Query and facet filters.
        cursor: Optional position of the last row already served.
        limit: Page size limit (1..200).
        source_repo: Repository for source links, empty for none.

    Returns:
        GuardrailSearchPage with matching items and optional next_cursor.
    """
    version = _version_of_page(db, filters.version, cursor)
    if version is None:
        return GuardrailSearchPage(version_tag=None, total=0, items=[], next_cursor=None)

    rounded_rank = func.round(cast(_rank_expression((filters.q or "").strip()), Numeric), 8)
    preds = _search_predicates(version.id, filters)
    total = int(db.scalar(select(func.count(Guardrail.id)).where(*preds)) or 0)
    stmt = select(Guardrail, rounded_rank.label("rank")).where(*preds)
    if cursor is not None:
        stmt = stmt.where(_after_cursor(rounded_rank, cursor))
    rows = db.execute(
        stmt.order_by(rounded_rank.desc(), Guardrail.gid.asc()).limit(limit + 1)
    ).all()
    items = [
        _to_guardrail_item(row[0], version, float(row[1]), source_repo) for row in rows[:limit]
    ]
    next_cursor = (
        encode_search_cursor(SearchCursor(items[-1].rank, items[-1].gid, version.id))
        if len(rows) > limit and items
        else None
    )
    return GuardrailSearchPage(
        version_tag=version.tag,
        total=total,
        items=items,
        next_cursor=next_cursor,
    )


_FACET_COLUMNS: dict[str, InstrumentedAttribute[str]] = {
    "pack": Guardrail.pack_dir,
    "kind": Guardrail.kind,
    "category": Guardrail.category,
}


def _facet_counts(
    db: Session,
    version_id: int,
    filters: SearchFilters,
    facet: Literal["pack", "kind", "category"],
) -> list[FacetBucket]:
    """Aggregate sorted facet counts for one Guardrail column.

    Args:
        db: Active database session.
        version_id: Target version ID.
        filters: Active search query filters.
        facet: Facet to count. Its own filter is ignored so alternatives stay visible.

    Returns:
        Sorted list of FacetBucket items.
    """
    column = _FACET_COLUMNS[facet]
    preds = _search_predicates(version_id, filters.model_copy(update={facet: None}))
    stmt = select(column, func.count(Guardrail.id)).where(*preds)
    rows = db.execute(stmt.group_by(column).order_by(column.asc())).all()
    return [FacetBucket(value=str(val), count=int(cnt)) for val, cnt in rows]


def _language_counts(db: Session, version_id: int, filters: SearchFilters) -> list[FacetBucket]:
    """Count guardrails per language.

    Args:
        db: Active database session.
        version_id: Target version ID.
        filters: Active search query filters. The language filter itself is ignored.

    Returns:
        Sorted list of FacetBucket items.
    """
    preds = _search_predicates(version_id, filters.model_copy(update={"language": None}))
    language = func.unnest(Guardrail.languages, type_=Text).label("language")
    counted = select(language, func.count()).where(*preds).group_by(language).order_by(language)
    return [FacetBucket(value=name, count=count) for name, count in db.execute(counted)]


def compute_facets(
    db: Session,
    *,
    version_tag: str | None = None,
    q: str | None = None,
    filters: SearchFilters | None = None,
) -> FacetsResponse:
    """Compute facet counts per pack, kind, language, and category.

    Args:
        db: Active database session.
        version_tag: Optional version tag (defaults to latest).
        q: Optional search query restricting the facet universe.
        filters: Optional active SearchFilters (overrides version_tag/q when supplied).

    Returns:
        FacetsResponse with sorted facet buckets.
    """
    active = filters or SearchFilters(q=q, version=version_tag)
    version = resolve_version(db, active.version)
    if version is None:
        return FacetsResponse(version_tag=None, packs=[], kinds=[], languages=[], categories=[])
    scoped = active.model_copy(update={"version": version.tag})
    return FacetsResponse(
        version_tag=version.tag,
        packs=_facet_counts(db, version.id, scoped, "pack"),
        kinds=_facet_counts(db, version.id, scoped, "kind"),
        languages=_language_counts(db, version.id, scoped),
        categories=_facet_counts(db, version.id, scoped, "category"),
    )


def _current_deviations_for_gid(db: Session, gid: str) -> list[GuardrailDeviationRef]:
    """Query current_deviations rows matching a specific guardrail ID.

    Args:
        db: Active database session.
        gid: Target guardrail ID.

    Returns:
        Sorted list of GuardrailDeviationRef items.
    """
    rows = db.scalars(
        select(CurrentDeviationView)
        .where(CurrentDeviationView.gid == gid)
        .order_by(CurrentDeviationView.repo_full_name.asc(), CurrentDeviationView.id.asc())
    ).all()
    today = datetime.now(UTC).date()
    return [
        GuardrailDeviationRef.model_validate({
            "repo_full_name": row.repo_full_name,
            "report_id": row.report_id,
            "report_tag": row.report_tag,
            **deviation_core_from_row(row, today),
        })
        for row in rows
    ]


def get_guardrail_detail(
    db: Session,
    *,
    gid: str,
    version_tag: str | None = None,
    source_repo: str = "",
) -> GuardrailDetailResponse | None:
    """Fetch full guardrail detail, thresholds, current deviations, and version history.

    Args:
        db: Active database session.
        gid: Guardrail ID (e.g. `PY-TEST-002`).
        version_tag: Optional version tag (defaults to latest).
        source_repo: Repository for source links, empty for none.

    Returns:
        GuardrailDetailResponse or None when guardrail does not exist in target version.
    """
    version = resolve_version(db, version_tag)
    if version is None:
        return None
    row = db.scalar(
        select(Guardrail).where(Guardrail.version_id == version.id, Guardrail.gid == gid)
    )
    if row is None:
        return None

    item = _to_guardrail_item(row, version, 1.0, source_repo)
    thresh_rows = db.scalars(
        select(Threshold)
        .where(Threshold.version_id == version.id, Threshold.gid == gid)
        .order_by(Threshold.key.asc())
    ).all()
    thresholds = [
        ThresholdItem(pack_dir=t.pack_dir, key=t.key, default_value=t.default_value, gid=t.gid)
        for t in thresh_rows
    ]
    hist_rows = db.execute(
        select(GuardrailVersion, Guardrail)
        .join(Guardrail, Guardrail.version_id == GuardrailVersion.id)
        .where(Guardrail.gid == gid)
    ).all()
    hist_sorted = sorted(hist_rows, key=lambda pair: semver_sort_key(pair[0].tag), reverse=True)
    history = [
        GuardrailHistoryEntry(
            version_tag=ver.tag,
            commit_sha=ver.commit_sha,
            section=gr.section,
            text=gr.text,
            rationale=gr.rationale,
            deprecated=gr.deprecated,
            source_path=gr.source_path,
            source_line=gr.source_line,
            source_url=source_url(source_repo, ver.commit_sha, gr.source_path, gr.source_line),
        )
        for ver, gr in hist_sorted
    ]
    return GuardrailDetailResponse(
        guardrail=item,
        thresholds=thresholds,
        current_deviations=_current_deviations_for_gid(db, gid),
        history=history,
    )


def list_versions(db: Session) -> list[GuardrailVersionItem]:
    """List all imported guardrail versions newest first.

    Args:
        db: Active database session.

    Returns:
        List of GuardrailVersionItem DTOs.
    """
    rows = db.scalars(select(GuardrailVersion)).all()
    rows_sorted = sorted(
        rows,
        key=lambda r: (1 if r.is_latest else 0, semver_sort_key(r.tag)),
        reverse=True,
    )
    return [
        GuardrailVersionItem(
            id=r.id,
            tag=r.tag,
            commit_sha=r.commit_sha,
            index_sha256=r.index_sha256,
            imported_at=r.imported_at.isoformat(),
            is_latest=r.is_latest,
        )
        for r in rows_sorted
    ]


def list_packs(db: Session, version_tag: str | None = None) -> list[PackItem]:
    """List packs for the target or latest version.

    Args:
        db: Active database session.
        version_tag: Optional version tag.

    Returns:
        Sorted list of PackItem objects.
    """
    version = resolve_version(db, version_tag)
    if version is None:
        return []
    rows = db.scalars(
        select(Pack).where(Pack.version_id == version.id).order_by(Pack.dir.asc())
    ).all()
    return [
        PackItem(
            dir=r.dir,
            prefix=r.prefix,
            kind=r.kind,
            title=r.title,
            languages=list(r.languages),
        )
        for r in rows
    ]


def list_categories(db: Session, version_tag: str | None = None) -> list[CategoryItem]:
    """List categories for the target or latest version.

    Args:
        db: Active database session.
        version_tag: Optional version tag.

    Returns:
        Sorted list of CategoryItem objects.
    """
    version = resolve_version(db, version_tag)
    if version is None:
        return []
    rows = db.scalars(
        select(Category).where(Category.version_id == version.id).order_by(Category.token.asc())
    ).all()
    return [CategoryItem(token=r.token, label=r.label) for r in rows]
