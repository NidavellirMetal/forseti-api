"""Read-only ORM mappings of the SQL views that Alembic manages."""

from __future__ import annotations

from datetime import date, datetime

from sqlalchemy import BigInteger, Date, DateTime, Text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from forseti.models.base import ViewBase


class CurrentRepoView(ViewBase):
    """Read-only ORM mapping for the current_repos SQL view, one row per name."""

    __tablename__ = "current_repos"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    github_repository_id: Mapped[str] = mapped_column(Text, nullable=False)
    full_name: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_report_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CurrentDeviationView(ViewBase):
    """Read-only ORM mapping for the current_deviations SQL view."""

    __tablename__ = "current_deviations"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    report_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    repo_full_name: Mapped[str] = mapped_column(Text, nullable=False)
    report_tag: Mapped[str] = mapped_column(Text, nullable=False)
    report_received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    report_status: Mapped[str] = mapped_column(Text, nullable=False)
    gid: Mapped[str] = mapped_column(Text, nullable=False)
    key: Mapped[str | None] = mapped_column(Text, nullable=True)
    org_default: Mapped[str | None] = mapped_column(Text, nullable=True)
    repo_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    why: Mapped[str] = mapped_column(Text, nullable=False)
    owner: Mapped[str] = mapped_column(Text, nullable=False)
    epic: Mapped[str] = mapped_column(Text, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(Text, nullable=True)
    review: Mapped[date] = mapped_column(Date, nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False)
