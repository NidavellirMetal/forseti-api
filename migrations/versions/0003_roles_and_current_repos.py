"""User roles, one current row per repository name, and rationale in the search index."""

from __future__ import annotations

from alembic import op

revision = "0003_roles_and_current_repos"
down_revision = "0002_wave2_schema"
branch_labels = None
depends_on = None

# Each statement is written out, so that no SQL is built from parts.
_SEARCH_0002 = """
    ALTER TABLE guardrails ALTER COLUMN search SET EXPRESSION AS (
        setweight(to_tsvector('english', coalesce(gid, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(section, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(text, '')), 'C')
    )
"""
_SEARCH_WITH_RATIONALE = """
    ALTER TABLE guardrails ALTER COLUMN search SET EXPRESSION AS (
        setweight(to_tsvector('english', coalesce(gid, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(section, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(text, '')), 'C') ||
        setweight(to_tsvector('english', coalesce(rationale, '')), 'D')
    )
"""
_CURRENT_DEVIATIONS_0002 = """
    CREATE OR REPLACE VIEW current_deviations AS
    WITH latest_reports AS (
        SELECT DISTINCT ON (repo_id)
            id AS report_id,
            repo_id,
            tag,
            sha,
            received_at,
            status
        FROM reports
        ORDER BY repo_id, received_at DESC, id DESC
    )
    SELECT
        d.id,
        d.report_id,
        lr.repo_id,
        r.full_name AS repo_full_name,
        lr.tag AS report_tag,
        lr.received_at AS report_received_at,
        lr.status AS report_status,
        d.gid,
        d.key,
        d.org_default,
        d.repo_value,
        d.why,
        d.owner,
        d.epic,
        d.approved_by,
        d.review,
        d.details,
        d.findings
    FROM deviations d
    JOIN latest_reports lr ON lr.report_id = d.report_id
    JOIN repos r ON r.id = lr.repo_id
"""
_CURRENT_DEVIATIONS = """
    CREATE OR REPLACE VIEW current_deviations AS
    WITH latest_reports AS (
        SELECT DISTINCT ON (repo_id)
            id AS report_id,
            repo_id,
            tag,
            sha,
            received_at,
            status
        FROM reports
        ORDER BY repo_id, received_at DESC, id DESC
    )
    SELECT
        d.id,
        d.report_id,
        lr.repo_id,
        r.full_name AS repo_full_name,
        lr.tag AS report_tag,
        lr.received_at AS report_received_at,
        lr.status AS report_status,
        d.gid,
        d.key,
        d.org_default,
        d.repo_value,
        d.why,
        d.owner,
        d.epic,
        d.approved_by,
        d.review,
        d.details,
        d.findings
    FROM deviations d
    JOIN latest_reports lr ON lr.report_id = d.report_id
    JOIN current_repos r ON r.id = lr.repo_id
"""


def upgrade() -> None:
    """Add `users.role`, the `current_repos` view, and rationale to the search column.

    Every existing account was made by `create-admin`, so it becomes an admin. The
    column default is `viewer` from then on.
    """
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
    op.execute("ALTER TABLE users ALTER COLUMN role SET DEFAULT 'viewer'")
    op.execute(
        "ALTER TABLE users ADD CONSTRAINT ck_users_role "
        "CHECK (role IN ('admin', 'viewer')) NOT VALID"
    )
    op.execute("ALTER TABLE users VALIDATE CONSTRAINT ck_users_role")

    # A name can belong to several rows after a rename or a new repository with an old name.
    op.execute("""
        CREATE VIEW current_repos AS
        SELECT DISTINCT ON (full_name)
            id,
            github_repository_id,
            full_name,
            first_seen,
            last_report_at
        FROM repos
        ORDER BY full_name, last_report_at DESC NULLS LAST, id DESC
    """)
    op.execute(_CURRENT_DEVIATIONS)
    op.execute(_SEARCH_WITH_RATIONALE)


def downgrade() -> None:
    """Restore the 0002 schema. The role of each user is lost."""
    op.execute("SET LOCAL lock_timeout = '5s'")
    op.execute(_SEARCH_0002)
    op.execute(_CURRENT_DEVIATIONS_0002)
    op.execute("DROP VIEW current_repos")
    op.execute("ALTER TABLE users DROP COLUMN role")
