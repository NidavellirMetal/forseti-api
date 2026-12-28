"""Index `login_attempts.attempted_at`, which every sign-in filters on to drop old rows."""

from __future__ import annotations

from alembic import op

revision = "0004_login_attempts_index"
down_revision = "0003_roles_and_current_repos"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Build the index without blocking sign-ins.

    An interrupted concurrent build leaves an invalid index behind, so it is dropped first.
    """
    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_login_attempts_attempted_at")
        op.execute(
            "CREATE INDEX CONCURRENTLY ix_login_attempts_attempted_at "
            "ON login_attempts (attempted_at)"
        )


def downgrade() -> None:
    """Drop the index."""
    with op.get_context().autocommit_block():
        op.execute("DROP INDEX CONCURRENTLY IF EXISTS ix_login_attempts_attempted_at")
