"""Links from a guardrail to its source line in the guardrails repository."""

from __future__ import annotations

import re
from urllib.parse import quote

REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def source_url(repo: str, commit_sha: str, path: str, line: int) -> str | None:
    """Build the address of a guardrail in the repository at the imported commit.

    Args:
        repo: `owner/name` of the guardrails repository, empty to publish no links.
        commit_sha: Commit of the imported version.
        path: File path from the catalog index.
        line: Line number from the catalog index.

    Returns:
        GitHub address, or None when no safe link can be built.
    """
    segments = path.split("/")
    if REPO_RE.fullmatch(repo.strip()) is None or any(part in {"", ".", ".."} for part in segments):
        return None
    quoted = "/".join(quote(part, safe="") for part in segments)
    return f"https://github.com/{repo.strip()}/blob/{commit_sha}/{quoted}#L{line}"
