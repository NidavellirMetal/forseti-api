"""Admin release fetcher for downloading and verifying a guardrails release index."""

from __future__ import annotations

import hashlib

import httpx2
from sqlalchemy.orm import Session, sessionmaker

from forseti.guardrails.importer import ImportErrorDetail, ImportResult, import_index_bytes
from forseti.guardrails.release_client import ReleaseClient
from forseti.guardrails.source_links import REPO_RE
from forseti.guardrails.upload import MAX_INDEX_UPLOAD_BYTES
from forseti.jsonutil import loads_object
from forseti.semver import is_semver
from forseti.settings import Settings

_ASSET_BASENAME = "-".join(("guardrails", "index.json"))
_CHECKSUM_BASENAME = f"{_ASSET_BASENAME}.sha256"
_JSON = "application/vnd.github+json"
_BINARY = "application/octet-stream"


def _validate_inputs(tag: str, settings: Settings) -> tuple[str, str]:
    """Validate semver tag, repo pattern, and presence of read token.

    Args:
        tag: Requested semantic version tag.
        settings: Runtime settings.

    Returns:
        Tuple `(clean_tag, clean_repo)`.

    Raises:
        ImportErrorDetail: On invalid tag, repo, or missing token.
    """
    clean_tag = tag.strip()
    if not is_semver(clean_tag):
        raise ImportErrorDetail("invalid_tag", "Tag must match semantic versioning.")
    clean_repo = settings.guardrails_repo.strip()
    if REPO_RE.fullmatch(clean_repo) is None:
        raise ImportErrorDetail("upstream_error", "Configured guardrails repository is invalid.")
    if not settings.guardrails_token.strip():
        raise ImportErrorDetail("token_not_configured", "FORSETI_GUARDRAILS_TOKEN is not set.")
    return clean_tag, clean_repo


def _find_asset_url(assets: list[object], target_name: str) -> str:
    """Locate a GitHub Release asset API URL by filename.

    Args:
        assets: Release JSON assets list.
        target_name: Expected asset basename.

    Returns:
        GitHub API asset URL string.

    Raises:
        ImportErrorDetail: When asset is missing from release.
    """
    for item in assets:
        if not isinstance(item, dict):
            continue
        if item.get("name") == target_name and isinstance(item.get("url"), str):
            return str(item["url"])
    raise ImportErrorDetail("upstream_error", f"Release asset {target_name} not found.")


def _parse_expected_sha256(checksum_bytes: bytes) -> str:
    """Extract lowercase 64-hex SHA-256 digest from a sha256sum file.

    Args:
        checksum_bytes: Raw `.sha256` file bytes.

    Returns:
        64-character lowercase hex digest.

    Raises:
        ImportErrorDetail: When digest format is invalid.
    """
    tokens = checksum_bytes.decode("utf-8", errors="replace").strip().split()
    first_token = tokens[0].lower() if tokens else ""
    if len(first_token) != 64 or any(ch not in "0123456789abcdef" for ch in first_token):
        raise ImportErrorDetail("checksum_mismatch", "Checksum file does not contain a SHA-256.")
    return first_token


def _release_assets(client: ReleaseClient, releases_url: str, tag: str) -> list[object]:
    """Read the asset list of a release, whichever way its tag is spelled.

    Args:
        client: Bounded download client.
        releases_url: Address of the repository's releases.
        tag: Requested tag. The other spelling, with or without `v`, is tried second.

    Returns:
        Assets of the release.

    Raises:
        ImportErrorDetail: When no release exists or its document is malformed.
    """
    bare = tag.removeprefix("v")
    other = bare if tag.startswith("v") else f"v{bare}"
    for spelling in (tag, other):
        raw = client.get(f"{releases_url}/tags/{spelling}", _JSON)
        if raw is None:
            continue
        try:
            release = loads_object(raw)
        except ValueError as exc:
            raise ImportErrorDetail("upstream_error", "Release response is not JSON.") from exc
        if not isinstance(release, dict) or not isinstance(release.get("assets"), list):
            raise ImportErrorDetail("upstream_error", "Unexpected release response shape.")
        return list(release["assets"])
    raise ImportErrorDetail("upstream_error", f"Release {tag!r} not found.")


def _download_asset(client: ReleaseClient, assets: list[object], name: str) -> bytes:
    """Download one release asset.

    Args:
        client: Bounded download client.
        assets: Assets of the release.
        name: Asset file name.

    Returns:
        Asset bytes.

    Raises:
        ImportErrorDetail: When the asset is missing or cannot be downloaded.
    """
    content = client.get(_find_asset_url(assets, name), _BINARY)
    if content is None:
        raise ImportErrorDetail("upstream_error", f"Release asset {name} not found.")
    return content


def download_release_index(
    tag: str,
    settings: Settings,
    transport: httpx2.BaseTransport | None = None,
) -> bytes:
    """Download a release index and verify its SHA-256.

    Args:
        tag: Semantic version tag, with or without a leading `v`.
        settings: Runtime settings carrying token, repo, and API base URL.
        transport: Optional httpx2 transport override for offline tests.

    Returns:
        Verified index bytes.

    Raises:
        ImportErrorDetail: On invalid tag, missing token, upstream failure, or bad checksum.
    """
    clean_tag, clean_repo = _validate_inputs(tag, settings)
    api_base = settings.guardrails_api_base.rstrip("/")
    with ReleaseClient(
        api_base,
        settings.guardrails_token.strip(),
        max_bytes=MAX_INDEX_UPLOAD_BYTES,
        transport=transport,
    ) as client:
        assets = _release_assets(client, f"{api_base}/repos/{clean_repo}/releases", clean_tag)
        index_bytes = _download_asset(client, assets, _ASSET_BASENAME)
        sha_bytes = _download_asset(client, assets, _CHECKSUM_BASENAME)
    if hashlib.sha256(index_bytes).hexdigest() != _parse_expected_sha256(sha_bytes):
        raise ImportErrorDetail("checksum_mismatch", "Downloaded index SHA-256 mismatch.")
    return index_bytes


def fetch_and_import_release(
    sessions: sessionmaker[Session],
    *,
    tag: str,
    settings: Settings,
    transport: httpx2.BaseTransport | None = None,
) -> ImportResult:
    """Download a guardrails release, and then import it in a session of its own.

    No database connection is held while the download runs.

    Args:
        sessions: Session factory.
        tag: Semantic version tag (e.g. `1.21.0`).
        settings: Runtime settings carrying token, repo, and API base URL.
        transport: Optional httpx2 transport override for offline tests.

    Returns:
        ImportResult from importing the verified catalog bytes.
    """
    index_bytes = download_release_index(tag, settings, transport)
    with sessions() as db:
        return import_index_bytes(db, index_bytes, expected_tag=tag.strip())
