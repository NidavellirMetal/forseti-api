"""Download, verify, and unpack the forseti-web release that web.lock pins.

The image build runs this file with the Python standard library only. Without a token it
downloads the public release. With a token in `--token-file` it uses the REST API, which
also serves a private repository. The token is never printed and never sent to the
download host that GitHub redirects to.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import time
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from pathlib import Path
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

_MAX_BYTES = 16 * 1024 * 1024
_TIMEOUT_SECONDS = 60
_MAX_REDIRECTS = 5
_REDIRECTS = {301, 302, 303, 307, 308}
_NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
_PATTERNS = {
    "repo": rf"{_NAME}/{_NAME}",
    "tag": _NAME,
    "asset": _NAME,
    "sha256": r"[0-9a-f]{64}",
}


class ServerError(OSError):
    """The server failed, and another attempt can succeed."""


class _Arguments(argparse.Namespace):
    lock: Path
    dest: Path
    token_file: Path
    api_base: str
    web_base: str
    retry_wait: float


@dataclass(frozen=True)
class WebLock:
    """Pinned web release."""

    repo: str
    tag: str
    asset: str
    sha256: str


def _decode(document: bytes) -> object:
    """Decode JSON, so that its values need a type check.

    Args:
        document: JSON text.

    Returns:
        Decoded value.
    """
    value: object = json.loads(document)
    return value


def read_lock(path: Path) -> WebLock:
    """Read and check web.lock.

    Args:
        path: Lock file.

    Returns:
        The pinned release.
    """
    document = _decode(path.read_bytes())
    values: dict[str, str] = {}
    for name, pattern in _PATTERNS.items():
        value = document.get(name) if isinstance(document, dict) else None
        if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
            sys.exit(f"error: {path.name} has no valid {name!r}")
        values[name] = value
    return WebLock(**values)


def _request(url: SplitResult, accept: str, token: str) -> tuple[int, str, bytes]:
    """Send one GET request.

    Args:
        url: Address.
        accept: Accept header.
        token: Bearer token, or an empty string.

    Returns:
        Tuple of status, Location header, and body.
    """
    kind = HTTPSConnection if url.scheme == "https" else HTTPConnection
    headers = {"Accept": accept, "User-Agent": "forseti-api-build"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    with closing(kind(url.netloc, timeout=_TIMEOUT_SECONDS)) as connection:
        connection.request("GET", urlunsplit(("", "", url.path, url.query, "")), headers=headers)
        response = connection.getresponse()
        return response.status, response.getheader("Location", ""), response.read(_MAX_BYTES + 1)


def _check_answer(status: int, *, with_token: bool) -> None:
    """Stop unless the server sent the document.

    Args:
        status: HTTP status.
        with_token: Whether the request had a token.

    Raises:
        ServerError: When the server is not able to answer now.
    """
    if status >= 500:
        raise ServerError(f"HTTP {status}")
    if status != 200:
        hint = " A private repository needs a token." if status == 404 and not with_token else ""
        sys.exit(f"error: the download answered HTTP {status}.{hint}")


def _get(address: str, *, accept: str, token: str) -> bytes:
    """Read one address, up to the size limit, and follow redirects.

    Another host never receives the token, and HTTPS never changes to HTTP.

    Args:
        address: First address.
        accept: Accept header.
        token: Bearer token, or an empty string.

    Returns:
        Response body.
    """
    first = url = urlsplit(address)
    for _ in range(_MAX_REDIRECTS + 1):
        allowed = token if url.netloc == first.netloc else ""
        status, location, body = _request(url, accept, allowed)
        if status not in _REDIRECTS:
            break
        url = urlsplit(urljoin(url.geturl(), location))
        if url.scheme != first.scheme:
            sys.exit(f"error: redirect from {first.scheme} to {url.scheme!r}")
    _check_answer(status, with_token=bool(token))
    if len(body) > _MAX_BYTES:
        sys.exit(f"error: the download is larger than {_MAX_BYTES} bytes")
    return body


def _asset_url(api_base: str, lock: WebLock, token: str) -> str:
    """Find the API address of the pinned asset.

    Args:
        api_base: GitHub API address.
        lock: Pinned release.
        token: Bearer token.

    Returns:
        Asset address below the API address.
    """
    url = f"{api_base}/repos/{lock.repo}/releases/tags/{lock.tag}"
    release = _decode(_get(url, accept="application/vnd.github+json", token=token))
    assets = release.get("assets") if isinstance(release, dict) else None
    for item in assets if isinstance(assets, list) else []:
        if isinstance(item, dict) and item.get("name") == lock.asset:
            return f"{api_base}/repos/{lock.repo}/releases/assets/{int(item['id'])}"
    sys.exit(f"error: release {lock.tag} of {lock.repo} has no asset {lock.asset}")


def download(lock: WebLock, *, api_base: str, web_base: str, token: str) -> bytes:
    """Download the pinned asset.

    Args:
        lock: Pinned release.
        api_base: GitHub API address, used with a token.
        web_base: GitHub address, used without a token.
        token: Bearer token, or an empty string.

    Returns:
        Archive bytes, not yet verified.
    """
    if token:
        url = _asset_url(api_base, lock, token)
    else:
        url = f"{web_base}/{lock.repo}/releases/download/{lock.tag}/{lock.asset}"
    return _get(url, accept="application/octet-stream", token=token)


def with_retries(action: Callable[[], bytes], wait: float) -> bytes:
    """Repeat a download after a network error or a server error.

    Args:
        action: Download to run.
        wait: Seconds before the second attempt. The third one waits twice as long.

    Returns:
        Downloaded bytes.
    """
    for attempt in range(2):
        try:
            return action()
        except (OSError, HTTPException) as error:
            print(f"attempt {attempt + 1} failed: {type(error).__name__}", file=sys.stderr)
            time.sleep(wait * 2**attempt)
    return action()


def unpack(archive: bytes, lock: WebLock, dest: Path) -> None:
    """Verify the archive and unpack it.

    Args:
        archive: Downloaded bytes.
        lock: Pinned release.
        dest: Target folder.
    """
    actual = hashlib.sha256(archive).hexdigest()
    if actual != lock.sha256:
        sys.exit(f"error: sha256 mismatch: {actual} != {lock.sha256}")
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        for member in bundle:
            bundle.extract(member, dest, filter="data")


def main() -> int:
    """Run the download from the command line.

    Returns:
        Exit code.
    """
    parser = argparse.ArgumentParser(description="Fetch the web build that web.lock pins")
    parser.add_argument("--lock", type=Path, default=Path("web.lock"))
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--token-file", type=Path, default=Path("/run/secrets/gh_token"))
    parser.add_argument("--api-base", default="https://api.github.com")
    parser.add_argument("--web-base", default="https://github.com")
    parser.add_argument("--retry-wait", type=float, default=1.0)
    args = parser.parse_args(namespace=_Arguments())
    token = args.token_file.read_text(encoding="utf-8").strip() if args.token_file.exists() else ""
    lock = read_lock(args.lock)
    archive = with_retries(
        lambda: download(lock, api_base=args.api_base, web_base=args.web_base, token=token),
        args.retry_wait,
    )
    unpack(archive, lock, args.dest)
    print(f"unpacked {lock.repo} {lock.tag} ({'API with token' if token else 'public download'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
