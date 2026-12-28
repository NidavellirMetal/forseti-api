"""Release downloads stay on GitHub hosts, inside a size limit, and without a leaked token."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx2
import pytest
from sqlalchemy import Engine

from forseti.db import make_session_factory
from forseti.guardrails.fetcher import download_release_index, fetch_and_import_release
from forseti.guardrails.importer import ImportErrorDetail
from forseti.guardrails.release_client import ReleaseClient
from forseti.guardrails.upload import MAX_INDEX_UPLOAD_BYTES
from tests.conftest import build_test_settings

_API = "https://api.github.test.invalid"
_CDN = "https://release-assets.githubusercontent.com"
_NAME = "-".join(("guardrails", "index.json"))

type _Handler = Callable[[httpx2.Request], httpx2.Response]


class _Upstream:
    """Release API double that records every request."""

    def __init__(self, index: bytes, *, tag: str = "0.0.0-synthetic") -> None:
        self.index = index
        self.tag = tag
        self.seen: list[httpx2.Request] = []
        self.on_index: _Handler = lambda _request: httpx2.Response(200, content=self.index)

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer the release document, the two assets, or 404.

        Args:
            request: Outgoing request.

        Returns:
            Response of the double.
        """
        self.seen.append(request)
        path = request.url.path
        if path == f"/repos/pirlruc/guardrails/releases/tags/{self.tag}":
            assets = [
                {"name": _NAME, "url": f"{_API}/index"},
                {"name": f"{_NAME}.sha256", "url": f"{_API}/sum"},
            ]
            return httpx2.Response(200, content=json.dumps({"assets": assets}))
        if path == "/index":
            return self.on_index(request)
        if path == "/sum":
            return httpx2.Response(200, text=hashlib.sha256(self.index).hexdigest())
        if path == "/signed":
            return httpx2.Response(200, content=self.index)
        return httpx2.Response(404)

    def download(self, tmp_path: Path, tag: str = "0.0.0-synthetic") -> bytes:
        """Run a download against this double.

        Args:
            tmp_path: Temporary web root.
            tag: Requested tag.

        Returns:
            Verified index bytes.
        """
        settings = build_test_settings(tmp_path, guardrails_token="read-token")
        return download_release_index(tag, settings, httpx2.MockTransport(self.handle))


def _redirect(target: str) -> _Handler:
    """Build a handler that redirects to an address.

    Args:
        target: Location header value.

    Returns:
        Request handler.
    """
    return lambda _request: httpx2.Response(302, headers={"location": target})


def _refused(message: str) -> pytest.RaisesExc[ImportErrorDetail]:
    """Expect an upstream error with a message.

    Args:
        message: Part of the message.

    Returns:
        Context manager for the call that fails.
    """
    return pytest.raises(
        ImportErrorDetail, match=message, check=lambda error: error.code == "upstream_error"
    )


def test_asset_redirect_works_without_the_token(tmp_path: Path) -> None:
    """The signed download host receives no credentials."""
    upstream = _Upstream(b"{}")
    upstream.on_index = _redirect(f"{_CDN}/signed?sig=1")
    assert upstream.download(tmp_path) == b"{}"
    tokens = {request.url.host: request.headers.get("authorization") for request in upstream.seen}
    assert tokens == {
        "api.github.test.invalid": "Bearer read-token",
        "release-assets.githubusercontent.com": None,
    }


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example/signed",
        "http://release-assets.githubusercontent.com/signed",
        "https://release-assets.githubusercontent.com:8443/signed",
        "https://user:pw@release-assets.githubusercontent.com/signed",
        "https://release-assets.githubusercontent.com.evil.example/signed",
        "http://169.254.169.254/signed",
    ],
)
def test_redirect_to_another_host_is_never_requested(tmp_path: Path, target: str) -> None:
    """The address is refused before a connection is made."""
    upstream = _Upstream(b"{}")
    upstream.on_index = _redirect(target)
    with pytest.raises(ImportErrorDetail, match="not an allowed host") as caught:
        upstream.download(tmp_path)
    assert caught.value.code == "upstream_error"
    assert all(request.url.path != "/signed" for request in upstream.seen)


def test_endless_redirects_stop(tmp_path: Path) -> None:
    """A redirect loop ends after a fixed number of requests."""
    upstream = _Upstream(b"{}")
    upstream.on_index = _redirect(f"{_API}/index")
    with _refused("too often"):
        upstream.download(tmp_path)
    assert len(upstream.seen) == 7


def test_oversized_asset_is_cut_off(tmp_path: Path) -> None:
    """Reading stops at the limit instead of buffering the whole body."""
    chunk = b"x" * (1024 * 1024)
    served: list[int] = []

    def _endless() -> Iterator[bytes]:
        while True:
            served.append(len(chunk))
            yield chunk

    upstream = _Upstream(b"{}")
    upstream.on_index = lambda _request: httpx2.Response(200, content=_endless())
    with _refused("too large"):
        upstream.download(tmp_path)
    assert sum(served) == MAX_INDEX_UPLOAD_BYTES + len(chunk)


def test_slow_download_ends() -> None:
    """The total time is limited, not only the wait for each read."""
    clock = iter([0.0, 61.0])
    transport = httpx2.MockTransport(lambda _request: httpx2.Response(200, content=b"slow"))
    with (
        ReleaseClient(
            _API, "t", max_bytes=9, transport=transport, monotonic=lambda: next(clock)
        ) as client,
        _refused("too long"),
    ):
        client.get(f"{_API}/index", "*/*")


@pytest.mark.parametrize(
    ("published", "requested"),
    [("v0.0.0-synthetic", "0.0.0-synthetic"), ("0.0.0-synthetic", "v0.0.0-synthetic")],
)
def test_tag_is_found_with_and_without_v(
    clean_db: Engine,
    synthetic_index_bytes: bytes,
    tmp_path: Path,
    published: str,
    requested: str,
) -> None:
    """Either spelling of a tag imports the same version."""
    upstream = _Upstream(synthetic_index_bytes, tag=published)
    result = fetch_and_import_release(
        make_session_factory(clean_db),
        tag=requested,
        settings=build_test_settings(tmp_path, guardrails_token="read-token"),
        transport=httpx2.MockTransport(upstream.handle),
    )
    assert result.tag == "0.0.0-synthetic"


@pytest.mark.parametrize("answer", [404, 500])
def test_missing_asset_or_server_error(tmp_path: Path, answer: int) -> None:
    """Each failed answer becomes an upstream error."""
    upstream = _Upstream(b"{}")
    upstream.on_index = lambda _request: httpx2.Response(answer)
    with pytest.raises(ImportErrorDetail) as caught:
        upstream.download(tmp_path)
    assert caught.value.code == "upstream_error"


def test_unknown_release_and_broken_document(tmp_path: Path) -> None:
    """A missing release and a document that is no JSON are reported."""
    with _refused("not found"):
        _Upstream(b"{}").download(tmp_path, tag="9.9.9")
    settings = build_test_settings(tmp_path, guardrails_token="read-token")
    broken = httpx2.MockTransport(lambda _request: httpx2.Response(200, content=b"<html>"))
    with _refused("not JSON"):
        download_release_index("1.0.0", settings, broken)
