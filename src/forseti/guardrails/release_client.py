"""Bounded HTTPS downloads from the GitHub Releases API."""

from __future__ import annotations

import time
from collections.abc import Callable
from types import TracebackType
from typing import Self

import httpx2

from forseti.guardrails.importer import ImportErrorDetail

_ASSET_HOSTS = frozenset({
    "api.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
})
_MAX_REDIRECTS = 5
_READ_TIMEOUT_SECONDS = 20.0
_TOTAL_SECONDS = 60.0


def _origin(url: httpx2.URL) -> tuple[str, str, int | None]:
    """Return the scheme, host, and explicit port of an address.

    Args:
        url: Parsed address.

    Returns:
        Comparable origin.
    """
    return url.scheme, url.host, url.port


class ReleaseClient:
    """HTTP client that reaches only GitHub release hosts and stops at a size limit.

    The token goes to the configured API origin only, never to a redirect target.
    """

    def __init__(
        self,
        api_base: str,
        token: str,
        *,
        max_bytes: int,
        transport: httpx2.BaseTransport | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._api_origin = _origin(httpx2.URL(api_base))
        self._token = token
        self._max_bytes = max_bytes
        self._monotonic = monotonic
        self._deadline = monotonic() + _TOTAL_SECONDS
        self._http = httpx2.Client(
            timeout=_READ_TIMEOUT_SECONDS, transport=transport, follow_redirects=False
        )

    def __enter__(self) -> Self:
        """Open the connection pool.

        Returns:
            The client itself.
        """
        self._http.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the connection pool.

        Args:
            exc_type: Exception type, if any.
            exc: Exception, if any.
            traceback: Traceback, if any.
        """
        self._http.__exit__(exc_type, exc, traceback)

    def _check_target(self, url: httpx2.URL) -> None:
        """Refuse an address outside the API origin and the GitHub asset hosts.

        Args:
            url: Address of the next request.

        Raises:
            ImportErrorDetail: With code `upstream_error` when the address is not allowed.
        """
        if url.userinfo:
            allowed = False
        elif _origin(url) == self._api_origin:
            allowed = True
        else:
            allowed = url.scheme == "https" and url.host in _ASSET_HOSTS and url.port is None
        if not allowed:
            raise ImportErrorDetail("upstream_error", "Release address is not an allowed host.")

    def _headers(self, url: httpx2.URL, accept: str) -> dict[str, str]:
        """Build request headers for one hop.

        Args:
            url: Address of the request.
            accept: Requested media type.

        Returns:
            Headers, with the token only for the API origin.
        """
        headers = {"Accept": accept, "Accept-Encoding": "identity"}
        if _origin(url) == self._api_origin:
            headers["Authorization"] = f"Bearer {self._token}"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
        return headers

    def _read(self, response: httpx2.Response) -> bytes:
        """Read a response body up to the size and time limits.

        Args:
            response: Streaming response.

        Returns:
            Body bytes.

        Raises:
            ImportErrorDetail: With code `upstream_error` when a limit is exceeded.
        """
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > self._max_bytes:
                raise ImportErrorDetail("upstream_error", "Release file is too large.")
            if self._monotonic() > self._deadline:
                raise ImportErrorDetail("upstream_error", "Release download took too long.")
        return bytes(body)

    def get(self, address: str, accept: str) -> bytes | None:
        """Download one address and follow redirects between allowed hosts.

        Args:
            address: Absolute address.
            accept: Requested media type.

        Returns:
            Body bytes, or None when the server answers 404.

        Raises:
            ImportErrorDetail: With code `upstream_error` on any other failure.
        """
        try:
            url = httpx2.URL(address)
            for _ in range(_MAX_REDIRECTS + 1):
                self._check_target(url)
                with self._http.stream("GET", url, headers=self._headers(url, accept)) as response:
                    if response.status_code == 404:
                        return None
                    if not response.has_redirect_location:
                        response.raise_for_status()
                        return self._read(response)
                    url = url.join(response.headers["location"])
        except (httpx2.HTTPError, httpx2.InvalidURL) as exc:
            raise ImportErrorDetail(
                "upstream_error", "Upstream GitHub Releases request failed."
            ) from exc
        raise ImportErrorDetail("upstream_error", "Release address redirects too often.")
