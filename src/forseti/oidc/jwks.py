"""JWKS cache with 1-hour TTL, refresh cooldown, and bounded use of stale keys."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx2
from jwt import PyJWK
from jwt.exceptions import PyJWTError

from forseti.jsonutil import loads_object

_DEFAULT_TTL_SECONDS = 3600.0
_DEFAULT_REFRESH_COOLDOWN_SECONDS = 60.0
_MAX_STALE_SECONDS = 86_400.0
_FETCH_TIMEOUT_SECONDS = 5.0


class JwksError(RuntimeError):
    """Raised when a signing key cannot be returned."""


class JwksUnavailableError(JwksError):
    """Raised when the key set cannot be loaded, so no token can be judged."""


def _parse_jwk_entries(raw_keys: list[object]) -> dict[str, PyJWK]:
    """Parse usable JWK entries keyed by kid, skipping the rest.

    Args:
        raw_keys: List of JWK JSON entries.

    Returns:
        Dictionary mapping kid to PyJWK.
    """
    parsed: dict[str, PyJWK] = {}
    for entry in raw_keys:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        try:
            parsed[kid] = PyJWK.from_dict(entry)
        except (PyJWTError, ValueError, TypeError, KeyError):
            continue
    return parsed


@dataclass(frozen=True)
class _KeySet:
    """Keys of one download. Replaced as a whole, so readers need no lock."""

    keys: dict[str, PyJWK] = field(default_factory=dict)
    fetched_at: float = float("-inf")


class JwksCache:
    """Thread-safe in-process JWKS cache backed by httpx2."""

    def __init__(
        self,
        jwks_url: str,
        *,
        ttl_seconds: float = _DEFAULT_TTL_SECONDS,
        refresh_cooldown_seconds: float = _DEFAULT_REFRESH_COOLDOWN_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        self._url = jwks_url
        self._ttl = ttl_seconds
        self._cooldown = refresh_cooldown_seconds
        self._monotonic = monotonic
        self._transport = transport
        self._refreshing = threading.Lock()
        self._current = _KeySet()
        self._attempted_at: float | None = None
        self._failure: JwksUnavailableError | None = None

    def _download(self) -> dict[str, PyJWK]:
        """Download and parse JWKS keys from the configured URL.

        Returns:
            Non-empty mapping from kid to key.

        Raises:
            JwksUnavailableError: When the fetch fails or returns no usable key.
        """
        try:
            with httpx2.Client(
                timeout=_FETCH_TIMEOUT_SECONDS,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = client.get(self._url)
                response.raise_for_status()
                raw = loads_object(response.content)
        except (httpx2.HTTPError, ValueError) as exc:
            raise JwksUnavailableError("jwks_fetch_failed") from exc
        if not isinstance(raw, dict):
            raise JwksUnavailableError("jwks_invalid_payload")
        raw_keys = raw.get("keys")
        if not isinstance(raw_keys, list):
            raise JwksUnavailableError("jwks_missing_keys")
        keys = _parse_jwk_entries(raw_keys)
        if not keys:
            raise JwksUnavailableError("jwks_no_usable_keys")
        return keys

    def _refresh(self) -> None:
        """Replace the key set unless the last attempt is inside the cooldown.

        Only the holder of the refresh lock may call this.

        A failure keeps the previous keys and is remembered for the cooldown.
        """
        now = self._monotonic()
        if self._attempted_at is not None and now - self._attempted_at < self._cooldown:
            return
        self._attempted_at = now
        try:
            self._current = _KeySet(self._download(), now)
        except JwksUnavailableError as exc:
            self._failure = exc
            return
        self._failure = None

    def _cached(self, kid: str, max_age: float) -> PyJWK | None:
        """Look up a key when the cached set is young enough.

        Args:
            kid: Key identifier.
            max_age: Oldest acceptable key set in seconds.

        Returns:
            Matching key or None.
        """
        current = self._current
        if self._monotonic() - current.fetched_at >= max_age:
            return None
        return current.keys.get(kid)

    def get_signing_key(self, kid: str) -> PyJWK:
        """Look up a signing key by kid, refreshing on expiry or a miss if allowed.

        Args:
            kid: JWT header key identifier.

        Returns:
            Matching PyJWK signing key.

        Raises:
            JwksUnavailableError: When the key set cannot be loaded.
            JwksError: When the current key set does not contain the key.
        """
        found = self._cached(kid, self._ttl)
        if found is not None:
            return found
        # Nobody waits for a download while an expired key can still be used.
        usable_age = self._ttl + _MAX_STALE_SECONDS
        may_wait = self._cached(kid, usable_age) is None
        if self._refreshing.acquire(blocking=may_wait):
            try:
                if self._cached(kid, self._ttl) is None:
                    self._refresh()
            finally:
                self._refreshing.release()
        found = self._cached(kid, usable_age)
        if found is not None:
            return found
        failure = self._failure
        if failure is not None:
            raise JwksUnavailableError(str(failure)) from failure
        raise JwksError("unknown_kid")
