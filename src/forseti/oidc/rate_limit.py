"""In-memory sliding-window rate limiter for OIDC ingest endpoints."""

from __future__ import annotations

import threading
from collections import OrderedDict, deque
from collections.abc import Callable
from math import ceil

from forseti.bounded import evict_oldest


class SlidingWindowLimiter:
    """Sliding-window counter returning allow decision and Retry-After seconds."""

    def __init__(
        self,
        *,
        limit: int,
        window_seconds: float,
        monotonic: Callable[[], float],
    ) -> None:
        self._limit = limit
        self._window = window_seconds
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def tracked_keys(self) -> int:
        """Return how many keys have a bucket.

        Returns:
            Number of tracked keys.
        """
        with self._lock:
            return len(self._buckets)

    def check(self, key: str) -> tuple[bool, int]:
        """Consume one slot for key when under the limit.

        Args:
            key: Rate-limit bucket identifier (client IP or repository_id).

        Returns:
            Tuple `(allowed, retry_after_seconds)`.
        """
        now = self._monotonic()
        cutoff = now - self._window
        with self._lock:
            bucket = self._buckets.pop(key, None) or deque[float]()
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            allowed = len(bucket) < self._limit
            if allowed:
                bucket.append(now)
            evict_oldest(self._buckets, lambda old: not old or old[-1] <= cutoff)
            self._buckets[key] = bucket
            if allowed:
                return True, 0
            return False, max(1, ceil(self._window - (now - bucket[0]))) if bucket else 1
