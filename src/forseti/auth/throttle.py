"""Per-IP login rate limit and exponential lockout per username and client network."""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from forseti.auth.client_address import client_network
from forseti.bounded import evict_oldest

_WINDOW = timedelta(seconds=60)
_IP_LIMIT = 5
_LOCK_AFTER = 5
_CAP_MINUTES = 60
_FORGET_AFTER = timedelta(hours=24)


@dataclass
class _Failures:
    """Failed sign-ins for one username from one network, whether or not it exists."""

    count: int
    last: datetime
    locked_until: datetime | None = None


def _failure_key(username: str, ip: str) -> str:
    """Build the lockout key for a sign-in.

    The network is part of the key, so nobody can lock an account for another client.

    Args:
        username: Submitted username.
        ip: Client address text.

    Returns:
        Map key.
    """
    return f"{client_network(ip)} {username.casefold()}"


class LoginThrottle:
    """In-process login attempt limiter and lockout tracker."""

    def __init__(self, now: Callable[[], datetime]) -> None:
        self._now = now
        self._lock = threading.Lock()
        self._hits: OrderedDict[str, list[datetime]] = OrderedDict()
        self._failures: OrderedDict[str, _Failures] = OrderedDict()

    def ip_blocked(self, ip: str) -> bool:
        """Record an IP login attempt and report whether it exceeded the rate limit.

        Args:
            ip: Client IP address string.

        Returns:
            True when the client has already hit the per-minute ceiling.
        """
        now = self._now()
        key = client_network(ip)
        with self._lock:
            recent = [stamp for stamp in self._hits.pop(key, []) if now - stamp < _WINDOW]
            blocked = len(recent) >= _IP_LIMIT
            if not blocked:
                recent.append(now)
            evict_oldest(self._hits, lambda stamps: now - stamps[-1] >= _WINDOW)
            self._hits[key] = recent
            return blocked

    def tracked_clients(self) -> int:
        """Return how many client networks have recorded attempts.

        Returns:
            Number of tracked networks.
        """
        with self._lock:
            return len(self._hits)

    def tracked_accounts(self) -> int:
        """Return how many username and network pairs have recorded failures.

        Returns:
            Number of tracked pairs.
        """
        with self._lock:
            return len(self._failures)

    def locked_until(self, username: str, ip: str) -> datetime | None:
        """Return the active lockout for a username from one client, if any.

        Args:
            username: Submitted username.
            ip: Client IP address string.

        Returns:
            Lock expiry datetime when currently locked, otherwise None.
        """
        with self._lock:
            record = self._failures.get(_failure_key(username, ip))
            until = record.locked_until if record is not None else None
            return until if until is not None and until > self._now() else None

    def record_failure(self, username: str, ip: str) -> datetime | None:
        """Record a failed login and lock exponentially after five failures.

        Args:
            username: Submitted username.
            ip: Client IP address string.

        Returns:
            Lock expiry datetime when the pair is now locked, otherwise None.
        """
        key = _failure_key(username, ip)
        now = self._now()
        with self._lock:
            record = self._failures.pop(key, None)
            if record is None or now - record.last >= _FORGET_AFTER:
                record = _Failures(count=0, last=now)
            record.count += 1
            record.last = now
            if record.count >= _LOCK_AFTER:
                shift = min(record.count - _LOCK_AFTER, 6)
                record.locked_until = now + timedelta(minutes=min(_CAP_MINUTES, 1 << shift))
            evict_oldest(self._failures, lambda old: now - old.last >= _FORGET_AFTER)
            self._failures[key] = record
            return record.locked_until

    def clear(self, username: str, ip: str) -> None:
        """Clear recorded failures and lock state after a successful login.

        Args:
            username: Submitted username.
            ip: Client IP address string.
        """
        with self._lock:
            self._failures.pop(_failure_key(username, ip), None)
