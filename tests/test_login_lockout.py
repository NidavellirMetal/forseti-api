"""A lockout hits the client that guesses, not the owner of the account."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import Engine, select

from forseti.auth.service import (
    LoginDeps,
    attempt_login,
    create_user,
    find_user,
    open_session,
    resolve_user,
)
from forseti.auth.throttle import LoginThrottle
from forseti.bounded import MAX_TRACKED_KEYS
from forseti.db import make_session_factory
from forseti.models import SessionRow
from forseti.oidc.rate_limit import SlidingWindowLimiter
from tests.conftest import build_test_settings

_NOW = datetime(2026, 12, 27, tzinfo=UTC)
_PASSWORD = "alice-password-123"


def test_remote_guesses_do_not_lock_out_the_owner(clean_db: Engine, tmp_path: Path) -> None:
    """After an attacker is locked, the owner still signs in from another address."""
    deps = LoginDeps(
        settings=build_test_settings(tmp_path),
        throttle=LoginThrottle(lambda: _NOW),
        now=lambda: _NOW,
    )
    with make_session_factory(clean_db)() as db:
        create_user(db, username="alice", display_name="A", password=_PASSWORD)
        for _ in range(6):
            answer = attempt_login(db, deps, username="alice", password="guess", ip="203.0.113.9")
        assert answer == "locked"
        # The right password does not help the attacker's address either.
        assert (
            attempt_login(db, deps, username="ALICE", password=_PASSWORD, ip="203.0.113.9")
            == "locked"
        )
        owner = attempt_login(db, deps, username="alice", password=_PASSWORD, ip="192.168.1.20")
        assert not isinstance(owner, str)


def test_one_ipv6_network_is_one_client() -> None:
    """Addresses of the same /64 share both limits. Another /64 does not."""
    throttle = LoginThrottle(lambda: _NOW)
    for host in range(5):
        assert not throttle.ip_blocked(f"2001:db8::{host + 1}")
        throttle.record_failure("alice", f"2001:db8::{host + 1}")
    assert throttle.ip_blocked("2001:db8::ffff")
    assert throttle.locked_until("alice", "2001:db8::ffff") is not None
    assert not throttle.ip_blocked("2001:db8:0:1::1")
    assert throttle.locked_until("alice", "2001:db8:0:1::1") is None


def test_maps_stay_bounded_under_a_flood() -> None:
    """New client keys push out the oldest ones."""
    throttle = LoginThrottle(lambda: _NOW)
    limiter = SlidingWindowLimiter(limit=1, window_seconds=60.0, monotonic=lambda: 0.0)
    for number in range(MAX_TRACKED_KEYS + 50):
        throttle.ip_blocked(f"client-{number}")
        limiter.check(f"client-{number}")
    assert throttle.tracked_clients() == limiter.tracked_keys() == MAX_TRACKED_KEYS
    assert limiter.check("client-0")[0]
    assert not limiter.check(f"client-{MAX_TRACKED_KEYS + 49}")[0]


def test_expired_clients_are_forgotten() -> None:
    """Buckets outside their window leave the map at the next call."""
    clock = [_NOW]
    ticks = [0.0]
    throttle = LoginThrottle(lambda: clock[0])
    limiter = SlidingWindowLimiter(limit=1, window_seconds=60.0, monotonic=lambda: ticks[0])
    for number in range(3):
        throttle.ip_blocked(f"client-{number}")
        limiter.check(f"client-{number}")
    clock[0] += timedelta(minutes=2)
    ticks[0] = 120.0
    assert not throttle.ip_blocked("fresh") and limiter.check("fresh")[0]
    assert throttle.tracked_clients() == limiter.tracked_keys() == 1


def test_a_zero_limit_blocks_every_request() -> None:
    """A limit of zero answers without a recorded hit."""
    limiter = SlidingWindowLimiter(limit=0, window_seconds=60.0, monotonic=lambda: 0.0)
    assert limiter.check("client") == (False, 1)


def test_last_seen_is_written_at_most_every_five_minutes(clean_db: Engine, tmp_path: Path) -> None:
    """Reads do not write to the session row unless the stamp is old."""
    settings = build_test_settings(tmp_path)
    with make_session_factory(clean_db)() as db:
        create_user(db, username="alice", display_name="A", password=_PASSWORD)
        user = find_user(db, "alice")
        assert user is not None
        token, _ = open_session(db, settings, user, _NOW)
        seen: list[datetime] = []
        for minutes in (4, 5, 9, 10):
            assert resolve_user(db, settings, token, _NOW + timedelta(minutes=minutes)) is not None
            db.expire_all()
            row = db.scalars(select(SessionRow)).one()
            seen.append(row.last_seen_at)
    assert [(stamp - _NOW).seconds // 60 for stamp in seen] == [0, 5, 5, 10]
