"""Eviction for in-memory maps whose keys come from clients."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable

MAX_TRACKED_KEYS = 10_000


def evict_oldest[ValueT](
    entries: OrderedDict[str, ValueT],
    expired: Callable[[ValueT], bool],
    *,
    limit: int = MAX_TRACKED_KEYS,
) -> None:
    """Drop expired entries from the front, and live ones while no slot is free.

    The caller moves an entry to the end when it changes, so the first one is the
    oldest. Each entry is visited once, so a flood of new keys stays cheap.

    Args:
        entries: Map ordered from oldest to newest change.
        expired: Reports whether an entry no longer matters.
        limit: Largest number of entries after the caller adds one.
    """
    while entries:
        oldest = next(iter(entries.values()))
        if len(entries) < limit and not expired(oldest):
            return
        entries.popitem(last=False)
