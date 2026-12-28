"""Findings and diffs of report entries, without a database."""

from __future__ import annotations

from datetime import date

import pytest

from forseti.models import Deviation
from forseti.reports.diff import compute_diff
from forseti.reports.findings import (
    CatalogLookup,
    DeviationInput,
    GuardrailSnapshot,
    parse_deviation_entry,
    serialize_threshold_value,
    summarize_findings,
)

_TODAY = date(2026, 12, 15)
_ENTRY: dict[str, object] = {
    "id": "PY-TEST-002",
    "key": "coverage",
    "org_default": 95,
    "repo_value": 90.5,
    "why": "legacy module",
    "owner": "team",
    "epic": "COV-001",
    "approved_by": "lead",
    "review": "2027-06-30",
    "details": "remediation planned",
}
_OPTIONAL = ("key", "org_default", "repo_value", "approved_by", "details")


def _row(row_id: int, **changes: str) -> Deviation:
    fields = {
        "gid": "PY-TEST-002",
        "key": "coverage",
        "org_default": "95",
        "repo_value": "90",
        "why": "legacy",
        "owner": "team",
        "epic": "COV-001",
        "approved_by": "lead",
        "details": "none",
    } | changes
    return Deviation(id=row_id, review=date(2027, 6, 30), findings=[], **fields)


def test_report_entry_is_read_field_by_field() -> None:
    """Every field lands in its own place, and an absent optional one is None."""
    full = DeviationInput(
        gid="PY-TEST-002",
        key="coverage",
        org_default="95",
        repo_value="90.5",
        why="legacy module",
        owner="team",
        epic="COV-001",
        approved_by="lead",
        review=date(2027, 6, 30),
        details="remediation planned",
    )
    assert parse_deviation_entry(_ENTRY) == full
    short = parse_deviation_entry({k: v for k, v in _ENTRY.items() if k not in _OPTIONAL})
    assert (short.key, short.org_default, short.repo_value) == (None, None, None)
    assert (short.approved_by, short.details) == (None, None)


@pytest.mark.parametrize(
    ("value", "text"),
    [(None, None), (True, "true"), (False, "false"), (95, "95"), (95.0, "95"), (0.5, "0.5")]
    + [(" a ", "a"), (["b", "a"], '["b","a"]'), ({"b": 1, "a": 2}, '{"a":2,"b":1}')],
)
def test_threshold_text(value: object, text: str | None) -> None:
    """Equal values have one spelling, so 95 and 95.0 do not count as a deviation."""
    assert serialize_threshold_value(value) == text


def test_default_comes_from_the_rule_and_then_from_the_pack() -> None:
    """The rule's own value wins, and rules that disagree give no answer."""
    values = {("python", "own"): {"A": "1", "B": "2"}, ("python", "shared"): {"B": "3", "C": "3"}}
    catalog = CatalogLookup(guardrails={}, thresholds=values)
    rule = GuardrailSnapshot(gid="A", pack_dir="python", deprecated=False)
    other = GuardrailSnapshot(gid="Z", pack_dir="python", deprecated=False)
    assert catalog.expected_default(rule, "own") == "1"
    assert catalog.expected_default(other, "own") is None
    assert catalog.expected_default(rule, "shared") == "3"
    assert catalog.expected_default(rule, "missing") is None


def test_findings_are_counted() -> None:
    """Counts add up over all entries and are sorted by code."""
    counts = summarize_findings([["b", "a"], ["b"], []])
    assert list(counts.items()) == [("a", 1), ("b", 2)]


def test_diff_names_what_changed() -> None:
    """Repeated entries are compared one by one, and each changed field is named."""
    before = [_row(1), _row(2, why="second"), _row(3, gid="CI-002")]
    after = [_row(4, repo_value="80", owner="new"), _row(5, why="second"), _row(6, gid="SH-001")]
    added, removed, changed = compute_diff(before, after, _TODAY)
    assert [item.gid for item in added] == ["SH-001"]
    assert [item.gid for item in removed] == ["CI-002"]
    assert [(item.gid, item.key, item.changed_fields) for item in changed] == [
        ("PY-TEST-002", "coverage", ["repo_value", "owner"])
    ]
    assert (changed[0].before.id, changed[0].after.id) == (1, 4)


@pytest.mark.parametrize("field", ["org_default", "why", "epic", "approved_by", "details"])
def test_diff_sees_each_field(field: str) -> None:
    """A change of a single field is enough."""
    _, _, changed = compute_diff([_row(1)], [_row(2, **{field: "other"})], _TODAY)
    assert [item.changed_fields for item in changed] == [[field]]
