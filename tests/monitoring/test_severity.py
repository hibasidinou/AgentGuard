"""Priority levels of the alerts (AG-39)."""
import pytest

from backend.config import ALERT_LEVEL_STEP_COUNTS
from backend.monitoring import severity
from backend.monitoring.alerts import RULES, compute_alerts
from backend.monitoring.severity import LEVELS, RULE_LEVELS, priority_level
from tests.monitoring.test_alerts import event

FIRST, SECOND = ALERT_LEVEL_STEP_COUNTS


@pytest.mark.parametrize("rule, count, level", [
    ("A1", 1, "high"), ("A1", FIRST - 1, "high"), ("A1", FIRST, "critical"), ("A1", 50, "critical"),
    ("A2", 3, "medium"), ("A2", FIRST, "high"), ("A2", SECOND - 1, "high"), ("A2", SECOND, "critical"),
    ("A3", 1, "high"), ("A3", FIRST, "critical"),
    ("A4", 1, "medium"), ("A4", FIRST, "high"), ("A4", SECOND, "high"), ("A4", 500, "high"),
    ("A5", 4, "low"), ("A5", FIRST, "medium"), ("A5", SECOND, "high"), ("A5", 500, "high"),
])
def test_level_table(rule, count, level):
    assert priority_level(rule, count) == level


def test_every_rule_has_levels_and_start_is_not_above_highest():
    assert set(RULE_LEVELS) == set(RULES)
    for start, highest in RULE_LEVELS.values():
        assert LEVELS.index(start) <= LEVELS.index(highest)


def test_level_never_goes_down_when_the_count_grows():
    for rule in RULE_LEVELS:
        levels = [LEVELS.index(priority_level(rule, n)) for n in range(1, 30)]
        assert levels == sorted(levels)


def test_thresholds_come_from_config(monkeypatch):
    monkeypatch.setattr(severity, "ALERT_LEVEL_STEP_COUNTS", (2, 3))
    assert [priority_level("A2", n) for n in (1, 2, 3)] == ["medium", "high", "critical"]


def test_alerts_carry_their_level():
    # 5 refused reads in 5 seconds: A1 and A2, both with 5 events.
    alerts = {a["rule"]: a for a in compute_alerts([event(i) for i in range(FIRST)])}
    assert (alerts["A1"]["severity"], alerts["A1"]["level"]) == ("high", "critical")
    assert (alerts["A2"]["severity"], alerts["A2"]["level"]) == ("medium", "high")


def test_single_abnormal_call_stays_medium():
    alert = compute_alerts([event(code="UNKNOWN_TOOL", tool="export_all", resource=None)])[0]
    assert (alert["rule"], alert["level"]) == ("A4", "medium")


def test_level_does_not_depend_on_the_document():
    # Same count, different documents: same level, and no ID in the alert.
    one = compute_alerts([event(i, resource="private-budget") for i in range(2)])
    other = compute_alerts([event(i, resource="doc-" + "0" * 32) for i in range(2)])
    assert one == other
    assert "private-budget" not in str(one)
