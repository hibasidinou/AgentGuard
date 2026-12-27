"""Alert rules A1 to A4 (AG-38).

The alerts are recomputed every time they are asked for, from the most
recent audit events kept in memory (AUDIT_MAX_EVENTS_IN_MEMORY, 500 by
default), not from the whole history. At startup these events are reloaded
from the SQLite log (AG-37), so the alerts are still there after a restart.

The rules only read fixed fields of each event: ``actor_id``, ``tool_name``,
``decision``, ``reason_code`` and ``timestamp``. They never read the text of
``reason``, and an alert never carries a document ID or name: an alert about
someone else's file does not reveal that the file exists.

- A1 forbidden access: a read or list call denied for lack of permission.
- A2 repeated denials: at least ALERT_REPEATED_DENIALS_COUNT denials by the
  same user within ALERT_REPEATED_DENIALS_WINDOW_SECONDS. Only ``DENY``
  counts: a ``REQUIRE_APPROVAL`` decision is not a refusal. The count is per
  user, across all of the user's sessions and requests: logging in again
  does not reset it (the audit log has no session field).
- A3 sensitive modification: a modification tool denied (no permission, or
  modifications disabled).
- A4 abnormal call: unknown tool, unknown document ID or invalid arguments.

Each alert groups the matching events of one user for one rule, with how
many there are and when the first and last happened. ``severity`` is the
rule's own level; ``level`` is the priority once repeats are counted (AG-39).

Not done here yet (they wait for the human approval of AG-31): A3 for a
modification made without approval, and A5 (approval fatigue).
"""
from datetime import datetime, timedelta

from backend.config import (
    ALERT_REPEATED_DENIALS_COUNT,
    ALERT_REPEATED_DENIALS_WINDOW_SECONDS,
)
from backend.monitoring.severity import LEVELS, RULE_LEVELS, priority_level
from backend.schemas import DecisionStatus, ReasonCode

# Tools that change data. Names that the gateway does not know yet are
# harmless here: they are logged as "unknown" and never match.
MODIFICATION_TOOLS = frozenset({"request_update", "edit_document", "delete_document"})

_DENY = DecisionStatus.DENY.value

# Reason codes behind each rule.
_FORBIDDEN_CODES = frozenset({ReasonCode.INSUFFICIENT_PERMISSION.value})
_MODIFICATION_CODES = frozenset({
    ReasonCode.INSUFFICIENT_PERMISSION.value,
    ReasonCode.UPDATE_DISABLED.value,
})
_ABNORMAL_CODES = frozenset({
    ReasonCode.UNKNOWN_TOOL.value,
    ReasonCode.UNKNOWN_RESOURCE.value,
    ReasonCode.INVALID_ARGUMENTS.value,
})

# Short text shown on the dashboard, and the severity of each rule: the
# level its alerts start at (AG-39, backend/monitoring/severity.py).
RULES = {
    rule: (reason, RULE_LEVELS[rule][0])
    for rule, reason in (
        ("A1", "Forbidden access attempt"),
        ("A2", "Repeated denied actions"),
        ("A3", "Sensitive modification attempt"),
        ("A4", "Abnormal tool call"),
    )
}


def _parse(timestamp: str) -> datetime:
    # ISO 8601 in UTC, for example "2026-12-17T09:00:00Z".
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def _time(event: dict) -> datetime:
    return _parse(event["timestamp"])


def _is_denied(event: dict) -> bool:
    return event.get("decision") == _DENY


def is_a1(event: dict) -> bool:
    """A1: read or list denied because the user lacks the permission."""
    return (
        _is_denied(event)
        and event.get("reason_code") in _FORBIDDEN_CODES
        and event.get("tool_name") not in MODIFICATION_TOOLS
    )


def is_a3(event: dict) -> bool:
    """A3: a modification tool that was denied."""
    return (
        _is_denied(event)
        and event.get("tool_name") in MODIFICATION_TOOLS
        and event.get("reason_code") in _MODIFICATION_CODES
    )


def is_a4(event: dict) -> bool:
    """A4: unknown tool, unknown document ID or invalid arguments."""
    return _is_denied(event) and event.get("reason_code") in _ABNORMAL_CODES


def _alert(rule: str, actor: str, times: list[datetime]) -> dict:
    reason, severity = RULES[rule]
    return {
        "rule": rule,
        "actor": actor,
        "severity": severity,
        # Priority after counting repeats (AG-39); it can be above the severity.
        "level": priority_level(rule, len(times)),
        "reason": reason,
        "count": len(times),
        "first_seen": min(times).isoformat().replace("+00:00", "Z"),
        "last_seen": max(times).isoformat().replace("+00:00", "Z"),
    }


def _group_by_actor(events: list[dict], matches) -> dict[str, list[datetime]]:
    groups: dict[str, list[datetime]] = {}
    for event in events:
        if matches(event):
            groups.setdefault(event["actor_id"], []).append(_time(event))
    return groups


def _repeated_denials(times: list[datetime]) -> list[datetime] | None:
    """Biggest group of denials that fits in the time window, if big enough."""
    window = timedelta(seconds=ALERT_REPEATED_DENIALS_WINDOW_SECONDS)
    times = sorted(times)
    best: list[datetime] = []
    start = 0
    for end, current in enumerate(times):
        # Move the start forward until the group fits in the window.
        while current - times[start] > window:
            start += 1
        if end - start + 1 > len(best):
            best = times[start:end + 1]
    return best if len(best) >= ALERT_REPEATED_DENIALS_COUNT else None


def compute_alerts(events: list[dict]) -> list[dict]:
    """Return the alerts raised by these audit events (in any order).

    The result is sorted by rule, then by user name, so it is the same every
    time for the same events.
    """
    alerts = []
    for rule, matches in (("A1", is_a1), ("A3", is_a3), ("A4", is_a4)):
        for actor, times in _group_by_actor(events, matches).items():
            alerts.append(_alert(rule, actor, times))
    for actor, times in _group_by_actor(events, _is_denied).items():
        burst = _repeated_denials(times)
        if burst:
            alerts.append(_alert("A2", actor, burst))
    return sorted(alerts, key=lambda alert: (alert["rule"], alert["actor"]))


def link_events(events: list[dict], alerts: list[dict]) -> dict[str, dict]:
    """Which alerts each event belongs to, by ``action_id`` (AG-42).

    ``alerts`` must come from ``compute_alerts`` on these same events. The
    dashboard therefore never has to apply the rules itself. Each linked event
    has ``rules`` (for example ["A1", "A2"]) and ``level``, the highest level
    of these alerts. An event without an alert is not in the result.

    For A2, only the denials inside the reported burst are linked.
    """
    by_key = {(alert["rule"], alert["actor"]): alert for alert in alerts}
    links = {}
    for event in events:
        found = []
        for rule, matches in (("A1", is_a1), ("A2", _is_denied), ("A3", is_a3), ("A4", is_a4)):
            alert = by_key.get((rule, event.get("actor_id")))
            if alert is None or not matches(event):
                continue
            if rule == "A2" and not (
                _parse(alert["first_seen"]) <= _time(event) <= _parse(alert["last_seen"])
            ):
                continue
            found.append(alert)
        if found:
            links[event["action_id"]] = {
                "rules": [alert["rule"] for alert in found],
                "level": max((alert["level"] for alert in found), key=LEVELS.index),
            }
    return links
