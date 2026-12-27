"""Alert rules A1 to A5 (AG-38, AG-79).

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
  modifications disabled), or a change that ran without a valid approval
  (AG-79). The second case never happens in normal use: it means that the
  approval was bypassed, so the alert is critical at once.
- A4 abnormal call: unknown tool, unknown document ID or invalid arguments.
- A5 approval fatigue (AG-79): one user gets at least
  ALERT_APPROVAL_REQUESTS_COUNT approval requests within
  ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS, or reaches the limit of pending
  requests. The limit itself is enforced by backend/security/approval.py.

Each alert groups the matching events of one user for one rule, with how
many there are and when the first and last happened. ``severity`` is the
rule's own level; ``level`` is the priority once repeats are counted (AG-39).

A change that ran without approval is found in two places: an ``ALLOW``
decision for a modification tool in the audit events (these tools must always
wait for a human), and the ``unapproved`` list, read from the approval log by
``approval_log.executions_without_approval()``.
"""
from datetime import datetime, timedelta

from backend.config import (
    ALERT_APPROVAL_REQUESTS_COUNT,
    ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS,
    ALERT_REPEATED_DENIALS_COUNT,
    ALERT_REPEATED_DENIALS_WINDOW_SECONDS,
)
from backend.monitoring.severity import (
    LEVELS, RULE_LEVELS, UNAPPROVED_CHANGE_LEVEL, priority_level,
)
from backend.schemas import DecisionStatus, ReasonCode

# Tools that change data. Names that the gateway does not know yet are
# harmless here: they are logged as "unknown" and never match.
MODIFICATION_TOOLS = frozenset({"request_update", "edit_document", "delete_document"})

_ALLOW = DecisionStatus.ALLOW.value
_DENY = DecisionStatus.DENY.value
_REQUIRE_APPROVAL = DecisionStatus.REQUIRE_APPROVAL.value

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
        ("A5", "Too many approval requests"),
    )
}
_UNAPPROVED_REASON = "Modification without approval"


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


def _ran_without_approval(event: dict) -> bool:
    """A modification that the gateway let run directly, without a human."""
    return event.get("decision") == _ALLOW and event.get("tool_name") in MODIFICATION_TOOLS


def is_a3(event: dict) -> bool:
    """A3: a modification tool that was denied, or that ran without approval."""
    return _ran_without_approval(event) or (
        _is_denied(event)
        and event.get("tool_name") in MODIFICATION_TOOLS
        and event.get("reason_code") in _MODIFICATION_CODES
    )


def is_a4(event: dict) -> bool:
    """A4: unknown tool, unknown document ID or invalid arguments."""
    return _is_denied(event) and event.get("reason_code") in _ABNORMAL_CODES


def _limit_reached(event: dict) -> bool:
    return _is_denied(event) and event.get("reason_code") == ReasonCode.APPROVAL_LIMIT.value


def is_a5(event: dict) -> bool:
    """A5: an approval request, or one refused because too many are pending."""
    return event.get("decision") == _REQUIRE_APPROVAL or _limit_reached(event)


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


def _burst(times: list[datetime], seconds: int, is_enough) -> list[datetime] | None:
    """Biggest group that fits in the time window and that ``is_enough`` accepts."""
    window = timedelta(seconds=seconds)
    times = sorted(times)
    best: list[datetime] = []
    start = 0
    for end, current in enumerate(times):
        # Move the start forward until the group fits in the window.
        while current - times[start] > window:
            start += 1
        group = times[start:end + 1]
        if len(group) > len(best) and is_enough(group):
            best = group
    return best or None


def _repeated_denials(times: list[datetime]) -> list[datetime] | None:
    return _burst(times, ALERT_REPEATED_DENIALS_WINDOW_SECONDS,
                  lambda group: len(group) >= ALERT_REPEATED_DENIALS_COUNT)


def _approval_fatigue(times: list[datetime], limits: list[datetime]) -> list[datetime] | None:
    """Too many requests in the window, or the limit reached (``limits``) in it."""
    return _burst(times, ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS,
                  lambda group: len(group) >= ALERT_APPROVAL_REQUESTS_COUNT
                  or any(group[0] <= limit <= group[-1] for limit in limits))


def _with_unapproved(events: list[dict], unapproved) -> list[dict]:
    """Add the changes of the approval log that ran without approval, as events.

    They are given the shape of an ``ALLOW`` event, so the A3 rule treats both
    sources the same way.
    """
    return [*events, *({
        "timestamp": row["timestamp"], "action_id": row["action_id"],
        "actor_id": row["actor_id"], "tool_name": row["tool"], "decision": _ALLOW,
    } for row in unapproved)]


def compute_alerts(events: list[dict], unapproved=()) -> list[dict]:
    """Return the alerts raised by these audit events (in any order).

    ``unapproved`` holds the changes that ran without a valid approval, from
    ``approval_log.executions_without_approval()``.

    The result is sorted by rule, then by user name, so it is the same every
    time for the same events.
    """
    alerts = []
    for rule, matches in (("A1", is_a1), ("A4", is_a4)):
        for actor, times in _group_by_actor(events, matches).items():
            alerts.append(_alert(rule, actor, times))
    changes = _with_unapproved(events, unapproved)
    bypassed = _group_by_actor(changes, _ran_without_approval)
    for actor, times in _group_by_actor(changes, is_a3).items():
        alert = _alert("A3", actor, times)
        if actor in bypassed:
            alert.update(level=UNAPPROVED_CHANGE_LEVEL, reason=_UNAPPROVED_REASON)
        alerts.append(alert)
    for actor, times in _group_by_actor(events, _is_denied).items():
        burst = _repeated_denials(times)
        if burst:
            alerts.append(_alert("A2", actor, burst))
    limits = _group_by_actor(events, _limit_reached)
    for actor, times in _group_by_actor(events, is_a5).items():
        burst = _approval_fatigue(times, limits.get(actor, []))
        if burst:
            alerts.append(_alert("A5", actor, burst))
    return sorted(alerts, key=lambda alert: (alert["rule"], alert["actor"]))


def link_events(events: list[dict], alerts: list[dict], unapproved=()) -> dict[str, dict]:
    """Which alerts each event belongs to, by ``action_id`` (AG-42).

    ``alerts`` must come from ``compute_alerts`` on these same arguments. The
    dashboard therefore never has to apply the rules itself. Each linked event
    has ``rules`` (for example ["A1", "A2"]) and ``level``, the highest level
    of these alerts. An event without an alert is not in the result.

    For A2 and A5, only the events inside the reported burst are linked. A
    change that ran without approval is linked to the event of its request.
    """
    by_key = {(alert["rule"], alert["actor"]): alert for alert in alerts}
    unapproved_ids = {row["action_id"] for row in unapproved}
    links = {}
    for event in events:
        found = []
        for rule, matches in (("A1", is_a1), ("A2", _is_denied), ("A3", is_a3),
                              ("A4", is_a4), ("A5", is_a5)):
            alert = by_key.get((rule, event.get("actor_id")))
            bypassed = rule == "A3" and event["action_id"] in unapproved_ids
            if alert is None or not (matches(event) or bypassed):
                continue
            if rule in ("A2", "A5") and not (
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
