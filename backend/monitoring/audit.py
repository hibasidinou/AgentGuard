"""In-memory audit trail for demonstrations (not persistent or tamper-proof)."""
from collections import Counter
from datetime import datetime, timezone

from backend.schemas import ReasonCode
from backend.config import (
    ALERT_RECENT_EVENTS_WINDOW,
    ALERT_REPEATED_DENIALS_COUNT,
    AUDIT_MAX_EVENTS_IN_MEMORY,
)

_EVENTS: list[dict] = []


def record(
    actor_id: str, tool: str, target: str, allowed: bool, reason: str,
    *, reason_code: ReasonCode,
) -> dict:
    """Store the explicit AG-13 code with legacy fields (AG-28).

    The Boolean means immediate execution is permitted, not operation success.
    Full three-state AuditEvent migration remains AG-36.
    """
    if not isinstance(reason_code, ReasonCode):
        raise ValueError("Invalid audit reason code")
    if allowed is not (reason_code is ReasonCode.POLICY_ALLOWED):
        raise ValueError("Inconsistent audit decision and reason code")
    event = {
        "time": datetime.now(timezone.utc).isoformat(),
        "actor": actor_id,
        "tool": tool,
        "target": target,
        "allowed": allowed,
        "reason": reason,
        "reason_code": reason_code.value,
    }
    _EVENTS.append(event)
    del _EVENTS[:-AUDIT_MAX_EVENTS_IN_MEMORY]
    return event


def recent_events() -> list[dict]:
    return list(reversed(_EVENTS))


def alerts() -> list[dict]:
    """Flag actors with repeated blocked operations among the recent events.

    Thresholds come from backend/config.py (default: 3 denials in the
    last 20 events).
    """
    recent = _EVENTS[-ALERT_RECENT_EVENTS_WINDOW:]
    blocked = Counter(e["actor"] for e in recent if not e["allowed"])
    return [
        {"actor": actor, "severity": "medium", "reason": "Repeated blocked actions", "count": count}
        for actor, count in blocked.items()
        if count >= ALERT_REPEATED_DENIALS_COUNT
    ]
