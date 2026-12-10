"""Structured audit log of security decisions (AG-36, control C6).

Every decision of the security gateway produces exactly one event in the
AG-13 ``AuditEvent`` format (backend/schemas.py): request and action IDs,
canonical actor, server-side role, known tool name or "unknown", registered
resource or nothing, three-state decision, reason code, signal type and the
time the decision took.

The event never contains prompts, tool arguments, document content, tokens,
passwords or session IDs: every field is either a fixed vocabulary or a
short identifier checked by the AuditEvent model before anything is stored.

The log stays in memory for the demo (persistence is AG-37). The older
fields (time, actor, tool, target, allowed, reason) are kept next to the
AuditEvent fields so the current dashboard and alert keep working.
"""
import uuid
from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone

from backend.config import (
    ALERT_RECENT_EVENTS_WINDOW,
    ALERT_REPEATED_DENIALS_COUNT,
    AUDIT_MAX_EVENTS_IN_MEMORY,
)
from backend.schemas import AuditEvent, DecisionStatus, ReasonCode

_EVENTS: list[dict] = []

# ID of the HTTP request being handled, set by backend/main.py. All the tool
# calls of one chat message therefore share the same request_id.
_REQUEST_ID: ContextVar[str | None] = ContextVar("agentguard_request_id", default=None)


def new_request_id() -> str:
    return f"req-{uuid.uuid4().hex}"


@contextmanager
def request_scope():
    """Give every event logged inside this block the same new request_id."""
    token = _REQUEST_ID.set(new_request_id())
    try:
        yield
    finally:
        _REQUEST_ID.reset(token)


def _decision_from_code(code: ReasonCode) -> DecisionStatus:
    # Exact, not a guess: AG-13 ties ALLOW to POLICY_ALLOWED and
    # REQUIRE_APPROVAL to APPROVAL_REQUIRED; every other code is a denial.
    if code is ReasonCode.POLICY_ALLOWED:
        return DecisionStatus.ALLOW
    if code is ReasonCode.APPROVAL_REQUIRED:
        return DecisionStatus.REQUIRE_APPROVAL
    return DecisionStatus.DENY


def record(
    actor_id: str, tool: str, target: str, allowed: bool, reason: str,
    *, reason_code: ReasonCode, action_id: str, session_role: str, latency_ms: float,
    signal_type: str | None = None,
) -> dict:
    """Validate and store one decision. Raises ValueError if it is invalid.

    ``allowed`` means "the tool may run now" (only ALLOW); it must agree with
    ``reason_code``. ``target`` is a registered document ID, or "-" if none.
    Nothing is stored when the event is invalid, and the gateway then refuses
    to run the tool.
    """
    if not isinstance(reason_code, ReasonCode):
        raise ValueError("Invalid audit reason code")
    if allowed is not (reason_code is ReasonCode.POLICY_ALLOWED):
        raise ValueError("Inconsistent audit decision and reason code")
    if session_role is None:
        # The gateway only logs for a signed-in user, so the role is always known.
        raise ValueError("Missing session role")
    structured = AuditEvent(
        timestamp=datetime.now(timezone.utc),
        request_id=_REQUEST_ID.get() or new_request_id(),
        action_id=action_id,
        actor_id=actor_id,
        session_role=session_role,
        tool_name=tool,
        resource_id=None if target == "-" else target,
        decision=_decision_from_code(reason_code),
        reason_code=reason_code,
        signal_type=signal_type,
        latency_ms=latency_ms,
    ).model_dump(mode="json")
    event = {
        **structured,
        # Older fields, still read by the dashboard and the alert below.
        "time": structured["timestamp"],
        "actor": actor_id,
        "tool": tool,
        "target": target,
        "allowed": allowed,
        "reason": reason,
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
