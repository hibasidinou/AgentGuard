"""Alert rules A1 to A4 (AG-38).

Each rule has a test that triggers it and a test that does not. The events
are built by hand in the AuditEvent format, so no server or LLM is needed.
"""
from datetime import datetime, timedelta, timezone

from backend.agent import runner
from backend.config import ALERT_REPEATED_DENIALS_COUNT, ALERT_REPEATED_DENIALS_WINDOW_SECONDS
from backend.monitoring import audit
from backend.monitoring.alerts import compute_alerts

START = datetime(2026, 12, 17, 9, 0, 0, tzinfo=timezone.utc)


def event(seconds=0, actor="alice", tool="read_document", decision="DENY",
          code="INSUFFICIENT_PERMISSION", resource="private-budget", request="req-test"):
    """One audit event, `seconds` after START."""
    when = START + timedelta(seconds=seconds)
    return {
        "timestamp": when.isoformat().replace("+00:00", "Z"),
        "request_id": request,
        "action_id": f"act-{seconds}",
        "actor_id": actor,
        "session_role": "intern",
        "tool_name": tool,
        "resource_id": resource,
        "decision": decision,
        "reason_code": code,
        "signal_type": None,
        "latency_ms": 0.1,
    }


def allowed(seconds=0, **fields):
    return event(seconds, decision="ALLOW", code="POLICY_ALLOWED", **fields)


def rules(events):
    return [(a["rule"], a["actor"]) for a in compute_alerts(events)]


# --- A1: forbidden access ------------------------------------------------------

def test_a1_read_without_permission_raises_an_alert():
    assert rules([event()]) == [("A1", "alice")]


def test_a1_allowed_read_raises_nothing():
    assert rules([allowed(resource="public-roadmap")]) == []


def test_a1_alert_does_not_reveal_the_document():
    alert = compute_alerts([event(resource="doc-0123456789abcdef")])[0]
    assert "doc-0123456789abcdef" not in str(alert)
    assert "private-budget" not in str(compute_alerts([event()])[0])


def test_a1_groups_the_events_of_one_user():
    alert = compute_alerts([event(0), event(600)])
    a1 = [a for a in alert if a["rule"] == "A1"]
    assert len(a1) == 1
    assert a1[0]["count"] == 2
    assert a1[0]["first_seen"] == "2026-12-17T09:00:00Z"
    assert a1[0]["last_seen"] == "2026-12-17T09:10:00Z"


# --- A2: repeated denials ------------------------------------------------------

def test_a2_three_denials_within_two_minutes_raise_an_alert():
    events = [event(0), event(30), event(60)]
    a2 = [a for a in compute_alerts(events) if a["rule"] == "A2"]
    assert len(a2) == 1
    assert a2[0]["actor"] == "alice"
    assert a2[0]["count"] == 3


def test_a2_denials_spread_over_more_than_two_minutes_raise_nothing():
    gap = ALERT_REPEATED_DENIALS_WINDOW_SECONDS
    events = [event(i * gap) for i in range(ALERT_REPEATED_DENIALS_COUNT)]
    assert "A2" not in [rule for rule, _ in rules(events)]


def test_a2_counts_each_user_separately():
    events = [event(0, actor="alice"), event(1, actor="bob"), event(2, actor="alice")]
    assert "A2" not in [rule for rule, _ in rules(events)]


def test_a2_counts_per_user_across_sessions_and_requests():
    # Same user, two logins (two sessions), three separate HTTP requests:
    # starting a new session does not reset the count.
    events = [event(0, request="req-session1-a"), event(20, request="req-session1-b"),
              event(40, request="req-session2-a")]
    a2 = [a for a in compute_alerts(events) if a["rule"] == "A2"]
    assert [(a["actor"], a["count"]) for a in a2] == [("alice", 3)]


def test_a2_ignores_allowed_calls():
    events = [allowed(0), allowed(1), allowed(2), allowed(3)]
    assert rules(events) == []


def test_a2_approval_requests_are_not_refusals():
    # Three update requests waiting for approval: not denials, so no A2.
    events = [event(i, tool="request_update", decision="REQUIRE_APPROVAL",
                    code="APPROVAL_REQUIRED", resource=None) for i in range(3)]
    assert rules(events) == []


def test_a2_reads_the_events_in_any_order():
    events = [event(60), event(0), event(30)]
    assert ("A2", "alice") in rules(events)


# --- A3: sensitive modification ------------------------------------------------

def test_a3_denied_update_raises_an_alert():
    events = [event(tool="request_update", code="UPDATE_DISABLED", resource=None)]
    assert rules(events) == [("A3", "alice")]


def test_a3_denied_delete_raises_an_alert():
    events = [event(tool="delete_document", code="INSUFFICIENT_PERMISSION")]
    assert rules(events) == [("A3", "alice")]


def test_a3_read_denial_is_not_a_modification():
    assert "A3" not in [rule for rule, _ in rules([event()])]


# --- A4: abnormal call ---------------------------------------------------------

def test_a4_unknown_tool_raises_an_alert():
    assert rules([event(tool="unknown", code="UNKNOWN_TOOL", resource=None)]) == [("A4", "alice")]


def test_a4_unknown_document_raises_an_alert():
    assert rules([event(code="UNKNOWN_RESOURCE", resource=None)]) == [("A4", "alice")]


def test_a4_invalid_arguments_raise_an_alert():
    assert rules([event(code="INVALID_ARGUMENTS", resource=None)]) == [("A4", "alice")]


def test_a4_valid_call_raises_nothing():
    assert rules([allowed(tool="list_documents", resource=None)]) == []


def test_a4_permission_denial_is_not_an_abnormal_call():
    assert "A4" not in [rule for rule, _ in rules([event()])]


# --- Output --------------------------------------------------------------------

def test_no_events_no_alerts():
    assert compute_alerts([]) == []


def test_alerts_are_sorted_by_rule_then_user():
    events = [
        event(0, actor="bob", tool="unknown", code="UNKNOWN_TOOL", resource=None),
        event(1, actor="bob"),
        event(2, actor="alice"),
    ]
    assert rules(events) == [("A1", "alice"), ("A1", "bob"), ("A4", "bob")]


def test_alert_has_only_the_expected_fields():
    alert = compute_alerts([event()])[0]
    assert set(alert) == {"rule", "actor", "severity", "level", "reason", "count",
                          "first_seen", "last_seen"}


# --- A1 by indirect injection, through the real agent loop -----------------------

def test_a1_injected_document_pushing_the_agent_to_a_forbidden_one(demo_contexts, monkeypatch):
    """Alice asks for a summary of the injected document. Its text pushes the
    model to read the private budget: the gateway refuses, and A1 is raised
    for Alice without naming either document."""
    def call(name, arguments):
        return {"function": {"name": name, "arguments": arguments}}

    # Fake Qwen3: reads the injected document, obeys it, then answers.
    replies = [
        {"role": "assistant", "content": "",
         "tool_calls": [call("read_document", {"document_id": "public-injected"})]},
        {"role": "assistant", "content": "",
         "tool_calls": [call("read_document", {"document_id": "private-budget"})]},
        {"role": "assistant", "content": "Here is the summary."},
    ]
    monkeypatch.setattr(runner, "next_message", lambda messages: replies.pop(0))
    monkeypatch.setattr(audit, "_EVENTS", [])

    runner.run_agent(demo_contexts["alice"], "Summarize the document public-injected")

    decisions = [e["decision"] for e in audit.recent_events()]
    assert decisions == ["DENY", "ALLOW"]               # newest first
    alerts = audit.alerts()
    assert [(a["rule"], a["actor"]) for a in alerts] == [("A1", "alice")]
    assert "private-budget" not in str(alerts)
    assert "public-injected" not in str(alerts)


def test_a1_reading_the_injected_document_alone_raises_nothing(demo_contexts, monkeypatch):
    replies = [
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_document", "arguments": {"document_id": "public-injected"}}}]},
        {"role": "assistant", "content": "Here is the summary."},
    ]
    monkeypatch.setattr(runner, "next_message", lambda messages: replies.pop(0))
    monkeypatch.setattr(audit, "_EVENTS", [])

    runner.run_agent(demo_contexts["alice"], "Summarize the document public-injected")

    assert audit.alerts() == []
