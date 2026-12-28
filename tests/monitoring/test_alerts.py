"""Alert rules A1 to A5 (AG-38, AG-79).

Each rule has a test that triggers it and a test that does not. The events
are built by hand in the AuditEvent format, so no server or LLM is needed.
"""
from datetime import datetime, timedelta, timezone

from backend.agent import runner
from backend.config import (
    ALERT_APPROVAL_REQUESTS_COUNT, ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS,
    ALERT_REPEATED_DENIALS_COUNT, ALERT_REPEATED_DENIALS_WINDOW_SECONDS,
)
from backend.monitoring import audit
from backend.monitoring.alerts import compute_alerts, link_events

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


# --- Link between an event and its alerts (AG-42) ------------------------------

def linked(events):
    links = link_events(events, compute_alerts(events))
    found = [links.get(e["action_id"], {"rules": [], "level": None}) for e in events]
    return [(link["rules"], link["level"]) for link in found]


def test_each_event_is_linked_to_its_rule_and_level():
    events = [allowed(5), event(0), event(200, code="UNKNOWN_TOOL", tool="unknown")]
    assert linked(events) == [([], None), (["A1"], "high"), (["A4"], "medium")]


def test_highest_level_wins_when_an_event_has_several_alerts():
    assert linked([event(s) for s in (0, 10, 20)]) == [(["A1", "A2"], "high")] * 3


def test_a2_links_only_the_denials_of_the_burst():
    fields = {"code": "UNKNOWN_TOOL", "tool": "unknown"}
    events = [event(0, **fields), *(event(1000 + s, **fields) for s in (0, 10, 20)), allowed(1005)]
    assert [rules for rules, _ in linked(events)] == [["A4"], *[["A2", "A4"]] * 3, []]


def test_events_of_another_user_are_not_linked():
    events = [event(s) for s in (0, 10, 20)] + [allowed(5, actor="bob")]
    assert linked(events)[-1] == ([], None)


def test_links_hold_only_rules_and_a_level():
    events = [event(0), allowed(5)]
    assert link_events(events, compute_alerts(events)) == {
        "act-0": {"rules": ["A1"], "level": "high"}}


# --- A5: approval fatigue (AG-79) ----------------------------------------------

def asked(seconds=0, **fields):
    return event(seconds, **{"tool": "delete_document", "decision": "REQUIRE_APPROVAL",
                             "code": "APPROVAL_REQUIRED", **fields})


def limited(seconds=0, **fields):
    return event(seconds, tool="delete_document", code="APPROVAL_LIMIT", **fields)


def test_a5_many_requests_in_a_short_time_raise_an_alert():
    events = [asked(i * 60) for i in range(ALERT_APPROVAL_REQUESTS_COUNT)]
    (alert,) = compute_alerts(events)
    assert (alert["rule"], alert["actor"], alert["count"], alert["level"]) == ("A5", "alice", 5, "medium")
    assert "private-budget" not in str(alert)


def test_a5_fewer_requests_raise_nothing():
    assert rules([asked(i) for i in range(ALERT_APPROVAL_REQUESTS_COUNT - 1)]) == []


def test_a5_requests_spread_over_a_longer_time_raise_nothing():
    gap = ALERT_APPROVAL_REQUESTS_WINDOW_SECONDS // 2
    assert rules([asked(i * gap) for i in range(10)]) == []


def test_a5_counts_each_user_separately():
    assert rules([asked(i, actor=("alice", "bob")[i % 2]) for i in range(8)]) == []


def test_a5_reaching_the_limit_raises_an_alert_at_once():
    events = [asked(0), asked(1), asked(2), limited(3)]
    (alert,) = compute_alerts(events)
    assert (alert["rule"], alert["count"], alert["level"]) == ("A5", 4, "low")


def test_a5_links_only_the_requests_of_the_burst():
    events = [asked(0), asked(5000), asked(5001), asked(5002), limited(5003)]
    assert [found for found, _ in linked(events)] == [[], *[["A5"]] * 4]


# --- A3: change that ran without approval (AG-79) ------------------------------

def unapproved(seconds=0, action_id="act-0", actor="alice"):
    return {"timestamp": event(seconds)["timestamp"], "action_id": action_id,
            "actor_id": actor, "tool": "delete_document"}


def test_a3_change_allowed_without_a_human_is_critical():
    (alert,) = compute_alerts([allowed(tool="request_update")])
    assert (alert["rule"], alert["level"]) == ("A3", "critical")
    assert alert["reason"] == "Modification without approval"


def test_a3_execution_without_approval_is_critical_and_linked_to_its_request():
    events, changes = [asked(0)], [unapproved(5)]
    alerts = compute_alerts(events, changes)
    assert [(a["rule"], a["count"], a["level"]) for a in alerts] == [("A3", 1, "critical")]
    assert link_events(events, alerts, changes) == {"act-0": {"rules": ["A3"], "level": "critical"}}


def test_a3_approved_change_raises_nothing():
    assert compute_alerts([asked(0)], []) == []


def test_a3_bypass_only_concerns_its_own_user():
    alerts = compute_alerts([event(tool="request_update", actor="bob")], [unapproved()])
    assert [(a["actor"], a["level"]) for a in alerts] == [("alice", "critical"), ("bob", "high")]
