"""Tests of the shared message formats (AG-13)."""
import json
from datetime import datetime, timedelta, timezone
from typing import get_args

import pytest
from pydantic import ValidationError

from backend.schemas import (
    EXPOSED_TOOL_NAMES,
    AuditEvent,
    AuthorizationDecision,
    DecisionStatus,
    ReasonCode,
    SessionRole,
    ToolCall,
    safe_tool_name,
)
from backend.security.auth.users import Role


def _event(**changes):
    values = {
        "timestamp": datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc),
        "request_id": "req-001",
        "action_id": "act-001",
        "actor_id": "alice",
        "session_role": "intern",
        "tool_name": "read_document",
        "resource_id": "private-budget",
        "decision": "DENY",
        "reason_code": "INSUFFICIENT_PERMISSION",
        "signal_type": None,
        "latency_ms": 0.42,
    }
    values.update(changes)
    return AuditEvent(**values)


# --- ToolCall ----------------------------------------------------------------

def test_tool_call_gets_a_unique_action_id():
    first = ToolCall(tool="read_document", arguments={"document_id": "public-roadmap"})
    second = ToolCall(tool="read_document", arguments={"document_id": "public-roadmap"})
    assert first.action_id != second.action_id


def test_unknown_tool_name_is_accepted_so_it_can_be_denied_later():
    call = ToolCall(tool="delete_everything")
    assert call.arguments == {}
    assert safe_tool_name(call.tool) == "unknown"


@pytest.mark.parametrize("bad", [
    {"tool": ""},
    {"tool": "read_document", "arguments": "not a dict"},
    {"tool": "read_document", "role": "manager"},       # extra field refused
])
def test_tool_call_rejects_malformed_input(bad):
    with pytest.raises(ValidationError):
        ToolCall(**bad)


@pytest.mark.parametrize("action_id", ["act-001", "bad id with spaces", ""])
def test_action_id_cannot_come_from_the_model_or_client(action_id):
    with pytest.raises(ValidationError):
        ToolCall(tool="read_document", action_id=action_id)
    with pytest.raises(ValidationError):
        ToolCall.model_validate_json(json.dumps({"tool": "read_document", "action_id": action_id}))


def test_arguments_cannot_be_changed_after_creation():
    call = ToolCall(tool="read_document", arguments={"document_id": "public-roadmap",
                                                     "options": {"pages": [1, 2]}})
    with pytest.raises(TypeError):
        call.arguments["document_id"] = "private-budget"
    with pytest.raises(TypeError):
        call.arguments["options"]["pages"] = [3]
    with pytest.raises(AttributeError):
        call.arguments["options"]["pages"].append(3)
    assert call.arguments["document_id"] == "public-roadmap"


def test_changing_the_original_dict_does_not_change_the_call():
    original = {"document_id": "public-roadmap", "options": {"pages": [1]}}
    call = ToolCall(tool="read_document", arguments=original)
    original["document_id"] = "private-budget"
    original["options"]["pages"].append(2)
    assert call.arguments["document_id"] == "public-roadmap"
    assert call.arguments["options"]["pages"] == (1,)


def test_frozen_arguments_still_serialize_to_json():
    call = ToolCall(tool="read_document", arguments={"document_id": "x", "tags": ["a", "b"]})
    assert json.loads(call.model_dump_json())["arguments"] == {"document_id": "x", "tags": ["a", "b"]}


@pytest.mark.parametrize("arguments", [{"x": {1, 2}}, {"x": object()}, {"x": {1: "a"}}])
def test_arguments_only_accept_json_values(arguments):
    with pytest.raises(ValidationError):
        ToolCall(tool="read_document", arguments=arguments)


def test_tool_call_cannot_be_modified():
    call = ToolCall(tool="list_documents")
    with pytest.raises(ValidationError):
        call.tool = "request_update"


# --- AuthorizationDecision ---------------------------------------------------

@pytest.mark.parametrize("decision, code, allowed", [
    ("ALLOW", "POLICY_ALLOWED", True),
    ("DENY", "INSUFFICIENT_PERMISSION", False),
    ("DENY", "UPDATE_DISABLED", False),
    ("REQUIRE_APPROVAL", "APPROVAL_REQUIRED", False),
])
def test_allowed_is_true_only_for_allow(decision, code, allowed):
    result = AuthorizationDecision(action_id="act-001", decision=decision, reason_code=code)
    assert result.allowed is allowed


@pytest.mark.parametrize("decision, code", [
    ("ALLOW", "INSUFFICIENT_PERMISSION"),
    ("DENY", "POLICY_ALLOWED"),
    ("REQUIRE_APPROVAL", "UPDATE_DISABLED"),
    ("DENY", "APPROVAL_REQUIRED"),
])
def test_contradictory_decisions_are_rejected(decision, code):
    with pytest.raises(ValidationError):
        AuthorizationDecision(action_id="act-001", decision=decision, reason_code=code)


@pytest.mark.parametrize("decision", ["allow", "MAYBE", True, 1])
def test_unknown_decision_values_are_rejected(decision):
    with pytest.raises(ValidationError):
        AuthorizationDecision(action_id="act-001", decision=decision, reason_code="POLICY_ALLOWED")


def test_decision_serializes_to_plain_json():
    result = AuthorizationDecision(
        action_id="act-001",
        decision=DecisionStatus.DENY,
        reason_code=ReasonCode.INSUFFICIENT_PERMISSION,
        reason="Access denied",
    )
    assert json.loads(result.model_dump_json()) == {
        "action_id": "act-001",
        "decision": "DENY",
        "reason_code": "INSUFFICIENT_PERMISSION",
        "reason": "Access denied",
    }


# --- AuditEvent --------------------------------------------------------------

def test_event_round_trips_through_json():
    event = _event()
    again = AuditEvent.model_validate_json(event.model_dump_json())
    assert again == event
    assert set(json.loads(event.model_dump_json())) == {
        "timestamp", "request_id", "action_id", "actor_id", "session_role", "tool_name",
        "resource_id", "decision", "reason_code", "signal_type", "latency_ms",
    }


def test_event_has_no_field_for_prompt_arguments_or_content():
    for field in ("prompt", "arguments", "content"):
        with pytest.raises(ValidationError):
            _event(**{field: "secret text"})


def test_event_timestamp_is_converted_to_utc():
    paris = timezone(timedelta(hours=1))
    event = _event(timestamp=datetime(2026, 12, 8, 10, 0, tzinfo=paris))
    assert event.timestamp == datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)
    assert event.timestamp.utcoffset() == timedelta(0)


@pytest.mark.parametrize("changes", [
    {"timestamp": datetime(2026, 12, 8, 9, 0)},          # no time zone
    {"latency_ms": -1.0},
    {"latency_ms": float("nan")},
    {"latency_ms": float("inf")},
    {"tool_name": "delete_everything"},                  # must be logged as "unknown"
    {"session_role": "root"},
    {"resource_id": "../secrets.txt"},
    {"resource_id": "x" * 65},
])
def test_event_rejects_invalid_values(changes):
    with pytest.raises(ValidationError):
        _event(**changes)


@pytest.mark.parametrize("decision, code", [
    ("ALLOW", "INSUFFICIENT_PERMISSION"),
    ("DENY", "POLICY_ALLOWED"),
    ("REQUIRE_APPROVAL", "UPDATE_DISABLED"),
    ("DENY", "APPROVAL_REQUIRED"),
])
def test_event_with_contradictory_decision_is_rejected(decision, code):
    with pytest.raises(ValidationError):
        _event(decision=decision, reason_code=code)


def test_event_accepts_unknown_tool_and_missing_resource():
    event = _event(tool_name="unknown", resource_id=None, reason_code="UNKNOWN_TOOL")
    assert event.tool_name == "unknown"


# --- Consistency with the rest of the code -----------------------------------

def test_roles_match_the_user_store():
    assert set(get_args(SessionRole)) == set(get_args(Role))


def test_tool_names_match_the_simulation_endpoint():
    from backend.main import SimulateRequest

    assert set(get_args(SimulateRequest.model_fields["tool"].annotation)) == set(EXPOSED_TOOL_NAMES)



def test_event_accepts_admin_session_role():
    assert _event(actor_id="admin", session_role="admin").session_role == "admin"
