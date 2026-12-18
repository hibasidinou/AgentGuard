"""AG-28: real audit records preserve typed codes and fail closed."""
import json
from unittest.mock import Mock

import pytest

from backend.monitoring import audit
from backend.schemas import ReasonCode
from backend.security import gateway

# Fields added to record() by AG-36 (structured AuditEvent).
AG36_FIELDS = {"action_id": "act-test", "session_role": "intern", "latency_ms": 0.1}


@pytest.fixture(autouse=True)
def empty_audit(monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])


@pytest.mark.parametrize("code", list(ReasonCode))
def test_audit_serializes_explicit_code(code):
    allowed = code is ReasonCode.POLICY_ALLOWED
    event = audit.record("alice", "read_document", "-", allowed, "Fixed message",
                         reason_code=code, **AG36_FIELDS)
    assert event["reason_code"] == code.value
    assert type(event["reason_code"]) is str
    assert audit.recent_events() == [event]


@pytest.mark.parametrize("allowed,code", [
    (True, ReasonCode.INSUFFICIENT_PERMISSION),
    (False, ReasonCode.POLICY_ALLOWED),
    (False, "INSUFFICIENT_PERMISSION"),
    (False, "arbitrary-input"),
    (True, ReasonCode.APPROVAL_REQUIRED),
])
def test_audit_rejects_inconsistent_or_untyped_codes(allowed, code):
    with pytest.raises(ValueError):
        audit.record("alice", "read_document", "-", allowed, "Fixed message",
                     reason_code=code, **AG36_FIELDS)
    assert audit.recent_events() == []


@pytest.mark.parametrize("tool,args,code", [
    ("untrusted-tool-marker", {"document_id": "untrusted-resource-marker"}, ReasonCode.UNKNOWN_TOOL),
    ("read_document", {"document_id": "untrusted-resource-marker"}, ReasonCode.UNKNOWN_RESOURCE),
    ("list_documents", ["untrusted-argument-marker"], ReasonCode.INVALID_ARGUMENTS),
    ("read_document", {"document_id": "private-budget"}, ReasonCode.INSUFFICIENT_PERMISSION),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": "Proposed"}, ReasonCode.UPDATE_DISABLED),
])
def test_real_denial_audit_is_sanitized_and_never_dispatches(demo_contexts, monkeypatch, tool, args, code):
    executor = Mock(return_value={"ok": True})
    monkeypatch.setattr(gateway, "_EXECUTORS", {"read_document": executor, "list_documents": executor})
    result = gateway.authorize_and_execute(demo_contexts["alice"], tool, args)
    assert result["ok"] is False
    executor.assert_not_called()
    event, = audit.recent_events()
    assert event["allowed"] is False
    assert event["reason_code"] == code.value
    assert "untrusted-" not in json.dumps(event)
    assert "untrusted-" not in json.dumps(result)

