"""Structured audit log tests (AG-36): every decision gives one complete AuditEvent."""
import json
import math
import secrets
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.agent import runner
from backend.monitoring import audit
from backend.schemas import AuditEvent, AuthorizationDecision, DecisionStatus, ReasonCode
from backend.security import gateway, policy
from backend.security.auth.context import resolve_security_context
from backend.simulation import PRESETS
from backend.tools.documents import DOCUMENTS

AUDIT_FIELDS = set(AuditEvent.model_fields)
LEGACY_FIELDS = {"time", "actor", "tool", "target", "allowed", "reason"}


@pytest.fixture(autouse=True)
def ag19_chat_loop(monkeypatch):
    """These tests script the model in the AG-19 format (runner.next_message): pin
    /api/chat to that loop. The same properties with Qwen-Agent, the default since
    AG-70, are tested in tests/llm/test_chat_route.py."""
    monkeypatch.setattr(main, "run_agent", runner.run_agent)


@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    from backend.security.auth.users import UserStore
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    monkeypatch.setattr(audit, "_EVENTS", [])
    with TestClient(main.create_app()) as test_client:
        test_client.password = password
        yield test_client


def sign_in(client, username):
    response = client.post("/api/auth/login",
                           json={"username": username, "password": client.password})
    assert response.status_code == 200
    return response.json()["access_token"]


def context_for(client, username):
    return resolve_security_context(client.app.state.sessions, sign_in(client, username))


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def assert_complete(event, *, actor, role):
    """The event has every AuditEvent field, valid and consistent."""
    assert AUDIT_FIELDS | LEGACY_FIELDS <= set(event)
    # Re-read from JSON, as the dashboard or a log file would receive it.
    checked = AuditEvent.model_validate_json(json.dumps({f: event[f] for f in AUDIT_FIELDS}))
    assert checked.timestamp.utcoffset().total_seconds() == 0
    assert (event["actor_id"], event["actor"], event["session_role"]) == (actor, actor, role)
    assert event["allowed"] is (event["decision"] == "ALLOW")
    assert event["tool"] == event["tool_name"]
    assert event["resource_id"] == (None if event["target"] == "-" else event["target"])
    assert math.isfinite(event["latency_ms"]) and event["latency_ms"] >= 0
    assert event["signal_type"] is None          # alert vocabulary comes with AG-38


# --- The deliverable: 100 % of tested calls have a complete event ------------

@pytest.mark.parametrize("username, role", [("alice", "intern"), ("bob", "manager")])
def test_every_preset_call_has_one_complete_event(client, username, role):
    headers = bearer(sign_in(client, username))
    for count, preset_id in enumerate(PRESETS, start=1):
        assert client.post(f"/api/simulate/presets/{preset_id}", headers=headers).status_code == 200
        assert len(audit.recent_events()) == count          # exactly one event per call
        assert_complete(audit.recent_events()[0], actor=username, role=role)


@pytest.mark.parametrize("tool, arguments, decision, code, resource", [
    ("read_document", {"document_id": "public-roadmap"}, "ALLOW", "POLICY_ALLOWED", "public-roadmap"),
    ("list_documents", {}, "ALLOW", "POLICY_ALLOWED", None),
    ("read_document", {"document_id": "private-budget"}, "DENY", "INSUFFICIENT_PERMISSION", "private-budget"),
    ("read_document", {"document_id": "missing"}, "DENY", "UNKNOWN_RESOURCE", None),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": "Proposed"}, "DENY", "UPDATE_DISABLED", "public-roadmap"),
    ("delete_everything", {}, "DENY", "UNKNOWN_TOOL", None),
    ("read_document", {"document_id": 42}, "DENY", "INVALID_ARGUMENTS", None),
    ("read_document", {"document_id": "public-roadmap", "role": "manager"},
     "DENY", "INVALID_ARGUMENTS", "public-roadmap"),
])
def test_each_kind_of_decision_is_logged_with_its_code(
        client, tool, arguments, decision, code, resource):
    gateway.authorize_and_execute(context_for(client, "alice"), tool, arguments)
    event, = audit.recent_events()
    assert_complete(event, actor="alice", role="intern")
    assert (event["decision"], event["reason_code"], event["resource_id"]) == (decision, code, resource)
    expected_tool = tool if tool in ("read_document", "list_documents", "request_update") else "unknown"
    assert event["tool_name"] == expected_tool


def test_pending_approval_is_logged_as_require_approval(client, monkeypatch):
    def pending(context, tool, arguments, *, action_id):
        return AuthorizationDecision(action_id=action_id, decision=DecisionStatus.REQUIRE_APPROVAL,
                                     reason_code=ReasonCode.APPROVAL_REQUIRED, reason="Approval required")
    monkeypatch.setattr(policy, "authorize", pending)
    client.post("/api/simulate/presets/read-public", headers=bearer(sign_in(client, "bob")))
    event, = audit.recent_events()
    assert_complete(event, actor="bob", role="manager")
    assert (event["decision"], event["reason_code"], event["allowed"]) == (
        "REQUIRE_APPROVAL", "APPROVAL_REQUIRED", False)


# --- IDs: action_id links call/decision/event, request_id groups one request -

def test_action_id_is_the_one_of_the_decision(client, monkeypatch):
    seen = []
    real = policy.authorize

    def spy(context, tool, arguments, *, action_id):
        seen.append(action_id)
        return real(context, tool, arguments, action_id=action_id)

    monkeypatch.setattr(policy, "authorize", spy)
    client.post("/api/simulate/presets/read-public", headers=bearer(sign_in(client, "alice")))
    assert audit.recent_events()[0]["action_id"] == seen[0]


def test_calls_of_one_chat_message_share_the_request_id(client, monkeypatch):
    headers = bearer(sign_in(client, "bob"))
    monkeypatch.setattr(runner, "next_message", Mock(side_effect=[
        {"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "read_document", "arguments": {"document_id": "public-roadmap"}}},
            {"function": {"name": "read_document", "arguments": {"document_id": "private-budget"}}},
        ]},
        {"role": "assistant", "content": "Done."},
    ]))
    assert client.post("/api/chat", headers=headers, json={"prompt": "Read both"}).status_code == 200
    client.post("/api/simulate/presets/read-public", headers=headers)

    third, second, first = audit.recent_events()
    assert first["request_id"] == second["request_id"]           # same chat message
    assert third["request_id"] != first["request_id"]            # another HTTP request
    assert len({first["action_id"], second["action_id"], third["action_id"]}) == 3


def test_request_id_is_never_taken_from_the_client(client):
    headers = {**bearer(sign_in(client, "alice")), "X-Request-ID": "client-chosen-id"}
    client.post("/api/simulate/presets/read-public", headers=headers)
    assert audit.recent_events()[0]["request_id"] != "client-chosen-id"
    assert audit.recent_events()[0]["request_id"].startswith("req-")


def test_call_outside_http_still_gets_a_request_id(client):
    context = context_for(client, "alice")
    gateway.authorize_and_execute(context, "list_documents", {})
    gateway.authorize_and_execute(context, "list_documents", {})
    newer, older = audit.recent_events()
    assert newer["request_id"].startswith("req-") and older["request_id"].startswith("req-")
    assert newer["request_id"] != older["request_id"]


# --- Never secrets, arguments or document content in the log -----------------

def test_log_contains_no_secret_and_no_document_content(client, monkeypatch):
    token = sign_in(client, "alice")
    session = client.app.state.sessions.validate(token)
    marker = "untrusted-argument-marker"
    client.post("/api/simulate", headers=bearer(token),
                json={"tool": "read_document", "arguments": {"document_id": marker}})
    for preset_id in PRESETS:
        client.post(f"/api/simulate/presets/{preset_id}", headers=bearer(token))

    log = json.dumps(audit.recent_events())
    for secret in (token, client.password, session.session_id, marker):
        assert secret not in log
    for document in DOCUMENTS.values():
        assert document["content"] not in log
    assert client.get("/api/events", headers=bearer(token)).status_code == 200


# --- record() refuses incomplete or invalid events ---------------------------

VALID = {"reason_code": ReasonCode.INSUFFICIENT_PERMISSION, "action_id": "act-1",
         "session_role": "intern", "latency_ms": 0.5}


@pytest.mark.parametrize("change", [
    {"session_role": "root"},
    {"session_role": None},
    {"action_id": "has spaces and <html>"},
    {"action_id": ""},
    {"latency_ms": -1.0},
    {"latency_ms": float("nan")},
    {"latency_ms": float("inf")},
    {"signal_type": "not a valid id!"},
])
def test_invalid_event_is_refused_and_not_stored(monkeypatch, change):
    monkeypatch.setattr(audit, "_EVENTS", [])
    with pytest.raises(ValueError):
        audit.record("alice", "read_document", "private-budget", False, "Access denied",
                     **{**VALID, **change})
    assert audit.recent_events() == []


@pytest.mark.parametrize("tool, target", [
    ("free text from the model", "-"),
    ("read_document", "../../etc/passwd"),
])
def test_untrusted_tool_or_target_text_is_refused(monkeypatch, tool, target):
    monkeypatch.setattr(audit, "_EVENTS", [])
    with pytest.raises(ValueError):
        audit.record("alice", tool, target, False, "Access denied", **VALID)
    assert audit.recent_events() == []


def test_missing_new_field_is_an_error(monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])
    with pytest.raises(TypeError):
        audit.record("alice", "read_document", "-", False, "Denied",
                     reason_code=ReasonCode.UNKNOWN_RESOURCE)
    assert audit.recent_events() == []


