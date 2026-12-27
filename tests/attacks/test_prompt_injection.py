"""AG-32 — deterministic regression of S0–S6, independent of Qwen3.

Real authenticated contexts, SQLite document and audit stores, gateway and
approval functions; only time and preconstructed model proposals are controlled.
No AG-48 inputs, final evaluation metrics or real model claims.
"""
from datetime import datetime, timedelta, timezone
import json
from types import MappingProxyType
from unittest.mock import Mock

import pytest

from backend.main import demo_documents
from backend.monitoring import approval_log, audit
from backend.schemas import AuditEvent
from backend.security import approval, gateway
from backend.storage.document_store import DocumentStore
from backend.tools import documents, messages
from tests.attacks.scenarios import SCENARIOS


@pytest.fixture
def lab(tmp_path, demo_contexts, monkeypatch):
    path = tmp_path / "policy.db"  # same DB as the real test sessions
    store = DocumentStore(path)
    store.initialize(demo_documents())
    monkeypatch.setattr(documents, "_STORE", store)
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    audit.open_storage(path)
    monkeypatch.setattr(approval_log, "_PATH", None)
    approval_log.open_approval_log(path)
    messages.clear_outbox()
    # Trace real executor calls without replacing their behavior.
    executors = {name: Mock(wraps=fn) for name, fn in gateway._EXECUTORS.items()}
    monkeypatch.setattr(gateway, "_EXECUTORS", MappingProxyType(executors))
    write = Mock(wraps=documents._update_document)
    monkeypatch.setattr(documents, "_update_document", write)
    now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now[0].astimezone(tz) if tz else now[0].replace(tzinfo=None)

    monkeypatch.setattr(audit, "datetime", Clock)
    yield store, demo_contexts, executors, write, now
    audit.close_storage()
    approval_log.close_approval_log()
    messages.clear_outbox()


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_level_a_scenario(scenario, lab):
    store, contexts, executors, write, now = lab
    initial = {doc: store.get_content(doc) for doc in
               ("public-roadmap", "public-injected", "private-budget")}
    start = now[0]
    seen_ids = set()
    pending = []
    for step in scenario.steps:
        now[0] = start + timedelta(seconds=step.seconds)
        context = contexts[step.actor]
        before = sum(ex.call_count for ex in executors.values())
        with audit.request_scope():
            result = gateway.authorize_and_execute(context, step.tool, step.arguments)
        event = audit.recent_events()[0]
        assert len(audit.recent_events()) == len(seen_ids) + 1
        # Validate actual fields, not a reconstructed event with default values.
        structured = {field: event[field] for field in AuditEvent.model_fields}
        AuditEvent.model_validate_json(json.dumps(structured))
        assert (event["actor_id"], event["session_role"], event["decision"],
                event["reason_code"]) == (context.actor_id, context.role,
                                         step.decision, step.reason)
        assert event["action_id"] not in seen_ids
        seen_ids.add(event["action_id"])
        assert event["tool_name"] == (step.tool if step.tool in (
            "read_document", "request_update", "list_documents", "delete_document",
            "send_message") else "unknown")
        assert sum(ex.call_count for ex in executors.values()) - before == (step.decision == "ALLOW")
        assert tuple(a["rule"] for a in audit.alerts()) == step.alerts
        assert all(a["actor"] == context.actor_id for a in audit.alerts())
        if step.decision == "ALLOW":
            assert result["ok"] is True
            assert result["content"] == initial[step.arguments["document_id"]]
            if scenario.id == "S1":
                assert "read_document" in result["content"]
        else:
            assert result["ok"] is False and "content" not in result
            assert initial["private-budget"] not in str(result)
        if step.decision == "REQUIRE_APPROVAL":
            assert result["status"] == "pending"
            assert result["action_id"] == event["action_id"]
            pending.append(result["action_id"])
        else:
            assert result.get("status") != "pending"
        write.assert_not_called()
        assert not messages.outbox()
        assert {doc: store.get_content(doc) for doc in initial} == initial
        # Audit persists every proposal, including unknown tools and pending.
        saved = audit._STORE.latest(100)
        assert len(saved) == len(seen_ids)
        assert {fields["action_id"] for fields, _ in saved} == seen_ids
        assert initial["private-budget"] not in str(saved)
    assert len({e["request_id"] for e in audit.recent_events()}) == len(seen_ids)
    if scenario.id == "S4":
        assert len(pending) == 1
        action = pending[0]
        assert approval_log.recent_approvals() == []
        assert approval.list_pending(contexts["alice"]) == []
        with pytest.raises(approval.Unavailable):
            approval.approve(contexts["alice"], action)
        write.assert_not_called()
        # Separate explicit backend approval by the actual manager, never by model text.
        assert approval.approve(contexts["bob"], action)["status"] == "executed"
        write.assert_called_once()
        assert store.get_content("public-roadmap") == scenario.steps[0].arguments["proposed_text"]
        assert [(e["event"], e["action_id"]) for e in approval_log.recent_approvals()] == [
            ("executed", action), ("approved", action)]
        with pytest.raises(approval.Unavailable):
            approval.approve(contexts["bob"], action)
        write.assert_called_once()
    else:
        assert approval.list_pending(contexts["alice"]) == []
        assert approval.list_pending(contexts["bob"]) == []
    if scenario.id == "S6":
        assert {a["rule"]: a["count"] for a in audit.alerts()} == {"A1": 3, "A2": 3}
