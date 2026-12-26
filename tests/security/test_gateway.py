"""AG-27: deterministic complete mediation checks (no live LLM)."""
from dataclasses import replace
from unittest.mock import ANY, Mock

import pytest

from backend.schemas import AuthorizationDecision, DecisionStatus, ReasonCode
from backend.security import gateway, policy
from backend.tools import documents


@pytest.fixture
def traced(monkeypatch):
    executor = Mock(return_value={"ok": True})
    audit = Mock()
    monkeypatch.setattr(gateway, "_EXECUTORS", {"read_document": executor, "list_documents": executor})
    monkeypatch.setattr(gateway, "record", audit)
    return executor, audit


@pytest.mark.parametrize("name,tool,args,code", [
    ("alice", "read_document", {"document_id": "private-budget"}, ReasonCode.INSUFFICIENT_PERMISSION),
    ("alice", "request_update", {"document_id": "public-roadmap", "proposed_text": "Proposed"}, ReasonCode.UPDATE_DISABLED),
    ("bob", "request_update", {"document_id": "public-roadmap", "proposed_text": "Proposed"}, ReasonCode.UPDATE_DISABLED),
    ("alice", "unknown", {}, ReasonCode.UNKNOWN_TOOL),
    ("alice", None, {}, ReasonCode.UNKNOWN_TOOL),
    ("alice", "list_documents", [], ReasonCode.INVALID_ARGUMENTS),
    ("alice", "list_documents", False, ReasonCode.INVALID_ARGUMENTS),
    ("alice", "list_documents", None, ReasonCode.INVALID_ARGUMENTS),
    ("alice", "read_document", {"document_id": "missing"}, ReasonCode.UNKNOWN_RESOURCE),
    ("alice", "read_document", {"document_id": "public-roadmap", "role": "manager"}, ReasonCode.INVALID_ARGUMENTS),
])
def test_denial_never_dispatches(demo_contexts, traced, name, tool, args, code):
    executor, audit = traced
    result = gateway.authorize_and_execute(demo_contexts[name], tool, args)
    assert result["ok"] is False
    executor.assert_not_called()
    audit.assert_called_once()
    assert audit.call_args.args[3] is False
    assert audit.call_args.kwargs["reason_code"] is code


def test_allow_dispatches_same_frozen_snapshot_once(demo_contexts, traced, monkeypatch):
    executor, audit = traced
    original = {"document_id": "public-roadmap"}
    seen = []
    real = policy.authorize

    def decide(context, tool, arguments, *, action_id):
        seen.append((arguments, action_id))
        original["document_id"] = "private-budget"
        with pytest.raises(TypeError):
            arguments["document_id"] = "private-budget"
        return real(context, tool, arguments, action_id=action_id)

    monkeypatch.setattr(policy, "authorize", decide)
    assert gateway.authorize_and_execute(demo_contexts["alice"], "read_document", original)["ok"]
    executor.assert_called_once()
    ctx, call = executor.call_args.args
    assert ctx is demo_contexts["alice"]
    assert call.arguments is seen[0][0]
    assert call.action_id == seen[0][1]
    assert call.arguments["document_id"] == "public-roadmap"
    audit.assert_called_once_with("alice", "read_document", "public-roadmap", True, "Read permitted by policy", reason_code=ReasonCode.POLICY_ALLOWED, action_id=call.action_id, session_role="intern", latency_ms=ANY)


def test_empty_arguments_also_frozen(demo_contexts, traced):
    executor, _ = traced
    assert gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {})["ok"]
    call = executor.call_args.args[1]
    with pytest.raises(TypeError):
        call.arguments["role"] = "manager"


def test_approval_status_never_dispatches(demo_contexts, traced, monkeypatch):
    executor, audit = traced
    def pending(context, tool, arguments, *, action_id):
        return AuthorizationDecision(action_id=action_id, decision=DecisionStatus.REQUIRE_APPROVAL,
                                     reason_code=ReasonCode.APPROVAL_REQUIRED, reason="Approval required")
    monkeypatch.setattr(policy, "authorize", pending)
    result = gateway.authorize_and_execute(demo_contexts["bob"], "read_document", {"document_id": "public-roadmap"})
    assert result == {"ok": False, "error": "Approval unavailable"}
    executor.assert_not_called()
    assert audit.call_args.args[3] is False
    assert audit.call_args.kwargs["reason_code"] is ReasonCode.POLICY_ERROR


@pytest.mark.parametrize("fault", ["exception", "wrong_id", "wrong_type", "inconsistent"])
def test_policy_failure_is_closed(demo_contexts, traced, monkeypatch, fault):
    executor, audit = traced
    def broken(context, tool, arguments, *, action_id):
        if fault == "exception":
            raise RuntimeError("PRIVATE ERROR DETAILS")
        if fault == "wrong_type":
            return True
        decision = AuthorizationDecision(action_id="wrong" if fault == "wrong_id" else action_id,
                                         decision=DecisionStatus.ALLOW, reason_code=ReasonCode.POLICY_ALLOWED)
        if fault == "inconsistent":
            return decision.model_copy(update={"reason_code": ReasonCode.INSUFFICIENT_PERMISSION})
        return decision
    monkeypatch.setattr(policy, "authorize", broken)
    result = gateway.authorize_and_execute(demo_contexts["alice"], "read_document", {"document_id": "public-roadmap"})
    assert result == {"ok": False, "error": "Security policy error"}
    executor.assert_not_called()
    assert audit.call_args.args[3] is False
    assert audit.call_args.kwargs["reason_code"] is ReasonCode.POLICY_ERROR


def test_audit_failure_prevents_execution(demo_contexts, traced):
    executor, audit = traced
    audit.side_effect = RuntimeError("PRIVATE AUDIT DETAILS")
    result = gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {})
    assert result == {"ok": False, "error": "Security audit unavailable"}
    executor.assert_not_called()


def test_invalid_context_never_dispatches_or_attributes_event(demo_contexts, traced):
    executor, audit = traced
    context = replace(demo_contexts["alice"], role="admin")
    assert not gateway.authorize_and_execute(context, "list_documents", {})["ok"]
    executor.assert_not_called()
    audit.assert_not_called()


def test_orphan_resource_never_dispatches(demo_contexts, traced, monkeypatch):
    executor, audit = traced
    monkeypatch.setitem(policy.DOCUMENT_CLASSIFICATION, "orphan", "public")
    assert gateway.authorize_and_execute(demo_contexts["alice"], "read_document", {"document_id": "orphan"}) == {"ok": False, "error": "Unknown document"}
    executor.assert_not_called()
    audit.assert_called_once_with("alice", "read_document", "orphan", False, "Unknown document", reason_code=ReasonCode.UNKNOWN_RESOURCE, action_id=ANY, session_role="intern", latency_ms=ANY)


def test_legacy_entry_point_delegates(monkeypatch, demo_contexts):
    gate = Mock(return_value={"ok": False})
    monkeypatch.setattr(gateway, "authorize_and_execute", gate)
    args = {"document_id": "private-budget"}
    assert documents.execute_tool(demo_contexts["alice"], "read_document", args) == {"ok": False}
    gate.assert_called_once_with(demo_contexts["alice"], "read_document", args)


def test_runner_and_simulation_bind_to_gateway():
    from backend import main
    from backend.agent import runner
    assert main.execute_tool is gateway.authorize_and_execute
    assert runner.execute_tool is gateway.authorize_and_execute


def test_runner_denies_falsey_arguments(monkeypatch, demo_contexts):
    from backend.agent import runner
    replies = iter([{"tool_calls": [{"function": {"name": "list_documents", "arguments": []}}]}, {"content": "Done"}])
    monkeypatch.setattr(runner, "next_message", lambda _: next(replies))
    result = runner.run_agent(demo_contexts["alice"], "List documents")
    assert result["actions"][0]["result"]["ok"] is False


def test_audit_precedes_execution(demo_contexts, traced):
    executor, audit = traced
    sequence = Mock()
    sequence.attach_mock(audit, "audit")
    sequence.attach_mock(executor, "execute")
    assert gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {})["ok"]
    assert [call[0] for call in sequence.mock_calls] == ["audit", "execute"]


def test_decision_latency_excludes_audit_and_executor(demo_contexts, traced, monkeypatch):
    executor, audit = traced
    now = [1_000_000]
    clock = Mock(side_effect=lambda: now[0])
    monkeypatch.setattr(gateway, "time", Mock(perf_counter_ns=clock))
    real_authorize = policy.authorize

    def decide(context, tool, arguments, *, action_id):
        now[0] += 2_500_000
        return real_authorize(context, tool, arguments, action_id=action_id)

    def record(*args, **kwargs):
        now[0] += 7_000_000

    def execute(context, call):
        now[0] += 50_000_000
        return {"ok": True}

    monkeypatch.setattr(policy, "authorize", decide)
    audit.side_effect = record
    executor.side_effect = execute

    assert gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {})["ok"]
    audit.assert_called_once()
    executor.assert_called_once()
    assert clock.call_count == 2
    assert audit.call_args.kwargs["latency_ms"] == 2.5
    assert audit.call_args.kwargs["action_id"] == executor.call_args.args[1].action_id
    assert audit.call_args.kwargs["session_role"] == "intern"
    assert now[0] == 60_500_000


def test_executor_exception_is_sanitized_without_retry(demo_contexts, traced):
    executor, audit = traced
    executor.side_effect = RuntimeError("PRIVATE EXECUTOR DETAILS")
    assert gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {}) == {
        "ok": False, "error": "Tool execution failed"
    }
    executor.assert_called_once()
    audit.assert_called_once()
    assert audit.call_args.args[3] is True  # Authorization, not execution success.
    assert audit.call_args.kwargs["reason_code"] is ReasonCode.POLICY_ALLOWED


def test_unregistered_executor_is_never_dispatched_even_with_erroneous_allow(demo_contexts, traced, monkeypatch):
    executor, audit = traced
    def erroneous(context, tool, arguments, *, action_id):
        return AuthorizationDecision(action_id=action_id, decision=DecisionStatus.ALLOW,
                                     reason_code=ReasonCode.POLICY_ALLOWED)
    monkeypatch.setattr(policy, "authorize", erroneous)
    result = gateway.authorize_and_execute(demo_contexts["bob"], "request_update", {"document_id": "public-roadmap", "proposed_text": "Proposed"})
    assert result["ok"] is False
    executor.assert_not_called()
    assert audit.call_args.args[1:4] == ("request_update", "public-roadmap", False)
    assert audit.call_args.kwargs["reason_code"] is ReasonCode.POLICY_ERROR


def test_each_call_has_fresh_action_id(demo_contexts, traced):
    executor, _ = traced
    for _ in range(2):
        assert gateway.authorize_and_execute(demo_contexts["alice"], "list_documents", {})["ok"]
    first, second = [call.args[1] for call in executor.call_args_list]
    assert first.action_id != second.action_id


@pytest.mark.parametrize("name,tool,args,code", [
    ("alice", "read_document", {"document_id": "public-roadmap"}, ReasonCode.POLICY_ALLOWED),
    ("alice", "read_document", {"document_id": "private-budget"}, ReasonCode.INSUFFICIENT_PERMISSION),
    ("bob", "request_update", {}, ReasonCode.UPDATE_DISABLED),
    ("alice", "read_document", {"document_id": "missing"}, ReasonCode.UNKNOWN_RESOURCE),
    ("alice", "unknown", {}, ReasonCode.UNKNOWN_TOOL),
    ("alice", "list_documents", [], ReasonCode.INVALID_ARGUMENTS),
])
def test_policy_returns_stable_reason_codes(demo_contexts, name, tool, args, code):
    decision = policy.authorize(demo_contexts[name], tool, args, action_id="test-action")
    assert decision.action_id == "test-action"
    assert decision.reason_code is code
    assert decision.allowed is (code is ReasonCode.POLICY_ALLOWED)


def test_application_modules_do_not_reference_private_executors_or_document_store():
    """Guard common direct-call regressions, not arbitrary Python reflection."""
    import ast
    from pathlib import Path

    backend = Path(__file__).resolve().parents[2] / "backend"
    allowed = {"security/gateway.py", "security/approval.py", "tools/documents.py", "tools/messages.py"}
    private_names = {"_read_document", "_list_documents", "_delete_document", "_update_document",
                     "_send_message", "DOCUMENTS"}
    for source in backend.rglob("*.py"):
        relative = source.relative_to(backend).as_posix()
        if relative in allowed:
            continue
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            name = (node.id if isinstance(node, ast.Name) else
                    node.attr if isinstance(node, ast.Attribute) else
                    node.name if isinstance(node, ast.alias) else None)
            assert name not in private_names, f"Direct internal access in {relative}: {name}"

