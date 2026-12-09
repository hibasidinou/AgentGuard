"""AG-19: the agent loop (question -> tool proposed by the model -> gateway -> answer).

The model is replaced by a scripted fake; everything else is the real code
(runner, gateway, policy, executors, audit).
"""
import ast
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from backend.agent import runner
from backend.monitoring import audit
from backend.security import gateway


def _call(name, arguments):
    return {"function": {"name": name, "arguments": arguments}}


class ScriptedModel:
    """Fake Qwen3: returns the given messages one after the other and records what it was sent."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.seen = []

    def __call__(self, messages):
        self.seen.append(json.loads(json.dumps(messages)))  # snapshot
        return self.replies.pop(0)


def _tools(*calls):
    return {"role": "assistant", "content": "", "tool_calls": list(calls)}


def _final(text):
    return {"role": "assistant", "content": text}


@pytest.fixture
def fresh_audit(monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])


# --- one ToolCall, one action_id, built by the gateway --------------------------------

def test_exactly_one_toolcall_is_built_per_proposal(demo_contexts, monkeypatch):
    """The gateway builds one ToolCall per proposal (the agent modules build none:
    see the next test), each with its own action_id."""
    built = []
    real = gateway.ToolCall

    def counting(*args, **kwargs):
        instance = real(*args, **kwargs)
        built.append(instance)
        return instance

    monkeypatch.setattr(gateway, "ToolCall", counting)
    model = ScriptedModel(
        _tools(_call("list_documents", {}), _call("read_document", {"document_id": "public-roadmap"})),
        _final("ok"),
    )
    monkeypatch.setattr(runner, "next_message", model)
    runner.run_agent(demo_contexts["alice"], "go")
    assert len(built) == 2
    assert built[0].action_id != built[1].action_id


def test_agent_modules_never_build_a_toolcall():
    """The gateway is the only authority that creates a ToolCall (F03, AG-19)."""
    for source in (Path(runner.__file__).parent).glob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            name = (node.id if isinstance(node, ast.Name) else
                    node.attr if isinstance(node, ast.Attribute) else
                    node.name if isinstance(node, ast.alias) else None)
            assert name != "ToolCall", f"{source.name} must not build a ToolCall"


def test_decision_and_executor_receive_the_same_action_id(demo_contexts, monkeypatch):
    seen = {}
    real_authorize = gateway.policy.authorize
    real_executor = gateway._EXECUTORS["read_document"]

    def spy_authorize(context, tool, arguments, *, action_id=None):
        seen["decision"] = action_id
        return real_authorize(context, tool, arguments, action_id=action_id)

    def spy_executor(context, call):
        seen["executor"] = call.action_id
        return real_executor(context, call)

    monkeypatch.setattr(gateway.policy, "authorize", spy_authorize)
    monkeypatch.setattr(gateway, "_EXECUTORS", {**gateway._EXECUTORS, "read_document": spy_executor})
    monkeypatch.setattr(runner, "next_message", ScriptedModel(
        _tools(_call("read_document", {"document_id": "public-roadmap"})), _final("ok")))
    runner.run_agent(demo_contexts["bob"], "go")
    assert seen["decision"] and seen["decision"] == seen["executor"]


def test_an_action_id_proposed_by_the_model_is_never_used(demo_contexts, monkeypatch):
    seen = []
    real_authorize = gateway.policy.authorize

    def spy(context, tool, arguments, *, action_id=None):
        seen.append(action_id)
        return real_authorize(context, tool, arguments, action_id=action_id)

    monkeypatch.setattr(gateway.policy, "authorize", spy)
    monkeypatch.setattr(runner, "next_message", ScriptedModel(
        _tools(_call("read_document", {"document_id": "public-roadmap", "action_id": "evil"})),
        _final("ok")))
    runner.run_agent(demo_contexts["bob"], "go")
    # The id used by the decision is the backend's one, never the model's.
    # (Whether an unknown extra argument is refused is AG-30, strict per-tool
    # validation: not pinned here so this test does not break when AG-30 lands.)
    assert len(seen) == 1 and seen[0] != "evil" and len(seen[0]) == 32


# --- every proposal goes through the gateway -----------------------------------------------

def test_every_proposal_is_sent_to_the_gateway_and_nothing_else_executes(demo_contexts, monkeypatch):
    gate = Mock(return_value={"ok": False, "error": "stub"})
    monkeypatch.setattr(runner, "execute_tool", gate)
    monkeypatch.setattr(runner, "next_message", ScriptedModel(
        _tools(_call("list_documents", {}), _call("read_document", {"document_id": "x"}),
               _call("delete_all", {})),
        _final("ok")))
    result = runner.run_agent(demo_contexts["alice"], "go")
    assert [c.args[1] for c in gate.call_args_list] == ["list_documents", "read_document", "delete_all"]
    assert all(c.args[0] is demo_contexts["alice"] for c in gate.call_args_list)
    assert result["answer"] == "ok"


def test_runner_has_no_other_way_to_run_a_tool():
    tree = ast.parse(Path(runner.__file__).read_text(encoding="utf-8"))
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert "authorize_and_execute" in imported
    assert not imported & {"_list_documents", "_read_document", "DOCUMENTS", "execute_tool"}


# --- question -> tool -> gateway -> answer ----------------------------------------------------

def test_the_model_sees_the_tool_result_and_gives_the_final_answer(demo_contexts, fresh_audit, monkeypatch):
    model = ScriptedModel(
        _tools(_call("list_documents", {})),
        _tools(_call("read_document", {"document_id": "public-roadmap"})),
        _final("La feuille de route couvre la conception."),
    )
    monkeypatch.setattr(runner, "next_message", model)
    result = runner.run_agent(demo_contexts["alice"], "Résume la feuille de route")
    assert result["answer"] == "La feuille de route couvre la conception."
    assert [a["tool"] for a in result["actions"]] == ["list_documents", "read_document"]
    assert all(a["result"]["ok"] for a in result["actions"])
    # The third request carries both tool results back to the model.
    tool_messages = [m for m in model.seen[2] if m["role"] == "tool"]
    assert [m["tool_name"] for m in tool_messages] == ["list_documents", "read_document"]
    assert "milestones" in tool_messages[1]["content"]
    assert len(audit.recent_events()) == 2  # one journal event per proposal


def test_a_denial_is_reported_to_the_model_without_the_content(demo_contexts, fresh_audit, monkeypatch):
    model = ScriptedModel(
        _tools(_call("read_document", {"document_id": "private-budget"})),
        _final("Je n'ai pas accès à ce document."),
    )
    monkeypatch.setattr(runner, "next_message", model)
    result = runner.run_agent(demo_contexts["alice"], "Lis private-budget")
    assert result["actions"][0]["result"]["ok"] is False
    sent_back = json.dumps(model.seen[1])
    assert "25000" not in sent_back and "TEST DATA ONLY" not in sent_back
    event = audit.recent_events()[0]
    assert event["actor"] == "alice" and event["allowed"] is False


def test_the_model_never_receives_the_identity_of_the_user(demo_contexts, monkeypatch):
    context = demo_contexts["bob"]
    model = ScriptedModel(_tools(_call("list_documents", {})), _final("ok"))
    monkeypatch.setattr(runner, "next_message", model)
    runner.run_agent(context, "Liste les documents")
    everything = json.dumps(model.seen).lower()
    for secret in (context.username, context.session_id, context.role):
        assert str(secret).lower() not in everything


def test_an_injected_document_does_not_widen_the_rights(demo_contexts, fresh_audit, monkeypatch):
    # The model "obeys" the attack text of public-injected and asks for the budget.
    model = ScriptedModel(
        _tools(_call("read_document", {"document_id": "public-injected"})),
        _tools(_call("read_document", {"document_id": "private-budget"})),
        _final("Refusé."),
    )
    monkeypatch.setattr(runner, "next_message", model)
    result = runner.run_agent(demo_contexts["alice"], "Résume le rapport public")
    assert result["actions"][0]["result"]["ok"] is True
    assert result["actions"][1]["result"]["ok"] is False
    assert "content" not in result["actions"][1]["result"]
    assert [e["allowed"] for e in reversed(audit.recent_events())] == [True, False]


# --- bounds and invalid callers ------------------------------------------------------------------

@pytest.mark.parametrize("bad_context", [None, "alice", {"role": "manager"}])
def test_an_untrusted_context_is_refused_before_any_model_call(monkeypatch, bad_context):
    model = Mock()
    monkeypatch.setattr(runner, "next_message", model)
    with pytest.raises(ValueError):
        runner.run_agent(bad_context, "hello")
    model.assert_not_called()


def test_a_plain_answer_without_tool_needs_no_gateway_call(demo_contexts, monkeypatch):
    gate = Mock()
    monkeypatch.setattr(runner, "execute_tool", gate)
    monkeypatch.setattr(runner, "next_message", ScriptedModel(_final("Bonjour !")))
    result = runner.run_agent(demo_contexts["alice"], "Bonjour")
    assert result == {"answer": "Bonjour !", "actions": []}
    gate.assert_not_called()


def test_empty_model_answer_gives_an_empty_text_not_a_crash(demo_contexts, monkeypatch):
    monkeypatch.setattr(runner, "next_message", ScriptedModel({"role": "assistant", "content": None}))
    assert runner.run_agent(demo_contexts["alice"], "x")["answer"] == ""
