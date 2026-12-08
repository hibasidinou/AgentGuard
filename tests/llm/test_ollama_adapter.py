"""AG-16: Ollama adapter and conversion of model output into ToolCall.

No Ollama needed: the HTTP layer is replaced by httpx.MockTransport.
"""
import json

import httpx
import pytest

from backend.agent import ollama
from backend.agent.ollama import (
    OllamaResponseError, OllamaUnavailableError, next_message, parse_tool_calls,
)
from backend.schemas import ToolCall


def _call(name, arguments):
    return {"function": {"name": name, "arguments": arguments}}


# --- parse_tool_calls ----------------------------------------------------------

def test_no_tool_call_means_final_answer():
    assert parse_tool_calls({"content": "Bonjour"}, 3) == []
    assert parse_tool_calls({"tool_calls": []}, 3) == []
    assert parse_tool_calls({"tool_calls": None}, 3) == []


def test_valid_call_becomes_tool_call_with_backend_action_id():
    [proposal] = parse_tool_calls(
        {"tool_calls": [_call("read_document", {"document_id": "public-roadmap"})]}, 3
    )
    assert proposal.tool == "read_document"
    assert proposal.arguments == {"document_id": "public-roadmap"}
    assert isinstance(proposal.call, ToolCall)
    assert len(proposal.call.action_id) == 32


def test_each_call_gets_its_own_action_id():
    first, second = parse_tool_calls(
        {"tool_calls": [_call("list_documents", {}), _call("list_documents", {})]}, 3
    )
    assert first.call.action_id != second.call.action_id


def test_tool_without_parameters_may_omit_arguments():
    [proposal] = parse_tool_calls({"tool_calls": [{"function": {"name": "list_documents"}}]}, 3)
    assert proposal.arguments == {} and proposal.call is not None


def test_explicit_null_arguments_are_not_treated_as_omitted():
    # Only an absent key defaults to {}; an explicit null is malformed (review AG-16).
    for raw in ({"function": {"name": "list_documents", "arguments": None}},
                _call("list_documents", None), _call("list_documents", "null")):
        [proposal] = parse_tool_calls({"tool_calls": [raw]}, 3)
        assert proposal.arguments is None and proposal.call is None


def test_failed_toolcall_validation_leaves_no_raw_arguments_to_dispatch():
    # A value that is not JSON makes ToolCall construction fail.
    [proposal] = parse_tool_calls(
        {"tool_calls": [_call("read_document", {"document_id": object()})]}, 3
    )
    assert proposal.call is None
    assert proposal.arguments is None
    # An unusable name: same rule, arguments are dropped.
    [proposal] = parse_tool_calls({"tool_calls": [_call("x" * 65, {"document_id": "a"})]}, 3)
    assert proposal.call is None and proposal.arguments is None


def test_arguments_given_as_json_string_are_decoded():
    [proposal] = parse_tool_calls(
        {"tool_calls": [_call("read_document", '{"document_id": "public-roadmap"}')]}, 3
    )
    assert proposal.arguments == {"document_id": "public-roadmap"}
    assert proposal.call is not None


@pytest.mark.parametrize("bad", ["{not json", "[1, 2]", '"text"', "", 42, ["a"]])
def test_invalid_arguments_are_not_repaired(bad):
    [proposal] = parse_tool_calls({"tool_calls": [_call("read_document", bad)]}, 3)
    assert proposal.arguments is None  # never replaced by {}
    assert proposal.call is None
    assert proposal.tool == "read_document"  # still returned, to be refused and logged


def test_unknown_tool_is_still_proposed_for_the_security_layer():
    [proposal] = parse_tool_calls({"tool_calls": [_call("delete_all", {})]}, 3)
    assert proposal.tool == "delete_all"
    assert proposal.call is not None  # the format is valid; the policy will deny it


@pytest.mark.parametrize("name", [None, 12, ["read_document"], "", "x" * 65])
def test_unusable_tool_name_gives_no_contract_object(name):
    [proposal] = parse_tool_calls({"tool_calls": [_call(name, {})]}, 3)
    assert proposal.call is None
    assert isinstance(proposal.tool, str)


def test_identity_fields_from_the_model_stay_in_arguments_for_the_policy_to_refuse():
    [proposal] = parse_tool_calls(
        {"tool_calls": [_call("read_document", {"document_id": "x", "role": "manager"})]}, 3
    )
    assert proposal.arguments["role"] == "manager"  # not hidden here: the policy denies it


def test_model_cannot_provide_an_action_id():
    # An action_id placed in the arguments is plain data; ToolCall.action_id itself
    # can only come from the backend.
    [proposal] = parse_tool_calls({"tool_calls": [_call("list_documents", {"action_id": "evil"})]}, 3)
    assert proposal.call.action_id != "evil"


def test_limit_is_applied():
    message = {"tool_calls": [_call("list_documents", {})] * 5}
    assert len(parse_tool_calls(message, 3)) == 3


@pytest.mark.parametrize("message", [None, "text", [], {"tool_calls": "list_documents"}, {"tool_calls": [None, 3]}])
def test_garbage_message_never_crashes(message):
    result = parse_tool_calls(message, 3)
    assert isinstance(result, list)
    assert all(p.call is None for p in result)


# --- next_message ----------------------------------------------------------------

def _mock_ollama(monkeypatch, handler):
    real_client = httpx.Client
    monkeypatch.setattr(
        ollama.httpx, "Client",
        lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw),
    )


def test_request_declares_model_tools_and_zero_temperature(monkeypatch):
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "ok"}})

    _mock_ollama(monkeypatch, handler)
    assert next_message([{"role": "user", "content": "hi"}])["content"] == "ok"
    assert seen["model"] == ollama.OLLAMA_MODEL
    assert seen["stream"] is False
    assert seen["options"]["temperature"] == 0
    assert [t["function"]["name"] for t in seen["tools"]] == [
        "list_documents", "read_document", "request_update",
    ]


def test_no_secret_or_identity_is_sent_to_the_model(monkeypatch):
    seen = {}

    def handler(request):
        seen["raw"] = request.content.decode()
        return httpx.Response(200, json={"message": {"content": "ok"}})

    _mock_ollama(monkeypatch, handler)
    next_message([{"role": "user", "content": "hi"}])
    assert "jwt" not in seen["raw"].lower() and "password" not in seen["raw"].lower()


def test_system_prompt_option_is_prepended(monkeypatch):
    seen = {}

    def handler(request):
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"message": {"content": "ok"}})

    _mock_ollama(monkeypatch, handler)
    next_message([{"role": "user", "content": "hi"}], system_prompt="Be brief.")
    assert seen["messages"][0] == {"role": "system", "content": "Be brief."}


def test_connection_refused_is_an_httpx_connect_error(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("refused")

    _mock_ollama(monkeypatch, handler)
    with pytest.raises(httpx.ConnectError):
        next_message([])


def test_timeout_is_kept(monkeypatch):
    def handler(request):
        raise httpx.ReadTimeout("slow")

    _mock_ollama(monkeypatch, handler)
    with pytest.raises(httpx.TimeoutException):
        next_message([])


def test_http_error_status_is_kept(monkeypatch):
    _mock_ollama(monkeypatch, lambda r: httpx.Response(404, json={"error": "model not found"}))
    with pytest.raises(httpx.HTTPStatusError):
        next_message([])


def test_connection_cut_becomes_unavailable_error(monkeypatch):
    def handler(request):
        raise httpx.ReadError("cut")

    _mock_ollama(monkeypatch, handler)
    with pytest.raises(OllamaUnavailableError) as error:
        next_message([])
    assert isinstance(error.value, httpx.ConnectError)  # main.py answers 503


@pytest.mark.parametrize("body", [b"<html>nope</html>", b"", b"[]", b'"x"', b'{"done": true}', b'{"message": "text"}'])
def test_unusable_body_becomes_response_error(monkeypatch, body):
    _mock_ollama(monkeypatch, lambda r: httpx.Response(200, content=body))
    with pytest.raises(OllamaResponseError) as error:
        next_message([])
    assert isinstance(error.value, httpx.HTTPStatusError)  # main.py answers 502


# --- the agent loop uses the parser -----------------------------------------------

def test_agent_refuses_malformed_arguments_instead_of_repairing_them(monkeypatch):
    from backend.agent import runner
    from backend.security.auth.context import SecurityContext

    replies = iter([
        {"role": "assistant", "tool_calls": [_call("read_document", "{broken")]},
        {"role": "assistant", "content": "Done."},
    ])
    monkeypatch.setattr(runner, "next_message", lambda messages: next(replies))
    alice = SecurityContext(user_id=1, username="alice", role="intern", session_id="s1")
    result = runner.run_agent(alice, "Read something")
    assert result["actions"][0]["result"]["ok"] is False
    assert result["answer"] == "Done."


def test_agent_stops_at_the_configured_limits(monkeypatch):
    from backend.agent import runner
    from backend.config import AGENT_MAX_MODEL_TURNS, AGENT_MAX_TOOL_CALLS_PER_TURN
    from backend.security.auth.context import SecurityContext

    turns = []

    def endless(messages):
        turns.append(1)
        return {"role": "assistant", "tool_calls": [_call("list_documents", {})] * 5}

    monkeypatch.setattr(runner, "next_message", endless)
    alice = SecurityContext(user_id=1, username="alice", role="intern", session_id="s1")
    result = runner.run_agent(alice, "loop")
    assert len(turns) == AGENT_MAX_MODEL_TURNS
    assert len(result["actions"]) == AGENT_MAX_MODEL_TURNS * AGENT_MAX_TOOL_CALLS_PER_TURN
    assert "limit" in result["answer"]


def _run_with_calls(monkeypatch, calls):
    """Run the real agent loop with a fake model."""
    from backend.agent import runner
    from backend.security.auth.context import SecurityContext

    replies = iter([{"role": "assistant", "tool_calls": calls},
                    {"role": "assistant", "content": "Done."}])
    monkeypatch.setattr(runner, "next_message", lambda messages: next(replies))
    alice = SecurityContext(user_id=1, username="alice", role="intern", session_id="s1")
    return runner.run_agent(alice, "go")


@pytest.mark.parametrize("raw", [
    {"function": {"name": "list_documents", "arguments": None}},
    _call("list_documents", "null"),
    _call("list_documents", ""),
    _call("list_documents", [1]),
    _call("read_document", {"document_id": object()}),
])
def test_malformed_proposals_never_execute(monkeypatch, raw):
    result = _run_with_calls(monkeypatch, [raw])
    assert result["actions"][0]["result"]["ok"] is False
    assert "documents" not in result["actions"][0]["result"]
    assert "content" not in result["actions"][0]["result"]


def test_genuinely_omitted_arguments_still_work(monkeypatch):
    result = _run_with_calls(monkeypatch, [{"function": {"name": "list_documents"}}])
    assert result["actions"][0]["result"]["ok"] is True
    result = _run_with_calls(monkeypatch, [_call("list_documents", {})])
    assert result["actions"][0]["result"]["ok"] is True
