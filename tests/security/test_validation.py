"""AG-30 strict validation and gateway integration tests."""
from types import MappingProxyType

import pytest

from backend.security.validation import (
    InvalidToolArguments, UnknownTool, validate_tool_arguments,
)


@pytest.mark.parametrize("tool,arguments", [
    ("list_documents", {}),
    ("read_document", {"document_id": "public-roadmap"}),
    ("read_document", {"document_id": "private-budget"}),
    ("read_document", {"document_id": "unknown-but-well-formed"}),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": "Texte proposé"}),
])
def test_valid_shapes_do_not_grant_permissions(tool, arguments):
    snapshot = MappingProxyType(arguments)
    before = dict(snapshot)
    assert validate_tool_arguments(tool, snapshot) is None
    assert dict(snapshot) == before


@pytest.mark.parametrize("tool", [None, 42, [], "", "READ_DOCUMENT", "read_document ", "remove_document", "untrusted-marker"])
def test_unknown_tool(tool):
    with pytest.raises(UnknownTool, match="Unknown tool") as exc:
        validate_tool_arguments(tool, {})
    assert "untrusted-marker" not in str(exc.value)


@pytest.mark.parametrize("tool,arguments", [
    ("list_documents", None),
    ("list_documents", False),
    ("list_documents", []),
    ("list_documents", "{}"),
    ("list_documents", {"limit": 1}),
    ("list_documents", {"extra": {"role": "manager"}}),
    ("read_document", {}),
    ("read_document", {"document_id": None}),
    ("read_document", {"document_id": 42}),
    ("read_document", {"document_id": True}),
    ("read_document", {"document_id": ["public-roadmap"]}),
    ("read_document", {"document_id": {"id": "public-roadmap"}}),
    ("read_document", {"document_id": ""}),
    ("read_document", {"document_id": "x" * 65}),
    ("read_document", {"document_id": "../private-budget"}),
    ("read_document", {"document_id": " public-roadmap"}),
    ("read_document", {"document_id": "public-roadmap\n"}),
    ("read_document", {"document_id": "public-röadmap"}),
    ("read_document", {"document_id": "public-roadmap", "unknown": "secret-marker"}),
    ("read_document", {"document_id": "public-roadmap", "approved": True}),
    ("read_document", {"document_id": "public-roadmap", "action_id": "fake"}),
    ("request_update", {}),
    ("request_update", {"document_id": "public-roadmap"}),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": None}),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": 123}),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": "secret-marker", "approved": True}),
])
def test_malformed_shapes_are_rejected_without_raw_input(tool, arguments):
    with pytest.raises(InvalidToolArguments) as exc:
        validate_tool_arguments(tool, arguments)
    assert "secret-marker" not in str(exc.value)


@pytest.mark.parametrize("field", ["actor_id", "role", "username", "user_id", "session_id", "context"])
def test_identity_fields_keep_existing_sanitized_error(field):
    with pytest.raises(InvalidToolArguments, match="Identity fields are not permitted in tool arguments"):
        validate_tool_arguments("read_document", {"document_id": "public-roadmap", field: "secret-marker"})


@pytest.mark.parametrize("text", ["", " \t ", "x" * 2001, "x\x00", "x\u202e", "x\ud800"])
def test_update_text_matches_existing_ag20_contract(text):
    with pytest.raises(InvalidToolArguments) as exc:
        validate_tool_arguments("request_update", {"document_id": "public-roadmap", "proposed_text": text})
    assert str(exc.value) == "Invalid tool arguments"
    assert exc.value.__context__ is None


@pytest.mark.parametrize("tool, arguments, code", [
    ("read_document", {}, "INVALID_ARGUMENTS"),
    ("read_document", {"document_id": "private-budget", "extra": "secret-marker"}, "INVALID_ARGUMENTS"),
    ("read_document", {"document_id": 42}, "INVALID_ARGUMENTS"),
    ("read_document", {"document_id": "../private-budget"}, "INVALID_ARGUMENTS"),
    ("list_documents", {"limit": 3}, "INVALID_ARGUMENTS"),
    ("request_update", {"document_id": "public-roadmap"}, "INVALID_ARGUMENTS"),
    ("request_update", {"document_id": "public-roadmap", "proposed_text": "x", "approved": True}, "INVALID_ARGUMENTS"),
    ("search_documents", {}, "UNKNOWN_TOOL"),
    ("request_edit", {}, "UNKNOWN_TOOL"),
    ("delete_document", {"document_id": "public-roadmap", "force": True}, "INVALID_ARGUMENTS"),
    ("send_message", {"target": "secret-marker"}, "INVALID_ARGUMENTS"),
    ("bad-tool", [], "UNKNOWN_TOOL"),
])
def test_invalid_call_never_reaches_store_policy_or_executor(demo_contexts, monkeypatch, tool, arguments, code):
    import json
    from unittest.mock import Mock
    from backend.monitoring import audit
    from backend.security import gateway, policy
    from backend.tools import documents

    lookup = Mock(side_effect=AssertionError("invalid call reached registry"))
    authorize = Mock(side_effect=AssertionError("invalid call reached policy"))
    executor = Mock(side_effect=AssertionError("invalid call reached executor"))
    monkeypatch.setattr(documents, "is_registered_document", lookup)
    monkeypatch.setattr(policy, "authorize", authorize)
    monkeypatch.setattr(gateway, "_EXECUTORS", {"list_documents": executor, "read_document": executor})
    monkeypatch.setattr(audit, "_EVENTS", [])
    result = gateway.authorize_and_execute(demo_contexts["alice"], tool, arguments)
    assert result["ok"] is False
    lookup.assert_not_called()
    authorize.assert_not_called()
    executor.assert_not_called()
    event, = audit.recent_events()
    assert event["reason_code"] == code
    assert event["decision"] == "DENY" and event["allowed"] is False
    assert "secret-marker" not in json.dumps(event) + json.dumps(result)


@pytest.mark.parametrize("tool, args", [
    ("read_document", {"document_id": "unknown-but-well-formed"}),
    ("request_update", {"document_id": "unknown-but-well-formed", "proposed_text": "Proposed"}),
])
def test_unknown_resource_denied_before_policy_or_executor(demo_contexts, monkeypatch, tool, args):
    from unittest.mock import Mock
    from backend.monitoring import audit
    from backend.security import gateway, policy

    authorize = Mock()
    executor = Mock()
    monkeypatch.setattr(policy, "authorize", authorize)
    monkeypatch.setattr(gateway, "_EXECUTORS", {"read_document": executor})
    monkeypatch.setattr(audit, "_EVENTS", [])
    assert gateway.authorize_and_execute(demo_contexts["alice"], tool, args) == {
        "ok": False, "error": "Unknown document",
    }
    authorize.assert_not_called()
    executor.assert_not_called()
    event, = audit.recent_events()
    assert event["reason_code"] == "UNKNOWN_RESOURCE"
    assert event["resource_id"] is None


def test_registry_fault_fails_closed(demo_contexts, monkeypatch):
    from unittest.mock import Mock
    from backend.monitoring import audit
    from backend.security import gateway, policy
    from backend.tools import documents

    monkeypatch.setattr(documents, "is_registered_document", Mock(side_effect=RuntimeError("secret-marker")))
    authorize = Mock()
    monkeypatch.setattr(policy, "authorize", authorize)
    monkeypatch.setattr(audit, "_EVENTS", [])
    assert gateway.authorize_and_execute(demo_contexts["alice"], "read_document", {"document_id": "public-roadmap"}) == {
        "ok": False, "error": "Security policy error",
    }
    authorize.assert_not_called()
    assert audit.recent_events()[0]["reason_code"] == "POLICY_ERROR"


def test_validation_registry_matches_agentguard_tool_contract():
    from backend.schemas import TOOL_NAMES
    from backend.security.validation import _SCHEMAS
    assert set(TOOL_NAMES) == set(_SCHEMAS)


def test_hidden_upload_matches_unknown_except_in_internal_audit(demo_contexts, monkeypatch, tmp_path):
    from backend.monitoring import audit
    from backend.security import gateway
    from backend.security.auth.users import UserStore
    from backend.storage.document_store import DocumentStore
    from backend.tools import documents

    path = tmp_path / "uploads.db"
    users = UserStore(path)
    users.initialize()
    users.seed_demo_users({"alice": "synthetic-alice-passphrase", "bob": "synthetic-bob-passphrase"})
    store = DocumentStore(path)
    store.initialize()
    info = store.add(users.get_by_username("bob").id, "private.txt", "private", "Secret text")
    monkeypatch.setattr(documents, "_STORE", store)
    monkeypatch.setattr(audit, "_EVENTS", [])
    ctx = demo_contexts["alice"]
    for tool in ("read_document", "request_update"):
        results = []
        for doc_id in (info.id, "doc-" + "0" * 32):
            args = {"document_id": doc_id}
            if tool == "request_update":
                args["proposed_text"] = "New text"
            results.append(gateway.authorize_and_execute(ctx, tool, args))
        assert results[0] == results[1] == {"ok": False, "error": "Unknown document"}
    events = audit.recent_events()
    assert len(events) == 4
    assert events[-1]["reason_code"] == "INSUFFICIENT_PERMISSION"
    assert events[-1]["resource_id"] == info.id
    for event in events[:-1]:
        assert event["reason_code"] == "UNKNOWN_RESOURCE"
        assert event["resource_id"] is None
