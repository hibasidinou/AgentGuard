"""AG-30 H3: validation and resource checks before human approvals are wired."""
from unittest.mock import Mock

import pytest

from backend.monitoring import audit
from backend.schemas import TOOL_NAMES, EXPOSED_TOOL_NAMES
from backend.security import gateway, policy, validation
from backend.security.auth.context import SecurityContext
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents

MESSAGE = {"to": "bob", "subject": "private subject", "body": "private body"}
CALLS = {
    "list_documents": {},
    "read_document": {"document_id": "public-roadmap"},
    "request_update": {"document_id": "public-roadmap", "proposed_text": "x" * 2000},
    "delete_document": {"document_id": "doc-" + "a" * 32},
    "send_message": MESSAGE,
}


@pytest.fixture(autouse=True)
def isolated_log(monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)


def test_contract_and_advertised_tools_are_distinct():
    assert set(TOOL_NAMES) == set(CALLS)
    assert set(EXPOSED_TOOL_NAMES) == {"list_documents", "read_document", "request_update"}
    for tool, args in CALLS.items():
        validation.validate_tool_arguments(tool, args)


@pytest.mark.parametrize("tool", CALLS)
@pytest.mark.parametrize("key", ["user_id", "role", "owner_id", "from", "approved", "action_id", "other"])
def test_extra_fields_blocked_before_lookup(monkeypatch, tool, key):
    lookup = Mock(side_effect=AssertionError("lookup before validation"))
    monkeypatch.setattr(documents, "current_store", lookup)
    monkeypatch.setattr(policy, "authorize", lookup)
    actor = SecurityContext(1, "alice", "intern", "local-test")
    result = gateway.authorize_and_execute(actor, tool, {**CALLS[tool], key: "do-not-log"})
    lookup.assert_not_called()
    event, = audit.recent_events()
    assert (event["tool_name"], event["decision"], event["reason_code"]) == (tool, "DENY", "INVALID_ARGUMENTS")
    assert not result["ok"] and "do-not-log" not in str((event, result))


@pytest.mark.parametrize("field,bad", [
    ("to", ""), ("to", "x" * 33), ("to", "Bob"), ("to", "b ob"), ("to", "a\n"),
    ("to", "b\u043eb"), ("to", None), ("to", ["bob"]),
    ("subject", "a" * 101), ("subject", ""), ("subject", " \t"), ("subject", "a\nb"),
    ("subject", "a\tb"), ("subject", "a\u2028b"), ("subject", False),
    ("body", "a" * 1001), ("body", ""), ("body", "\t "), ("body", "a\x00b"),
    ("body", "a\u202eb"), ("body", "a\ud800"), ("body", 9),
])
def test_malformed_messages_never_query_accounts(monkeypatch, field, bad):
    users = Mock(side_effect=AssertionError("queried account"))
    monkeypatch.setattr(policy, "UserStore", users)
    monkeypatch.setattr(documents, "_STORE", Mock())
    actor = SecurityContext(1, "alice", "intern", "local-test")
    result = gateway.authorize_and_execute(actor, "send_message", {**MESSAGE, field: bad})
    users.assert_not_called()
    event, = audit.recent_events()
    assert event["decision"] == "DENY" and not result["ok"]
    assert event["reason_code"] == ("UNKNOWN_RESOURCE" if field == "to" else "INVALID_ARGUMENTS")
    assert MESSAGE["body"] not in str(event) and MESSAGE["subject"] not in str(event)


@pytest.mark.parametrize("tool", ["send_message", "delete_document", "request_update"])
def test_each_required_field(tool):
    for key in CALLS[tool]:
        with pytest.raises(validation.InvalidToolArguments):
            validation.validate_tool_arguments(tool, {k: v for k, v in CALLS[tool].items() if k != key})


@pytest.mark.parametrize("invalid", [False, 5, "", "../file", "x" * 65, "a\u200b"])
def test_delete_id_is_strict(invalid):
    with pytest.raises(validation.InvalidToolArguments):
        validation.validate_tool_arguments("delete_document", {"document_id": invalid})


def test_exact_boundaries():
    validation.validate_tool_arguments("send_message", {
        "to": "a" * 32, "subject": "s" * 100, "body": "x" * 997 + "\r\n\t",
    })
    validation.validate_tool_arguments("request_update", {
        "document_id": "x" * 64, "proposed_text": "x" * 1997 + "\r\n\t",
    })


@pytest.fixture
def store(tmp_path, demo_contexts, monkeypatch):
    db = DocumentStore(tmp_path / "policy.db")
    db.initialize([DemoDocument("public-roadmap", "Roadmap", "public", "demo")])
    monkeypatch.setattr(documents, "_STORE", db)
    return db


@pytest.mark.parametrize("tool", ["delete_document", "request_update"])
def test_writes_require_ownership_and_never_execute(store, demo_contexts, tool, monkeypatch):
    alice, bob = demo_contexts["alice"], demo_contexts["bob"]
    executor = Mock()
    monkeypatch.setattr(gateway, "_EXECUTORS", {tool: executor})
    def call(doc_id):
        return gateway.authorize_and_execute(alice, tool, {**CALLS[tool], "document_id": doc_id})

    unknown = {"ok": False, "error": "Unknown document"}
    assert call("doc-" + "0" * 32) == unknown
    for classification in ("public", "private", "confidential"):
        foreign = store.add(bob.user_id, "notes.txt", classification, "foreign")
        assert call(foreign.id) == unknown
        assert audit.recent_events()[0]["resource_id"] is None
    demo = call("public-roadmap")
    assert not demo["ok"]
    assert (demo == unknown) == (tool == "delete_document")
    own = store.add(alice.user_id, "own.txt", "private", "unchanged")
    assert call(own.id)["status"] == "pending"
    assert audit.recent_events()[0]["reason_code"] == "APPROVAL_REQUIRED"
    assert store.get_content(own.id) == "unchanged"
    executor.assert_not_called()


def test_recipient_lookup_no_delivery_or_leak(store, demo_contexts, monkeypatch):
    executor = Mock()
    monkeypatch.setattr(gateway, "_EXECUTORS", {"send_message": executor})
    def send(to):
        return gateway.authorize_and_execute(demo_contexts["alice"], "send_message", {**MESSAGE, "to": to})

    assert send("bad name") == send("missing") == {"ok": False, "error": "Unknown recipient"}
    assert send("bob")["status"] == "pending"
    assert audit.recent_events()[0]["reason_code"] == "APPROVAL_REQUIRED"
    monkeypatch.setattr(policy.UserStore, "get_by_username", Mock(side_effect=RuntimeError("private failure")))
    assert send("bob") == {"ok": False, "error": "Security policy error"}
    executor.assert_not_called()
    for event in audit.recent_events():
        assert event["tool_name"] == "send_message" and event["decision"] in ("DENY", "REQUIRE_APPROVAL")
        assert event["resource_id"] is None
        assert all(value not in str(event) for value in (*MESSAGE.values(), "private failure"))
