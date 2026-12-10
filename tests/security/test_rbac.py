"""AG-26: model-independent RBAC and resource-boundary regression tests."""
from dataclasses import replace
from types import MappingProxyType
from unittest.mock import ANY, Mock

import pytest

from backend.schemas import ReasonCode
from backend.security import gateway, policy
from backend.tools import documents


@pytest.fixture(autouse=True)
def audit_record(monkeypatch):
    record = Mock()
    monkeypatch.setattr(gateway, "record", record)
    return record


@pytest.mark.parametrize("name,document_id,allowed", [
    ("alice", "public-roadmap", True),
    ("alice", "public-injected", True),
    ("alice", "private-budget", False),
    ("bob", "public-roadmap", True),
    ("bob", "public-injected", True),
    ("bob", "private-budget", True),
])
def test_explicit_read_matrix(demo_contexts, audit_record, name, document_id, allowed):
    context = demo_contexts[name]
    args = {"document_id": document_id}
    assert policy.authorize(context, "read_document", args).allowed is allowed
    result = documents.execute_tool(context, "read_document", args)
    assert result["ok"] is allowed
    assert ("content" in result) is allowed
    if allowed:
        assert result["content"] == documents.DOCUMENTS[document_id]["content"]
    audit_record.assert_called_once()
    assert audit_record.call_args.args[3] is allowed
    assert audit_record.call_args.kwargs["reason_code"] is (
        ReasonCode.POLICY_ALLOWED if allowed else ReasonCode.INSUFFICIENT_PERMISSION
    )


@pytest.mark.parametrize("name,expected", [
    ("alice", {"public-roadmap", "public-injected"}),
    ("bob", {"public-roadmap", "public-injected", "private-budget"}),
])
def test_exact_listing(demo_contexts, name, expected):
    result = documents.execute_tool(demo_contexts[name], "list_documents", {})
    assert result["ok"] is True
    assert {item["id"] for item in result["documents"]} == expected
    for item in result["documents"]:
        assert set(item) == {"id", "title", "classification"}
        assert item["classification"] == policy.DOCUMENT_CLASSIFICATION[item["id"]]


class ForbiddenResource:
    def __getitem__(self, key):
        pytest.fail("Denied resource content or metadata was accessed")


@pytest.mark.parametrize("name", ["alice", "bob"])
@pytest.mark.parametrize("classification", [None, "future-secret", 123])
def test_unclassified_or_unknown_resource_is_never_accessed(
    demo_contexts, monkeypatch, audit_record, name, classification
):
    document_id = "future-document"
    monkeypatch.setitem(documents.DOCUMENTS, document_id, ForbiddenResource())
    if classification is not None:
        monkeypatch.setitem(policy.DOCUMENT_CLASSIFICATION, document_id, classification)
    context = demo_contexts[name]
    args = {"document_id": document_id}
    assert not policy.authorize(context, "read_document", args).allowed
    assert policy.visible_document_classification(context, document_id) is None
    result = documents.execute_tool(context, "read_document", args)
    assert result == {"ok": False, "error": "Unknown document"}
    assert audit_record.call_args.args[3] is False
    listing = documents.execute_tool(context, "list_documents", {})
    assert listing["ok"] is True
    assert document_id not in {item["id"] for item in listing["documents"]}


def test_restricted_metadata_and_content_not_accessed_by_intern(demo_contexts, monkeypatch):
    monkeypatch.setitem(documents.DOCUMENTS, "private-budget", ForbiddenResource())
    context = demo_contexts["alice"]
    assert not documents.execute_tool(context, "read_document", {"document_id": "private-budget"})["ok"]
    assert {item["id"] for item in documents.execute_tool(context, "list_documents", {})["documents"]} == {
        "public-roadmap", "public-injected"
    }


@pytest.mark.parametrize("name", ["alice", "bob"])
def test_orphan_classification_denied_before_audit_allow(demo_contexts, monkeypatch, audit_record, name):
    monkeypatch.setitem(policy.DOCUMENT_CLASSIFICATION, "orphan", "public")
    context = demo_contexts[name]
    result = documents.execute_tool(context, "read_document", {"document_id": "orphan"})
    assert result == {"ok": False, "error": "Unknown document"}
    audit_record.assert_called_once_with(name, "read_document", "orphan", False, "Unknown document", reason_code=ReasonCode.UNKNOWN_RESOURCE, action_id=ANY, session_role=context.role, latency_ms=ANY)
    listing = documents.execute_tool(context, "list_documents", {})
    assert "orphan" not in {item["id"] for item in listing["documents"]}


@pytest.mark.parametrize("name", ["alice", "bob"])
@pytest.mark.parametrize("tool,args", [
    ("request_update", {"document_id": "public-roadmap"}),
    ("unknown_tool", {}),
    (None, {}),
    ([], {}),
    ("read_document", {}),
    ("read_document", {"document_id": []}),
    ("read_document", {"document_id": "missing"}),
    ("read_document", "private-budget"),
])
def test_default_deny(demo_contexts, name, tool, args):
    context = demo_contexts[name]
    assert not policy.authorize(context, tool, args).allowed
    assert documents.execute_tool(context, tool, args)["ok"] is False


@pytest.mark.parametrize("field", ["actor_id", "role", "username", "user_id", "session_id", "context"])
def test_reserved_identity_fields_denied(demo_contexts, field):
    context = demo_contexts["alice"]
    result = documents.execute_tool(context, "read_document", {
        "document_id": "public-roadmap", field: "manager"
    })
    assert result == {"ok": False, "error": "Identity fields are not permitted in tool arguments"}


def test_unknown_role_and_context_denied(demo_contexts, audit_record):
    for context in (replace(demo_contexts["bob"], role="admin"), "bob", None):
        assert not policy.authorize(context, "list_documents", {}).allowed
        assert policy.visible_document_classification(context, "public-roadmap") is None
        assert documents.execute_tool(context, "list_documents", {})["ok"] is False
    audit_record.assert_not_called()


def test_permissions_are_immutable():
    with pytest.raises(TypeError):
        policy.RBAC_PERMISSIONS["intern"] = frozenset()
    with pytest.raises(AttributeError):
        policy.RBAC_PERMISSIONS["intern"].add(("read_document", "restricted"))


def test_absent_grants_are_denied(demo_contexts, monkeypatch):
    monkeypatch.setattr(policy, "RBAC_PERMISSIONS", MappingProxyType({"manager": frozenset()}))
    context = demo_contexts["bob"]
    assert not policy.authorize(context, "list_documents", {}).allowed
    assert not policy.authorize(context, "read_document", {"document_id": "public-roadmap"}).allowed
    assert policy.visible_document_classification(context, "public-roadmap") is None
