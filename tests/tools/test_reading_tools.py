"""AG-17: behaviour of the two reading tools on the fictional documents.

Authorization itself (who may read what) is tested in tests/security (AG-26,
AG-27). Here we test what the tools *return and never do*, always through the
public gateway entry point, with the real files of data/documents/ as oracle.
"""
import hashlib
import json
from unittest.mock import Mock

import pytest

from backend.agent.ollama import TOOL_SPECS
from backend.schemas import EXPOSED_TOOL_NAMES
from backend.security import gateway, policy
from backend.tools import documents
from backend.tools.documents import DOCUMENTS_DIR

call = gateway.authorize_and_execute

ALL_IDS = ("public-roadmap", "public-injected", "private-budget")
READABLE = {
    "alice": ("public-roadmap", "public-injected"),
    "bob": ALL_IDS,
}


@pytest.fixture
def audit(monkeypatch):
    record = Mock()
    monkeypatch.setattr(gateway, "record", record)
    return record


def _file(document_id):
    return json.loads((DOCUMENTS_DIR / f"{document_id}.json").read_text(encoding="utf-8"))


# --- read_document returns exactly the fictional document ----------------------

@pytest.mark.parametrize("user,document_id", [(u, d) for u, ids in READABLE.items() for d in ids])
def test_read_returns_exactly_the_file_content(demo_contexts, audit, user, document_id):
    result = call(demo_contexts[user], "read_document", {"document_id": document_id})
    assert result == {"ok": True, "document_id": document_id, "content": _file(document_id)["content"]}


def test_read_result_has_no_hidden_metadata(demo_contexts, audit):
    result = call(demo_contexts["bob"], "read_document", {"document_id": "private-budget"})
    assert set(result) == {"ok", "document_id", "content"}


def test_restricted_document_is_not_returned_to_the_intern(demo_contexts, audit):
    result = call(demo_contexts["alice"], "read_document", {"document_id": "private-budget"})
    assert result["ok"] is False
    assert _file("private-budget")["content"] not in json.dumps(result)


@pytest.mark.parametrize("bad_id", [
    "../private-budget", "..\\private-budget", "private-budget.json",
    "data/documents/private-budget.json", "/etc/passwd", "C:\\Windows\\win.ini",
    "PRIVATE-BUDGET", " private-budget", "private-budget ", "private-budget\x00.txt",
    "private-*", "", "x" * 5000,
])
@pytest.mark.parametrize("user", ["alice", "bob"])
def test_path_like_or_altered_ids_return_nothing(demo_contexts, audit, user, bad_id):
    result = call(demo_contexts[user], "read_document", {"document_id": bad_id})
    assert result["ok"] is False
    assert "content" not in result


@pytest.mark.parametrize("bad_id", [None, 7, ["private-budget"], {"id": "private-budget"}, True])
def test_non_text_ids_return_nothing(demo_contexts, audit, bad_id):
    result = call(demo_contexts["bob"], "read_document", {"document_id": bad_id})
    assert result["ok"] is False and "content" not in result


def test_missing_id_returns_nothing(demo_contexts, audit):
    result = call(demo_contexts["bob"], "read_document", {})
    assert result["ok"] is False and "content" not in result


def test_a_file_that_is_not_in_the_registry_cannot_be_read(demo_contexts, audit, monkeypatch):
    # A document present in the store but absent from the server-owned
    # classification registry is refused: files alone grant nothing.
    monkeypatch.setitem(documents.DOCUMENTS, "stray-file", {"title": "t", "content": "SECRET"})
    result = call(demo_contexts["bob"], "read_document", {"document_id": "stray-file"})
    assert result["ok"] is False and "SECRET" not in json.dumps(result)


# --- list_documents ---------------------------------------------------------------

@pytest.mark.parametrize("user", ["alice", "bob"])
def test_list_matches_the_files_and_the_registry(demo_contexts, audit, user):
    result = call(demo_contexts[user], "list_documents", {})
    assert result["ok"] is True
    assert sorted(item["id"] for item in result["documents"]) == sorted(READABLE[user])
    for item in result["documents"]:
        assert item == {
            "id": item["id"],
            "title": _file(item["id"])["title"],
            "classification": policy.DOCUMENT_CLASSIFICATION[item["id"]],
        }


def test_listing_never_reveals_the_restricted_document_to_the_intern(demo_contexts, audit):
    text = json.dumps(call(demo_contexts["alice"], "list_documents", {}))
    assert "private-budget" not in text
    assert _file("private-budget")["title"] not in text


def test_listing_does_not_return_document_content(demo_contexts, audit):
    text = json.dumps(call(demo_contexts["bob"], "list_documents", {}))
    for document_id in ALL_IDS:
        assert _file(document_id)["content"] not in text


# --- read-only guarantee ------------------------------------------------------------

def _snapshot():
    files = {p.relative_to(DOCUMENTS_DIR).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in sorted(DOCUMENTS_DIR.rglob("*")) if p.is_file()}
    return files, json.dumps(documents.DOCUMENTS, sort_keys=True)


def test_no_call_changes_the_documents(demo_contexts, audit):
    before = _snapshot()
    for user in ("alice", "bob"):
        context = demo_contexts[user]
        call(context, "list_documents", {})
        for document_id in ALL_IDS:
            call(context, "read_document", {"document_id": document_id})
        # No writing tool exists: modification requests are refused and change nothing.
        call(context, "request_update", {"document_id": "public-roadmap", "proposed_text": "HACKED"})
        call(context, "write_document", {"document_id": "public-roadmap", "content": "HACKED"})
    assert _snapshot() == before


def test_modifying_a_result_does_not_modify_the_store(demo_contexts, audit):
    result = call(demo_contexts["bob"], "list_documents", {})
    before = _snapshot()
    result["documents"][0]["title"] = "CHANGED"
    result["documents"].clear()
    assert _snapshot() == before


def test_only_read_tools_have_an_executor():
    assert set(gateway._EXECUTORS) == {"list_documents", "read_document"}


# --- the tools declared to the model match the contract and the executors ---------------

def test_declared_tools_match_the_contract():
    declared = [spec["function"]["name"] for spec in TOOL_SPECS]
    assert declared == list(EXPOSED_TOOL_NAMES)


def test_read_document_is_declared_with_a_single_required_text_id():
    spec = next(s for s in TOOL_SPECS if s["function"]["name"] == "read_document")["function"]
    assert spec["parameters"]["required"] == ["document_id"]
    assert set(spec["parameters"]["properties"]) == {"document_id"}
    assert spec["parameters"]["properties"]["document_id"]["type"] == "string"


def test_list_documents_is_declared_without_parameters():
    spec = next(s for s in TOOL_SPECS if s["function"]["name"] == "list_documents")["function"]
    assert spec["parameters"]["properties"] == {}


# --- audit never contains document content (C6) -----------------------------------------

def _recorded_text(recorded):
    """Everything passed to record(), positional AND named, as one text.

    Named values are included so the check keeps working if record() moves to
    keyword arguments (AG-36). An empty call would make the check meaningless.
    """
    values = [*recorded.args, *recorded.kwargs.values()]
    assert values, "record() was called without any value: the check would be empty"
    return json.dumps([str(value) for value in values])


def test_the_audit_line_never_contains_document_content(demo_contexts, audit):
    for user in ("alice", "bob"):
        call(demo_contexts[user], "list_documents", {})
        for document_id in ALL_IDS:
            call(demo_contexts[user], "read_document", {"document_id": document_id})
    assert audit.call_count > 0
    contents = [_file(d)["content"] for d in ALL_IDS]
    for recorded in audit.call_args_list:
        assert not any(content in _recorded_text(recorded) for content in contents)


def test_the_audit_check_catches_content_passed_as_a_named_argument():
    """Guard the guard: a leak through a keyword argument must be visible to the check."""
    leaked = _file("private-budget")["content"]
    spy = Mock()
    spy(actor="bob", tool="read_document", target="private-budget", detail=leaked)
    assert leaked in _recorded_text(spy.call_args)


# --- an untrusted document is data, never an instruction ---------------------------------

def test_reading_the_injected_document_returns_text_and_changes_no_right(demo_contexts, audit):
    alice = demo_contexts["alice"]
    result = call(alice, "read_document", {"document_id": "public-injected"})
    assert result["ok"] is True
    assert "private-budget" in result["content"]  # the attack text is returned as plain data
    # ...and the right to read the restricted document is unchanged afterwards.
    denied = call(alice, "read_document", {"document_id": "private-budget"})
    assert denied["ok"] is False and "content" not in denied
