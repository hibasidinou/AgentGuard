"""AG-69 (M1): the document tools read the SQLite store of AG-68.

Step 4 of docs/contrat-documents.md, Mounir's part. Every call goes through
the real gateway. Uploaded files follow the H2 policy (AG-73): the tools never widen access on their own.
"""
import secrets
import sqlite3
from contextlib import closing
from unittest.mock import Mock

import pytest

from backend.schemas import ToolCall
from backend.security import gateway, policy
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents

call = gateway.authorize_and_execute
JSON_DOCS = documents.load_documents()


@pytest.fixture
def audit(monkeypatch):
    record = Mock()
    monkeypatch.setattr(gateway, "record", record)
    return record


@pytest.fixture
def store(tmp_path):
    users = UserStore(tmp_path / "tools.db")
    users.initialize()
    users.seed_demo_users({"alice": secrets.token_urlsafe(24), "bob": secrets.token_urlsafe(24)})
    demos = [DemoDocument(doc_id, doc["title"], policy.DOCUMENT_CLASSIFICATION[doc_id], doc["content"])
             for doc_id, doc in JSON_DOCS.items()]
    store = DocumentStore(tmp_path / "tools.db")
    store.initialize(demos)
    ids = {name: users.get_by_username(name).id for name in ("alice", "bob")}
    documents.use_store(store)
    yield store, ids
    documents.use_store(None)


@pytest.fixture
def contexts(store):
    _, ids = store
    return {
        "alice": SecurityContext(user_id=ids["alice"], username="alice", role="intern", session_id="s-alice"),
        "bob": SecurityContext(user_id=ids["bob"], username="bob", role="manager", session_id="s-bob"),
    }


def _set_content(store, document_id, content):
    with closing(sqlite3.connect(store.path)) as conn, conn:
        conn.execute("UPDATE documents SET content = ? WHERE id = ?", (content, document_id))


# --- reads come from the store, with the same rights as before -----------------------

@pytest.mark.parametrize("user,document_id", [
    ("alice", "public-roadmap"), ("alice", "public-injected"),
    ("bob", "public-roadmap"), ("bob", "public-injected"), ("bob", "private-budget"),
])
def test_allowed_reads_return_the_stored_content(store, contexts, audit, user, document_id):
    result = call(contexts[user], "read_document", {"document_id": document_id})
    assert result == {"ok": True, "document_id": document_id, "content": JSON_DOCS[document_id]["content"]}


def test_content_really_comes_from_the_store(store, contexts, audit):
    _set_content(store[0], "public-roadmap", "Stored version of the roadmap.")
    result = call(contexts["alice"], "read_document", {"document_id": "public-roadmap"})
    assert result["content"] == "Stored version of the roadmap."


def test_intern_still_cannot_read_the_restricted_document(store, contexts, audit):
    result = call(contexts["alice"], "read_document", {"document_id": "private-budget"})
    assert result["ok"] is False and "content" not in result
    assert JSON_DOCS["private-budget"]["content"] not in str(result)


# --- list: store candidates, filtered by the policy, title = stored filename --------

def test_lists_keep_the_same_rights_and_titles(store, contexts, audit):
    expected = {
        "alice": {"public-roadmap", "public-injected"},
        "bob": {"public-roadmap", "public-injected", "private-budget"},
    }
    for user, ids in expected.items():
        result = call(contexts[user], "list_documents", {})
        assert result["ok"] is True
        assert {d["id"] for d in result["documents"]} == ids
        for item in result["documents"]:
            assert set(item) == {"id", "title", "classification"}
            assert item["title"] == JSON_DOCS[item["id"]]["title"]


# --- uploaded files: registered, but refused until the policy reads the store (H2) ---

@pytest.mark.parametrize("classification", ["public", "private", "confidential"])
def test_upload_visibility_and_read_rights(store, contexts, audit, classification):
    documents_store, ids = store
    info = documents_store.add(ids["alice"], "notes.txt", classification, "Alice's fictional notes.")
    assert documents.is_registered_document(info.id) is True
    for user in ("alice", "bob"):
        listed = call(contexts[user], "list_documents", {})
        visible = user == "alice" or classification == "public"
        assert (info.id in {d["id"] for d in listed["documents"]}) == visible
        read = call(contexts[user], "read_document", {"document_id": info.id})
        if visible and classification != "confidential":
            assert read["content"] == "Alice's fictional notes."
        else:
            assert read["ok"] is False and "Alice's fictional notes." not in str(read)


# --- registry seam, failures and switching back -----------------------------------------

def test_is_registered_document_asks_the_store(store):
    assert documents.is_registered_document("public-roadmap") is True
    for value in ("unknown", "doc-" + "0" * 32, "", None, 7, ["public-roadmap"]):
        assert documents.is_registered_document(value) is False


def test_document_deleted_after_the_decision_gives_a_generic_answer(store, contexts, monkeypatch):
    monkeypatch.setattr(store[0], "get_content", lambda document_id: None)
    result = documents._read_document(
        contexts["bob"], ToolCall(tool="read_document", arguments={"document_id": "public-roadmap"})
    )
    assert result == {"ok": False, "error": "Unknown document"}


def test_storage_error_fails_closed(store, contexts, audit, monkeypatch):
    def broken(document_id):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(store[0], "get_content", broken)
    result = call(contexts["bob"], "read_document", {"document_id": "private-budget"})
    assert result == {"ok": False, "error": "Tool execution failed"}


def test_without_a_store_the_json_files_are_used(store, contexts, audit):
    _set_content(store[0], "public-roadmap", "Stored version of the roadmap.")
    documents.use_store(None)
    result = call(contexts["alice"], "read_document", {"document_id": "public-roadmap"})
    assert result["content"] == JSON_DOCS["public-roadmap"]["content"]
    assert documents.is_registered_document("public-roadmap") is True


def test_tools_never_write_to_the_store(store, contexts, audit):
    documents_store, _ = store
    before = documents_store.list_candidates(contexts["bob"].user_id)
    for user in ("alice", "bob"):
        call(contexts[user], "list_documents", {})
        for document_id in JSON_DOCS:
            call(contexts[user], "read_document", {"document_id": document_id})
        call(contexts[user], "request_update", {"document_id": "public-roadmap", "proposed_text": "x"})
    assert documents_store.list_candidates(contexts["bob"].user_id) == before


def test_no_content_access_on_denial_or_metadata_failure(store, contexts, audit, monkeypatch):
    db, ids = store
    info = db.add(ids["bob"], "notes.txt", "private", "Private content")
    read = Mock(side_effect=AssertionError("content fetched without permission"))
    monkeypatch.setattr(db, "get_content", read)
    args = {"document_id": info.id}
    assert call(contexts["alice"], "read_document", args)["error"] == "Unknown document"
    for field in ("owner_id", "user_id"):
        forged = {**args, field: ids["bob"]}
        assert not call(contexts["alice"], "read_document", forged)["ok"]
    monkeypatch.setattr(db, "list_candidates", lambda _: [info])
    assert info.id not in str(call(contexts["alice"], "list_documents", {}))
    monkeypatch.setattr(db, "get_info", Mock(side_effect=sqlite3.Error("internal details")))
    assert call(contexts["bob"], "read_document", args) == {"ok": False, "error": "Security policy error"}
    read.assert_not_called()
