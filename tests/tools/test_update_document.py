"""AG-71 (M6): the executor of an APPROVED change request, ``_update_document``.

The approval itself (who approves, quota, expiry, pending -> approved) is
AG-31. Here: the executor applies exactly the text recorded by the server, only
if the document has not changed since the request, and fails closed otherwise.
"""
import dataclasses
import hashlib
import secrets
import sqlite3

import pytest

from backend.schemas import ToolCall
from backend.security import policy
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore, QuotaExceeded
from backend.tools import documents
from backend.tools.edits import InvalidChangeRequest, PendingChange, build_pending_change

JSON_DOCS = documents.load_documents()
NEW_TEXT = "Updated notes: controls C1 to C6 are in place."


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@pytest.fixture
def setup(tmp_path):
    users = UserStore(tmp_path / "update.db")
    users.initialize()
    users.seed_demo_users({"alice": secrets.token_urlsafe(24), "bob": secrets.token_urlsafe(24)})
    ids = {name: users.get_by_username(name).id for name in ("alice", "bob")}
    store = DocumentStore(tmp_path / "update.db")
    store.initialize([DemoDocument(d, doc["title"], policy.DOCUMENT_CLASSIFICATION[d], doc["content"])
                      for d, doc in JSON_DOCS.items()])
    documents.use_store(store)
    contexts = {
        "alice": SecurityContext(user_id=ids["alice"], username="alice", role="intern", session_id="a"),
        "bob": SecurityContext(user_id=ids["bob"], username="bob", role="manager", session_id="b"),
    }
    files = {
        "alice_private": store.add(ids["alice"], "a.txt", "private", "Alice private notes.").id,
        "bob_private": store.add(ids["bob"], "b.txt", "private", "Bob private notes.").id,
    }
    yield store, contexts, files, ids
    documents.use_store(None)


def _pending(context, document_id, text=NEW_TEXT):
    call = ToolCall(tool="request_update", arguments={"document_id": document_id, "proposed_text": text})
    return build_pending_change(context, call)


# --- the pending change records the version it was proposed against -------------

def test_pending_change_records_the_current_document_hash(setup):
    store, contexts, files, _ = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    assert pending.base_sha256 == store.get_info(files["alice_private"]).sha256


def test_offline_pending_change_records_the_json_content_hash(setup):
    documents.use_store(None)
    pending = _pending(setup[1]["bob"], "public-roadmap")
    assert pending.base_sha256 == _sha(JSON_DOCS["public-roadmap"]["content"])


def test_summary_still_never_shows_the_text_or_the_base_hash(setup):
    store, contexts, files, _ = setup
    summary = _pending(contexts["alice"], files["alice_private"]).summary()
    assert NEW_TEXT not in str(summary)
    assert "base_sha256" not in summary


def test_unknown_document_gives_no_pending_change(setup):
    with pytest.raises(InvalidChangeRequest):
        _pending(setup[1]["alice"], "doc-" + "0" * 32)


# --- an approved change is applied exactly -----------------------------------------

def test_approved_change_replaces_the_upload_content(setup):
    store, contexts, files, ids = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    result = documents._update_document(pending)
    assert result == {"ok": True, "document_id": files["alice_private"], "status": "updated"}
    assert store.get_content(files["alice_private"]) == NEW_TEXT
    info = store.get_info(files["alice_private"])
    assert (info.sha256, info.size) == (_sha(NEW_TEXT), len(NEW_TEXT.encode("utf-8")))
    assert (info.owner_id, info.filename, info.classification) == (ids["alice"], "a.txt", "private")


def test_approved_change_on_a_demo_document_keeps_it_a_demo_document(setup):
    store, contexts, _, _ = setup
    before = store.get_info("public-roadmap")
    assert documents._update_document(_pending(contexts["bob"], "public-roadmap"))["ok"] is True
    after = store.get_info("public-roadmap")
    assert store.get_content("public-roadmap") == NEW_TEXT
    assert (after.owner_id, after.classification, after.filename) == (None, before.classification,
                                                                     before.filename)


def test_result_never_contains_document_content(setup):
    store, contexts, files, _ = setup
    result = documents._update_document(_pending(contexts["alice"], files["alice_private"]))
    assert NEW_TEXT not in str(result) and "Alice private notes." not in str(result)


def test_other_documents_are_untouched(setup):
    store, contexts, files, _ = setup
    documents._update_document(_pending(contexts["alice"], files["alice_private"]))
    assert store.get_content(files["bob_private"]) == "Bob private notes."
    assert store.get_content("public-roadmap") == JSON_DOCS["public-roadmap"]["content"]


# --- stale or replayed requests change nothing -------------------------------------

def test_running_the_same_change_twice_applies_it_once(setup):
    store, contexts, files, _ = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    assert documents._update_document(pending)["ok"] is True
    assert documents._update_document(pending) == {"ok": False,
                                                   "error": "Document changed since the request"}


def test_change_approved_after_another_one_does_not_overwrite_it(setup):
    store, contexts, files, _ = setup
    first = _pending(contexts["alice"], files["alice_private"], "First approved version.")
    second = _pending(contexts["alice"], files["alice_private"], "Second, older proposal.")
    assert documents._update_document(first)["ok"] is True
    assert documents._update_document(second)["ok"] is False
    assert store.get_content(files["alice_private"]) == "First approved version."


def test_deleted_document_is_not_recreated(setup):
    store, contexts, files, ids = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    assert store.delete(files["alice_private"], owner_id=ids["alice"])
    assert documents._update_document(pending) == {"ok": False, "error": "Unknown document"}
    assert store.get_info(files["alice_private"]) is None


# --- forged or altered recorded requests are refused -------------------------------

def test_text_altered_after_approval_is_refused(setup):
    store, contexts, files, _ = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    altered = dataclasses.replace(pending, proposed_text="Injected text, not the approved one.")
    assert documents._update_document(altered) == {"ok": False, "error": "Invalid change request"}
    assert store.get_content(files["alice_private"]) == "Alice private notes."


def test_forged_base_hash_changes_nothing(setup):
    store, contexts, files, _ = setup
    forged = dataclasses.replace(_pending(contexts["alice"], files["alice_private"]), base_sha256="0" * 64)
    assert documents._update_document(forged)["ok"] is False
    assert store.get_content(files["alice_private"]) == "Alice private notes."


@pytest.mark.parametrize("not_a_request", [
    None, "update", {"document_id": "public-roadmap", "proposed_text": NEW_TEXT},
    ToolCall(tool="request_update", arguments={"document_id": "public-roadmap", "proposed_text": NEW_TEXT}),
])
def test_executor_only_accepts_a_recorded_pending_change(setup, not_a_request):
    assert documents._update_document(not_a_request) == {"ok": False, "error": "Invalid change request"}
    assert setup[0].get_content("public-roadmap") == JSON_DOCS["public-roadmap"]["content"]


def test_invalid_recorded_text_is_refused_by_the_store_rules(setup):
    store, contexts, files, _ = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    bad = "bad\x00text"
    forged = dataclasses.replace(pending, proposed_text=bad, proposed_sha256=_sha(bad))
    assert documents._update_document(forged) == {"ok": False, "error": "Invalid change request"}
    assert store.get_content(files["alice_private"]) == "Alice private notes."


# --- fail closed ---------------------------------------------------------------------

def test_executor_without_store_fails_closed_and_never_touches_json(setup):
    pending = _pending(setup[1]["bob"], "public-roadmap")
    documents.use_store(None)
    assert documents._update_document(pending) == {"ok": False, "error": "Document storage unavailable"}
    assert documents.DOCUMENTS["public-roadmap"]["content"] == JSON_DOCS["public-roadmap"]["content"]


def test_storage_error_fails_closed(setup, monkeypatch):
    store, contexts, files, _ = setup
    pending = _pending(contexts["alice"], files["alice_private"])

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, "replace_content", broken)
    assert documents._update_document(pending) == {"ok": False, "error": "Document storage unavailable"}


def test_owner_quota_is_checked_again(setup, monkeypatch):
    store, contexts, files, ids = setup
    pending = _pending(contexts["alice"], files["alice_private"])
    used = store.get_info(files["alice_private"]).size  # Alice's only file
    monkeypatch.setattr("backend.storage.document_store.DOCUMENT_MAX_TOTAL_BYTES_PER_USER", used)
    assert documents._update_document(pending) == {"ok": False, "error": "Upload quota reached"}
    assert store.get_content(files["alice_private"]) == "Alice private notes."


# --- store level: compare-and-swap and owner-checked delete -------------------------

def test_replace_content_is_a_compare_and_swap(setup):
    store, _, files, _ = setup
    old = store.get_info(files["bob_private"]).sha256
    assert store.replace_content(files["bob_private"], "v2", old) is True
    assert store.replace_content(files["bob_private"], "v3", old) is False
    assert store.get_content(files["bob_private"]) == "v2"


def test_replace_content_quota_error_is_the_store_error(setup, monkeypatch):
    store, _, files, _ = setup
    monkeypatch.setattr("backend.storage.document_store.DOCUMENT_MAX_TOTAL_BYTES_PER_USER", 1)
    with pytest.raises(QuotaExceeded):
        store.replace_content(files["bob_private"], "longer text", store.get_info(files["bob_private"]).sha256)


def test_delete_with_owner_refuses_someone_elses_file(setup):
    store, _, files, ids = setup
    assert store.delete(files["bob_private"], owner_id=ids["alice"]) is False
    assert store.get_info(files["bob_private"]) is not None
    assert store.delete(files["bob_private"], owner_id=ids["bob"]) is True


def test_delete_executor_passes_the_owner_to_the_store(setup, monkeypatch):
    store, contexts, files, ids = setup
    from backend.tools.deletions import build_pending_deletion

    seen = []
    real = store.delete
    monkeypatch.setattr(store, "delete", lambda d, owner_id=None: seen.append(owner_id) or real(d, owner_id))
    call = ToolCall(tool="delete_document", arguments={"document_id": files["alice_private"]})
    assert documents._delete_document(build_pending_deletion(contexts["alice"], call))["ok"] is True
    assert seen == [ids["alice"]]


@pytest.mark.parametrize("broken_method", ["delete", "get_info"])
def test_delete_executor_storage_error_fails_closed(setup, monkeypatch, broken_method):
    store, contexts, files, _ = setup
    from backend.tools.deletions import build_pending_deletion

    call = ToolCall(tool="delete_document", arguments={"document_id": files["alice_private"]})
    pending = build_pending_deletion(contexts["alice"], call)

    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, broken_method, broken)
    assert documents._delete_document(pending) == {"ok": False, "error": "Document storage unavailable"}
    monkeypatch.undo()
    assert store.get_info(files["alice_private"]) is not None
