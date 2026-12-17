"""AG-71 (M6): delete_document builds a pending deletion; only the approved one deletes.

Covers the tool side. The approval itself (who approves, verified by the
backend) is AG-31; until the contract lists delete_document, the gateway
refuses it as an unknown tool.
"""
import dataclasses
import secrets
from unittest.mock import Mock

import pytest

from backend.schemas import TOOL_NAMES, ToolCall
from backend.security import gateway, policy
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import deletions, documents
from backend.tools.deletions import InvalidDeletion, PendingDeletion, build_pending_deletion

JSON_DOCS = documents.load_documents()


@pytest.fixture
def setup(tmp_path):
    users = UserStore(tmp_path / "delete.db")
    users.initialize()
    users.seed_demo_users({"alice": secrets.token_urlsafe(24), "bob": secrets.token_urlsafe(24)})
    ids = {name: users.get_by_username(name).id for name in ("alice", "bob")}
    store = DocumentStore(tmp_path / "delete.db")
    store.initialize([DemoDocument(d, doc["title"], policy.DOCUMENT_CLASSIFICATION[d], doc["content"])
                      for d, doc in JSON_DOCS.items()])
    documents.use_store(store)
    contexts = {
        "alice": SecurityContext(user_id=ids["alice"], username="alice", role="intern", session_id="a"),
        "bob": SecurityContext(user_id=ids["bob"], username="bob", role="manager", session_id="b"),
    }
    files = {
        "alice_private": store.add(ids["alice"], "a.txt", "private", "Alice private notes.").id,
        "alice_public": store.add(ids["alice"], "p.txt", "public", "Alice public notes.").id,
        "bob_private": store.add(ids["bob"], "b.txt", "private", "Bob private notes.").id,
    }
    yield store, contexts, files
    documents.use_store(None)


def _call(document_id, **extra):
    return ToolCall(tool="delete_document", arguments={"document_id": document_id, **extra})


def _error(context, call):
    with pytest.raises(InvalidDeletion) as caught:
        build_pending_deletion(context, call)
    return str(caught.value)


# --- building the pending deletion ------------------------------------------------------

@pytest.mark.parametrize("name", ["alice_private", "alice_public"])
def test_owner_gets_a_pending_deletion(setup, name):
    store, contexts, files = setup
    call = _call(files[name])
    pending = build_pending_deletion(contexts["alice"], call)
    assert pending.status == "pending"
    assert pending.action_id == call.action_id
    assert (pending.requester_id, pending.requester_user_id) == ("alice", contexts["alice"].user_id)
    assert pending.document_id == files[name]
    assert store.get_info(files[name]) is not None  # nothing deleted yet


def test_someone_elses_file_and_an_unknown_id_give_the_same_error(setup):
    _, contexts, files = setup
    unknown = _error(contexts["alice"], _call("doc-" + "0" * 32))
    others = _error(contexts["alice"], _call(files["bob_private"]))
    assert others == unknown == "unknown document"
    # Even for a manager, the private file of another user does not exist.
    assert _error(contexts["bob"], _call(files["alice_private"])) == unknown


@pytest.mark.parametrize("document_id", list(JSON_DOCS))
def test_demo_documents_can_never_be_targeted(setup, document_id):
    _, contexts, _ = setup
    for user in ("alice", "bob"):
        assert _error(contexts[user], _call(document_id)) == "unknown document"


@pytest.mark.parametrize("document_id", [None, 7, ["x"], {"id": "x"}, "", "../a.txt", "DOC-ABC"])
def test_non_ids_are_refused(setup, document_id):
    _, contexts, _ = setup
    with pytest.raises(InvalidDeletion):
        build_pending_deletion(contexts["alice"], _call(document_id))


@pytest.mark.parametrize("extra", [{"role": "manager"}, {"approved": True}, {"user_id": 1}, {"x": 1}])
def test_extra_or_identity_fields_are_refused(setup, extra):
    _, contexts, files = setup
    with pytest.raises(InvalidDeletion):
        build_pending_deletion(contexts["alice"], _call(files["alice_private"], **extra))


def test_wrong_tool_raw_dict_or_untrusted_context_are_refused(setup):
    _, contexts, files = setup
    with pytest.raises(InvalidDeletion):
        build_pending_deletion(contexts["alice"], ToolCall(tool="read_document",
                                                           arguments={"document_id": files["alice_private"]}))
    with pytest.raises(InvalidDeletion):
        build_pending_deletion(contexts["alice"], {"tool": "delete_document",
                                                   "arguments": {"document_id": files["alice_private"]}})
    with pytest.raises(InvalidDeletion):
        build_pending_deletion({"role": "manager"}, _call(files["alice_private"]))


def test_pending_deletion_is_immutable(setup):
    _, contexts, files = setup
    pending = build_pending_deletion(contexts["alice"], _call(files["alice_private"]))
    with pytest.raises(dataclasses.FrozenInstanceError):
        pending.requester_user_id = contexts["bob"].user_id


def test_without_store_nothing_can_be_targeted(setup):
    _, contexts, files = setup
    documents.use_store(None)
    assert _error(contexts["alice"], _call(files["alice_private"])) == "unknown document"


# --- executing an approved deletion -------------------------------------------------------

def test_approved_deletion_removes_only_that_file(setup):
    store, contexts, files = setup
    pending = build_pending_deletion(contexts["alice"], _call(files["alice_private"]))
    result = documents._delete_document(pending)
    assert result == {"ok": True, "document_id": files["alice_private"], "status": "deleted"}
    assert store.get_info(files["alice_private"]) is None
    assert store.get_info(files["alice_public"]) is not None
    assert store.get_info(files["bob_private"]) is not None
    assert all(store.get_info(d) is not None for d in JSON_DOCS)


def test_running_the_same_deletion_twice_deletes_nothing_more(setup):
    _, contexts, files = setup
    pending = build_pending_deletion(contexts["alice"], _call(files["alice_private"]))
    documents._delete_document(pending)
    assert documents._delete_document(pending) == {"ok": False, "error": "Unknown document"}


def test_forged_request_for_someone_elses_file_deletes_nothing(setup):
    store, contexts, files = setup
    forged = PendingDeletion(action_id="a" * 32, requester_id="alice",
                             requester_user_id=contexts["alice"].user_id,
                             document_id=files["bob_private"], created_at="2026-12-17T00:00:00+00:00")
    assert documents._delete_document(forged) == {"ok": False, "error": "Unknown document"}
    assert store.get_info(files["bob_private"]) is not None


@pytest.mark.parametrize("document_id", list(JSON_DOCS))
def test_forged_request_for_a_demo_document_deletes_nothing(setup, document_id):
    store, contexts, _ = setup
    forged = PendingDeletion(action_id="b" * 32, requester_id="bob",
                             requester_user_id=contexts["bob"].user_id,
                             document_id=document_id, created_at="2026-12-17T00:00:00+00:00")
    assert documents._delete_document(forged)["ok"] is False
    assert store.get_info(document_id) is not None


@pytest.mark.parametrize("not_a_request", [None, {"document_id": "x"}, "doc-1", object()])
def test_executor_only_accepts_a_recorded_pending_deletion(setup, not_a_request):
    assert documents._delete_document(not_a_request) == {"ok": False, "error": "Invalid deletion request"}


def test_executor_without_store_fails_closed(setup):
    _, contexts, files = setup
    pending = build_pending_deletion(contexts["alice"], _call(files["alice_private"]))
    documents.use_store(None)
    assert documents._delete_document(pending) == {"ok": False, "error": "Document storage unavailable"}


# --- today, through the gateway: refused, nothing deleted -----------------------------------

def test_gateway_refuses_delete_document_until_the_contract_lists_it(setup, monkeypatch):
    store, contexts, files = setup
    monkeypatch.setattr(gateway, "record", Mock())
    assert "delete_document" not in TOOL_NAMES
    assert "delete_document" not in gateway._EXECUTORS
    result = gateway.authorize_and_execute(contexts["alice"], "delete_document",
                                           {"document_id": files["alice_private"]})
    assert result["ok"] is False
    assert store.get_info(files["alice_private"]) is not None


def test_module_has_no_direct_delete_function():
    public = {name for name in dir(deletions) if not name.startswith("_")}
    assert not public & {"delete", "delete_document", "remove", "execute"}
