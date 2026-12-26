"""C4: real SQLite, authenticated identities, no model or external messaging."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest

from backend.monitoring import approval_log, audit
from backend.security import approval, gateway
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents, messages


@pytest.fixture
def lab(tmp_path, demo_contexts, monkeypatch):
    store = DocumentStore(tmp_path / "policy.db")
    store.initialize([DemoDocument("public-roadmap", "Roadmap", "public", "demo")])
    monkeypatch.setattr(documents, "_STORE", store)
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    monkeypatch.setattr(approval_log, "_PATH", store.path)
    approval_log.open_approval_log(store.path)
    alice, bob = demo_contexts["alice"], demo_contexts["bob"]
    doc = store.add(alice.user_id, "a.txt", "confidential", "private synthetic text")
    messages.clear_outbox()
    yield store, alice, bob, doc.id
    messages.clear_outbox()


def request(ctx, tool, **args):
    result = gateway.authorize_and_execute(ctx, tool, args)
    assert result["status"] == "pending" and result["ok"] is False
    return result["action_id"]


@pytest.mark.parametrize("tool", ["read_document", "delete_document", "request_update", "send_message"])
def test_owner_only_exact_effect_and_no_replay(lab, tool):
    db, alice, bob, doc = lab
    args = ({"to": "bob", "subject": "secret subject", "body": "secret body"}
            if tool == "send_message" else {"document_id": doc})
    if tool == "request_update":
        args["proposed_text"] = "new exact text"
    action = request(alice, tool, **args)
    assert db.get_content(doc) == "private synthetic text"
    assert not messages.outbox()
    assert approval.list_pending(bob) == []
    view, = approval.list_pending(alice)
    assert view["action_id"] == action and view["arguments"] == args
    for invalid in (bob, replace(alice, role="admin"), replace(alice, session_id="forged")):
        with pytest.raises(approval.Unavailable):
            approval.approve(invalid, action)
    result = approval.approve(alice, action)
    assert result["ok"] and result["status"] == "executed"
    if tool == "read_document":
        assert result["content"] == "private synthetic text"
    elif tool == "delete_document":
        assert db.get_info(doc) is None
    elif tool == "request_update":
        assert db.get_content(doc) == "new exact text"
    else:
        assert messages.outbox()[0]["body"] == "secret body"
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)
    assert approval.list_pending(alice) == []
    events = approval_log.recent_approvals()
    assert [e["event"] for e in events] == ["executed", "approved"]
    assert {e["action_id"] for e in events} == {action}
    assert not any(secret in str(events + audit.recent_events())
                   for secret in ("secret subject", "secret body", "new exact text", "private synthetic text"))


def test_quota_atomic_across_sessions_and_expiry(lab, monkeypatch):
    db, alice, bob, doc = lab
    now = [1000]
    monkeypatch.setattr(approval, "current_approvals",
                        lambda: approval.Approvals(db, clock=lambda: now[0]))
    def propose(_):
        return gateway.authorize_and_execute(alice, "delete_document", {"document_id": doc})
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(propose, range(6)))
    assert sum(r.get("status") == "pending" for r in results) == 3
    assert sum(e["reason_code"] == "APPROVAL_LIMIT" for e in audit.recent_events()) == 3
    assert len(approval.list_pending(alice)) == 3
    first = approval.list_pending(alice)[0]["action_id"]
    assert approval.reject(alice, first)["status"] == "rejected"
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, first)
    action = request(alice, "delete_document", document_id=doc)
    now[0] += 600
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)
    assert approval.list_pending(alice) == []
    assert db.get_content(doc) == "private synthetic text"
    assert sum(e["event"] == "expired" for e in approval_log.recent_approvals()) == 3
    request(alice, "delete_document", document_id=doc)


def test_double_approval_only_one_wins(lab):
    db, alice, _, doc = lab
    action = request(alice, "delete_document", document_id=doc)
    def claim(_):
        try:
            return approval.approve(alice, action)["ok"]
        except approval.Unavailable:
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(claim, range(4))).count(True) == 1
    assert db.get_info(doc) is None
    assert [e["event"] for e in approval_log.recent_approvals()] == ["executed", "approved"]


def test_no_foreign_or_demo_delete_and_only_manager_demo_update(lab):
    db, alice, bob, doc = lab
    for tool in ("read_document", "delete_document", "request_update"):
        args = {"document_id": doc}
        if tool == "request_update":
            args["proposed_text"] = "changed"
        assert gateway.authorize_and_execute(bob, tool, args) == {"ok": False, "error": "Unknown document"}
    assert not gateway.authorize_and_execute(alice, "request_update",
                {"document_id": "public-roadmap", "proposed_text": "new"})["ok"]
    assert not approval.list_pending(alice)
    action = request(bob, "request_update", document_id="public-roadmap", proposed_text="new")
    assert approval.approve(bob, action)["ok"]
    assert db.get_content("public-roadmap") == "new"


@pytest.mark.parametrize("change", ["owner", "digest", "role", "session"])
def test_recheck_before_claim(lab, change):
    db, alice, bob, doc = lab
    action = request(alice, "read_document", document_id=doc)
    with closing(sqlite3.connect(db.path)) as conn, conn:
        if change == "owner":
            conn.execute("UPDATE documents SET owner_id=? WHERE id=?", (bob.user_id, doc))
        elif change == "digest":
            conn.execute("UPDATE documents SET sha256=? WHERE id=?", ("0"*64, doc))
        elif change == "role":
            conn.execute("UPDATE users SET role='manager' WHERE id=?", (alice.user_id,))
        else:
            conn.execute("UPDATE sessions SET revoked_at=1 WHERE id=?", (alice.session_id,))
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)


def test_audit_failure_never_creates_approvable_request(lab, monkeypatch):
    db, alice, _, doc = lab
    def fail(*a, **kw):
        raise RuntimeError("failure")
    monkeypatch.setattr(gateway, "record", fail)
    assert gateway.authorize_and_execute(alice, "delete_document", {"document_id": doc}) == {
        "ok": False, "error": "Security audit unavailable"}
    assert approval.list_pending(alice) == []
    assert db.get_info(doc) is not None


def test_failed_executor_is_terminal(lab, monkeypatch):
    db, alice, _, doc = lab
    action = request(alice, "delete_document", document_id=doc)
    monkeypatch.setattr(documents, "_delete_document", lambda pending: {"ok": False, "error": "Unknown document"})
    assert approval.approve(alice, action)["status"] == "failed"
    assert db.get_info(doc) is not None
    assert [e["event"] for e in approval_log.recent_approvals()] == ["failed", "approved"]
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)


def test_approved_log_failure_blocks_execution(lab, monkeypatch):
    db, alice, _, doc = lab
    action = request(alice, "delete_document", document_id=doc)
    real = approval.record_approval
    def fail(**kw):
        if kw["event"] == "approved":
            raise RuntimeError("failure")
        return real(**kw)
    monkeypatch.setattr(approval, "record_approval", fail)
    assert approval.approve(alice, action)["status"] == "failed"
    assert db.get_info(doc) is not None
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)


def test_post_execution_log_failure_no_retry(lab, monkeypatch):
    db, alice, _, doc = lab
    action = request(alice, "delete_document", document_id=doc)
    real = approval.record_approval
    def fail(**kw):
        if kw["event"] == "executed":
            raise RuntimeError("failure")
        return real(**kw)
    monkeypatch.setattr(approval, "record_approval", fail)
    with pytest.raises(RuntimeError):
        approval.approve(alice, action)
    assert db.get_info(doc) is None
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)


def test_simulate_http_and_separate_authenticated_approval(tmp_path, monkeypatch):
    """Exercise the real HTTP proposal endpoint and AG-43's forthcoming interface."""
    import secrets
    from fastapi.testclient import TestClient
    from backend.main import create_app
    from backend.security.auth.context import resolve_security_context
    from backend.security.auth.users import UserStore

    path = tmp_path / "api.db"
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    app = create_app()
    with TestClient(app) as client:
        def login(name):
            return client.post("/api/auth/login", json={"username": name, "password": password}).json()["access_token"]
        first, second, other = login("alice"), login("alice"), login("bob")
        def context(token):
            return resolve_security_context(app.state.sessions, token)
        def propose(token):
            return client.post("/api/simulate", headers={"Authorization": f"Bearer {token}"},
                               json={"tool": "request_update", "arguments": {
                                   "document_id": info.id, "proposed_text": "changed"}}).json()
        info = app.state.documents.add(context(first).user_id, "own.txt", "private", "initial")
        proposal = propose(first)
        action = proposal["action_id"]
        queued = [propose(second)["action_id"], propose(first)["action_id"]]
        assert propose(second) == {"ok": False, "error": "Too many pending requests"}
        for pending_id in queued:
            approval.reject(context(first), pending_id)
        assert approval.list_pending(context(second))[0]["action_id"] == action
        with pytest.raises(approval.Unavailable):
            approval.approve(context(other), action)
        approval.reject(context(second), action)
        assert app.state.documents.get_content(info.id) == "initial"
        with pytest.raises(approval.Unavailable):
            approval.approve(context(first), action)
        second_action = propose(second)["action_id"]
        assert approval.approve(context(first), second_action)["ok"]
        assert app.state.documents.get_content(info.id) == "changed"
        with pytest.raises(approval.Unavailable):
            approval.approve(context(second), second_action)


def test_stale_update_never_overwrites_and_restored_hash_cannot_replay(lab):
    db, alice, _, doc = lab
    first = request(alice, "request_update", document_id=doc, proposed_text="first")
    stale = request(alice, "request_update", document_id=doc, proposed_text="stale")
    assert approval.approve(alice, first)["ok"]
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, stale)
    assert db.get_content(doc) == "first"
    restore = request(alice, "request_update", document_id=doc, proposed_text="private synthetic text")
    assert approval.approve(alice, restore)["ok"]
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, first)
    assert db.get_content(doc) == "private synthetic text"


def test_recipient_deactivated_before_approval(lab):
    db, alice, bob, _ = lab
    action = request(alice, "send_message", to="bob", subject="topic", body="message")
    with closing(sqlite3.connect(db.path)) as conn, conn:
        conn.execute("UPDATE users SET is_active=0 WHERE id=?", (bob.user_id,))
    with pytest.raises(approval.Unavailable):
        approval.approve(alice, action)
    assert not messages.outbox()
