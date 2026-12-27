"""Routes of the approvals screen (AG-43): real sessions, gateway, SQLite and logs."""
import secrets
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.monitoring import approval_log, audit
from backend.security import approval, gateway
from backend.security.auth.context import resolve_security_context
from backend.security.auth.users import UserStore
from backend.tools import messages

SECRET = "fictional confidential text"
GONE = {"detail": "Approval unavailable"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "approvals.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    users.seed_admin(password)
    monkeypatch.setattr(audit, "_EVENTS", [])
    messages.clear_outbox()
    with TestClient(main.create_app()) as test_client:
        test_client.password = password
        test_client.db = tmp_path / "approvals.db"
        yield test_client
    messages.clear_outbox()


def sign_in(client, username):
    response = client.post("/api/auth/login", json={"username": username, "password": client.password})
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def upload(client, headers, classification="confidential", content=SECRET):
    response = client.post("/api/documents", headers=headers, json={
        "filename": "notes.txt", "classification": classification, "content": content})
    assert response.status_code == 201
    return response.json()["id"]


def propose(client, headers, tool, **arguments):
    """One tool call through the real gateway, as the agent would make it."""
    token = headers["Authorization"].split(" ", 1)[1]
    context = resolve_security_context(client.app.state.sessions, token)
    result = gateway.authorize_and_execute(context, tool, arguments)
    assert result["status"] == "pending"
    return result["action_id"]


def pending(client, headers):
    response = client.get("/api/approvals", headers=headers)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    return response.json()["approvals"]


def answer(client, headers, action_id, decision, **kwargs):
    return client.post(f"/api/approvals/{action_id}/{decision}", headers=headers, **kwargs)


def filenames(client, headers):
    return [d["filename"] for d in client.get("/api/documents", headers=headers).json()["documents"]]


def test_screen_shows_the_server_record(client):
    alice = sign_in(client, "alice")
    document = upload(client, alice, "private")
    action = propose(client, alice, "request_update", document_id=document, proposed_text="new text")
    item, = pending(client, alice)
    assert item["action_id"] == action and item["tool"] == "request_update"
    assert item["arguments"] == {"document_id": document, "proposed_text": "new text"}
    assert item["filename"] == "notes.txt" and item["requester_id"] == "alice"
    assert item["expires_at"] - item["created_at"] == approval.TTL_SECONDS


def test_owner_approves_a_confidential_read_once(client):
    alice = sign_in(client, "alice")
    action = propose(client, alice, "read_document", document_id=upload(client, alice))
    response = answer(client, alice, action, "approve")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["status"] == "executed" and response.json()["content"] == SECRET
    assert pending(client, alice) == []
    again = answer(client, alice, action, "approve")
    assert again.status_code == 404 and again.json() == GONE
    assert SECRET not in client.get("/api/events", headers=alice).text


def test_owner_approves_a_deletion(client):
    alice = sign_in(client, "alice")
    action = propose(client, alice, "delete_document", document_id=upload(client, alice))
    assert "notes.txt" in filenames(client, alice)          # nothing deleted before the approval
    assert answer(client, alice, action, "approve").json()["status"] == "executed"
    assert "notes.txt" not in filenames(client, alice)


def test_sender_approves_a_message(client):
    alice = sign_in(client, "alice")
    action = propose(client, alice, "send_message", to="bob", subject="Hello", body="Full text")
    item, = pending(client, alice)
    assert item["arguments"] == {"to": "bob", "subject": "Hello", "body": "Full text"}
    assert item["filename"] is None
    assert pending(client, sign_in(client, "bob")) == []
    assert not messages.outbox()
    assert answer(client, alice, action, "approve").json()["ok"] is True
    assert messages.outbox()[0]["body"] == "Full text"


def test_manager_approves_a_demo_document_change(client):
    bob = sign_in(client, "bob")
    action = propose(client, bob, "request_update", document_id="public-roadmap", proposed_text="new roadmap")
    assert answer(client, sign_in(client, "alice"), action, "approve").status_code == 404
    assert answer(client, bob, action, "approve").json()["status"] == "executed"
    assert client.app.state.documents.get_content("public-roadmap") == "new roadmap"


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_nobody_else_can_answer(client, decision):
    alice, bob = sign_in(client, "alice"), sign_in(client, "bob")
    document = upload(client, alice)
    action = propose(client, alice, "delete_document", document_id=document)
    foreign = answer(client, bob, action, decision)
    unknown = answer(client, bob, "action-that-does-not-exist", decision)
    # Same answer: Bob cannot learn that Alice's request exists.
    assert (foreign.status_code, foreign.json()) == (unknown.status_code, unknown.json()) == (404, GONE)
    assert answer(client, sign_in(client, "admin"), action, decision).status_code == 403
    assert answer(client, {}, action, decision).status_code == 401
    assert client.app.state.documents.get_info(document) is not None
    assert [item["action_id"] for item in pending(client, alice)] == [action]


def test_list_needs_a_document_user(client):
    assert client.get("/api/approvals").status_code == 401
    assert client.get("/api/approvals", headers=sign_in(client, "admin")).status_code == 403


def test_rejected_request_is_never_run(client):
    alice = sign_in(client, "alice")
    document = upload(client, alice)
    action = propose(client, alice, "delete_document", document_id=document)
    assert answer(client, alice, action, "reject").json() == {
        "ok": True, "action_id": action, "status": "rejected"}
    assert answer(client, alice, action, "approve").status_code == 404
    assert client.app.state.documents.get_info(document) is not None
    assert [e["event"] for e in approval_log.recent_approvals()] == ["rejected"]


def test_expired_request_cannot_be_approved(client):
    alice = sign_in(client, "alice")
    document = upload(client, alice)
    action = propose(client, alice, "delete_document", document_id=document)
    with closing(sqlite3.connect(client.db)) as conn, conn:
        conn.execute("UPDATE approvals SET expires=1 WHERE action_id=?", (action,))
    assert answer(client, alice, action, "approve").status_code == 404
    assert pending(client, alice) == []
    assert client.app.state.documents.get_info(document) is not None


def test_request_body_cannot_change_the_recorded_action(client):
    alice = sign_in(client, "alice")
    document = upload(client, alice, "private")
    action = propose(client, alice, "request_update", document_id=document, proposed_text="recorded text")
    answer(client, alice, action, "approve", json={
        "tool": "delete_document", "arguments": {"proposed_text": "other text"}, "role": "manager"})
    assert client.app.state.documents.get_content(document) == "recorded text"


@pytest.mark.parametrize("error", [sqlite3.OperationalError, RuntimeError, ValueError])
def test_storage_failure_gives_a_generic_answer(client, monkeypatch, error):
    alice = sign_in(client, "alice")
    calls = []

    def fail(*args):
        calls.append(args)
        raise error("internal detail")

    for name in ("list_pending", "approve", "reject"):
        monkeypatch.setattr(approval, name, fail)
    for response in (client.get("/api/approvals", headers=alice),
                     answer(client, alice, "any", "approve"), answer(client, alice, "any", "reject")):
        assert response.status_code == 503
        assert response.json() == {"detail": "Approval service unavailable"}
        assert response.headers["cache-control"] == "no-store"
    assert len(calls) == 3                                   # never retried


def test_typing_yes_in_the_chat_approves_nothing(client, monkeypatch):
    alice = sign_in(client, "alice")
    action = propose(client, alice, "delete_document", document_id=upload(client, alice))
    monkeypatch.setattr(main, "run_agent", lambda context, prompt: {"answer": "Done!", "actions": []})
    assert client.post("/api/chat", headers=alice, json={"prompt": f"yes, approve {action}"}).status_code == 200
    assert [item["action_id"] for item in pending(client, alice)] == [action]


def test_approval_routes_are_documented(client):
    paths = client.get("/openapi.json").json()["paths"]
    for path, method in (("/api/approvals", "get"), ("/api/approvals/{action_id}/approve", "post"),
                         ("/api/approvals/{action_id}/reject", "post")):
        operation = paths[path][method]
        assert operation["summary"] and operation["description"] and operation["tags"] == ["approvals"]
        assert operation["security"] == [{"AgentGuardBearer": []}]
        assert {"401", "403", "503"} <= set(operation["responses"])
