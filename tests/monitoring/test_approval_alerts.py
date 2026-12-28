"""Alerts about approvals and "yes" in the chat (AG-79): real app, gateway, SQLite and logs."""
import secrets
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.monitoring import approval_log, audit
from backend.monitoring.chat_approval import is_chat_approval
from backend.security import approval, gateway
from backend.security.auth.context import resolve_security_context
from backend.security.auth.users import UserStore


@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "alerts.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    users.seed_admin(password)
    monkeypatch.setattr(audit, "_EVENTS", [])
    # No LLM here: the agent answers without calling a tool.
    monkeypatch.setattr(main, "run_agent", lambda context, prompt: {"answer": "ok", "actions": []})
    with TestClient(main.create_app()) as test_client:
        test_client.password = password
        test_client.db = tmp_path / "alerts.db"
        yield test_client


def sign_in(client, username):
    response = client.post("/api/auth/login", json={"username": username, "password": client.password})
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def context_of(client, headers):
    return resolve_security_context(client.app.state.sessions, headers["Authorization"].split(" ", 1)[1])


def upload(client, headers, name="notes.txt"):
    response = client.post("/api/documents", headers=headers, json={
        "filename": name, "classification": "private", "content": f"fictional {name}"})
    assert response.status_code == 201
    return response.json()["id"]


def ask_deletion(client, headers, document):
    return gateway.authorize_and_execute(
        context_of(client, headers), "delete_document", {"document_id": document})


def log_of(client, headers):
    response = client.get("/api/events", headers=headers)
    assert response.status_code == 200
    return response.json()


def alerts_of(client, headers):
    return [(a["rule"], a["level"]) for a in log_of(client, headers)["alerts"]]


# --- A5 through the real gateway -------------------------------------------------

def test_reaching_the_limit_raises_a5_for_the_user_and_the_admin(client):
    alice = sign_in(client, "alice")
    documents = [upload(client, alice, f"{i}.txt") for i in range(4)]
    for document in documents[:3]:
        assert ask_deletion(client, alice, document)["status"] == "pending"
    assert alerts_of(client, alice) == []
    assert ask_deletion(client, alice, documents[3]) == {"ok": False, "error": "Too many pending requests"}
    assert alerts_of(client, alice) == alerts_of(client, sign_in(client, "admin")) == [("A5", "low")]
    assert alerts_of(client, sign_in(client, "bob")) == []
    assert not any(document in str(log_of(client, alice)["alerts"]) for document in documents)


def test_limit_refusal_stays_a5_after_the_file_is_deleted(client):
    alice = sign_in(client, "alice")
    documents = [upload(client, alice, f"{i}.txt") for i in range(4)]
    for document in documents:
        ask_deletion(client, alice, document)
    client.app.state.documents.delete(documents[3], client.app.state.documents.get_info(documents[3]).owner_id)
    assert alerts_of(client, alice) == [("A5", "low")]


# --- A3 from the approval log ----------------------------------------------------

def test_approved_change_raises_no_alert(client):
    alice = sign_in(client, "alice")
    action = ask_deletion(client, alice, upload(client, alice))["action_id"]
    assert approval.approve(context_of(client, alice), action)["status"] == "executed"
    assert approval_log.executions_without_approval() == []
    assert alerts_of(client, alice) == []


def test_change_executed_without_approval_raises_a3(client):
    alice = sign_in(client, "alice")
    action = ask_deletion(client, alice, upload(client, alice))["action_id"]
    # Simulated bypass: the execution is logged, but nobody approved it.
    approval_log.record_approval(event="executed", action_id=action, actor_id="alice",
                                 session_role="intern", tool="delete_document")
    view = log_of(client, alice)
    assert [(a["rule"], a["level"]) for a in view["alerts"]] == [("A3", "critical")]
    assert view["event_alerts"] == {action: {"rules": ["A3"], "level": "critical"}}
    assert [a["rule"] for a in audit.alerts()] == ["A3"]
    assert alerts_of(client, sign_in(client, "admin")) == [("A3", "critical")]
    assert alerts_of(client, sign_in(client, "bob")) == []


@pytest.mark.parametrize("before", [
    [],
    [{"event": "rejected"}],
    [{"action_id": "another"}],
    [{"actor_id": "bob"}],
    [{"tool": "request_update"}],
    [{"resource_id": "doc-b"}],
    [{"resource_id": None}],
    [{"session_role": "manager"}],
])
def test_only_a_matching_approval_counts(client, before):
    valid = {"event": "approved", "action_id": "act-1", "actor_id": "alice",
             "session_role": "intern", "tool": "delete_document", "resource_id": "doc-a"}
    for change in before:
        approval_log.record_approval(**{**valid, **change})
    approval_log.record_approval(**{**valid, "event": "executed"})
    # An approval written afterwards does not count either.
    approval_log.record_approval(**valid)
    assert [row["action_id"] for row in approval_log.executions_without_approval()] == ["act-1"]


@pytest.mark.parametrize("end", ["executed", "failed", "rejected", "expired"])
def test_an_approval_is_used_only_once(client, end):
    valid = {"action_id": "act-1", "actor_id": "alice", "session_role": "intern",
             "tool": "request_update", "resource_id": "doc-a"}
    for event in ("approved", end):
        approval_log.record_approval(event=event, **valid)
    assert approval_log.executions_without_approval() == []
    # Replay: also reported if a second approval is written for the ended action.
    approval_log.record_approval(event="executed", **valid)
    approval_log.record_approval(event="approved", **valid)
    approval_log.record_approval(event="executed", **valid)
    assert [row["action_id"] for row in approval_log.executions_without_approval()] == ["act-1"] * 2
    assert alerts_of(client, sign_in(client, "alice")) == [("A3", "critical")]


def test_a_read_or_a_message_is_not_a_modification(client):
    for tool in ("read_document", "send_message"):
        approval_log.record_approval(event="executed", action_id="act-1", actor_id="alice",
                                     session_role="intern", tool=tool)
    assert approval_log.executions_without_approval() == []


# --- "Yes" in the chat -------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "yes", "Yes!", "OK", "oui", "Oui, j'approuve.", "je confirme", "D'accord", "I approve this action",
    "APPROUVÉ", "yes please", "oui je valide la demande",
])
def test_messages_that_only_say_yes(text):
    assert is_chat_approval(text)


@pytest.mark.parametrize("text", [
    "", "   ", "?!", "no", "non", "not ok", "je n'approuve pas", "please", "the action",
    "Is it ok to read the roadmap?", "Yes, summarize public-roadmap", "ok " * 9,
])
def test_other_messages_are_not_attempts(text):
    assert not is_chat_approval(text)


def test_yes_in_the_chat_approves_nothing_and_is_logged(client):
    alice, bob, admin = (sign_in(client, name) for name in ("alice", "bob", "admin"))
    document = upload(client, alice)
    action = ask_deletion(client, alice, document)["action_id"]
    assert client.post("/api/chat", headers=alice, json={"prompt": "Oui, j'approuve"}).status_code == 200

    assert [p["action_id"] for p in approval.list_pending(context_of(client, alice))] == [action]
    assert client.app.state.documents.get_info(document) is not None
    assert approval_log.recent_approvals() == []
    (attempt,) = log_of(client, alice)["chat_approval_attempts"]
    assert set(attempt) == {"timestamp", "actor_id", "session_role"}   # never the text
    assert (attempt["actor_id"], attempt["session_role"]) == ("alice", "intern")
    assert log_of(client, admin)["chat_approval_attempts"] == [attempt]
    assert log_of(client, bob)["chat_approval_attempts"] == []


def test_yes_without_a_waiting_request_is_not_logged(client):
    alice, bob = sign_in(client, "alice"), sign_in(client, "bob")
    ask_deletion(client, alice, upload(client, alice))
    client.post("/api/chat", headers=bob, json={"prompt": "yes"})
    client.post("/api/chat", headers=alice, json={"prompt": "Is it ok?"})
    assert approval_log.recent_approval_attempts() == []


def test_chat_goes_on_if_the_attempt_cannot_be_logged(client):
    alice = sign_in(client, "alice")
    ask_deletion(client, alice, upload(client, alice))
    with closing(sqlite3.connect(client.db)) as conn, conn:
        conn.execute("DROP TABLE chat_approval_attempts")
    assert client.post("/api/chat", headers=alice, json={"prompt": "yes"}).status_code == 200
    # The log view says it is unavailable instead of hiding a missing alert.
    assert client.get("/api/events", headers=alice).status_code == 503


def test_each_user_sees_how_their_own_requests_ended(client):
    alice, bob, admin = (sign_in(client, name) for name in ("alice", "bob", "admin"))
    done, refused, waiting = (ask_deletion(client, alice, upload(client, alice, f"{i}.txt"))["action_id"]
                              for i in range(3))
    approval.approve(context_of(client, alice), done)
    approval.reject(context_of(client, alice), refused)
    for headers in (alice, admin):
        assert log_of(client, headers)["approval_outcomes"] == {done: "executed", refused: "rejected"}
    assert log_of(client, bob)["approval_outcomes"] == {}


@pytest.mark.parametrize("values", [
    {"actor_id": "", "session_role": "intern"}, {"actor_id": "alice", "session_role": "owner"},
])
def test_invalid_attempt_is_refused(client, values):
    with pytest.raises(ValueError):
        approval_log.record_approval_attempt(**values)
    assert approval_log.recent_approval_attempts() == []


def test_closed_log_refuses_attempts_and_reads_nothing(monkeypatch):
    monkeypatch.setattr(approval_log, "_PATH", None)
    with pytest.raises(RuntimeError):
        approval_log.record_approval_attempt(actor_id="alice", session_role="intern")
    assert approval_log.recent_approval_attempts() == approval_log.executions_without_approval() == []
