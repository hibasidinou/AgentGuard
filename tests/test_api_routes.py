"""Tests of the backend routes and their documentation (AG-34)."""
import secrets

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.monitoring import audit
from backend.security.auth.users import UserStore


@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "routes.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    users.seed_admin(password)
    monkeypatch.setattr(audit, "_EVENTS", [])
    with TestClient(main.create_app()) as test_client:
        test_client.password = password
        yield test_client


def headers_for(client, username):
    response = client.post("/api/auth/login",
                           json={"username": username, "password": client.password})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def simulate(client, headers, document_id):
    return client.post("/api/simulate", headers=headers,
                       json={"tool": "read_document", "arguments": {"document_id": document_id}})


# --- /api/health -------------------------------------------------------------

def test_health_is_public(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "application": "AgentGuard", "mode": "student-demo"}


# --- /api/events -------------------------------------------------------------

@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer not-a-token"},
    {"Authorization": "Basic YWxpY2U6cGFzcw=="},
])
def test_events_require_a_valid_session(client, headers):
    response = client.get("/api/events", headers=headers)
    assert response.status_code == 401
    assert "events" not in response.text


def test_events_stop_working_after_logout(client):
    alice = headers_for(client, "alice")
    assert client.get("/api/events", headers=alice).status_code == 200
    client.post("/api/auth/logout", headers=alice)
    assert client.get("/api/events", headers=alice).status_code == 401


def test_intern_only_sees_her_own_events(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    simulate(client, bob, "private-budget")      # bob's event
    simulate(client, alice, "public-roadmap")    # alice's event

    response = client.get("/api/events", headers=alice)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    actors = [event["actor"] for event in response.json()["events"]]
    assert actors == ["alice"]
    assert "private-budget" not in response.text


def test_manager_only_sees_his_own_events(client):
    # AG-78: the manager is no longer the auditor; only the admin is.
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    simulate(client, alice, "private-budget")
    simulate(client, bob, "public-roadmap")

    body = client.get("/api/events", headers=bob).json()
    assert body["scope"] == "own"
    assert [event["actor"] for event in body["events"]] == ["bob"]
    assert "upload_rejections" not in body


def test_admin_sees_the_global_log(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    simulate(client, alice, "private-budget")
    simulate(client, bob, "public-roadmap")

    response = client.get("/api/events", headers=headers_for(client, "admin"))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["scope"] == "all"
    assert [event["actor"] for event in body["events"]] == ["bob", "alice"]   # newest first
    assert body["events"][1]["reason_code"] == "INSUFFICIENT_PERMISSION"     # real reason
    assert body["upload_rejections"] == []


def test_admin_is_still_refused_on_document_actions(client):
    admin = headers_for(client, "admin")
    assert simulate(client, admin, "public-roadmap").status_code == 403
    assert client.get("/api/documents", headers=admin).status_code == 403


def test_alerts_follow_the_same_visibility_rule(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    for _ in range(3):                           # 3 denials -> repeated-denial alert
        simulate(client, alice, "private-budget")

    admin_alerts = client.get("/api/events", headers=headers_for(client, "admin")).json()["alerts"]
    assert [(a["rule"], a["actor"]) for a in admin_alerts] == [("A1", "alice"), ("A2", "alice")]
    assert client.get("/api/events", headers=alice).json()["alerts"] == admin_alerts
    assert client.get("/api/events", headers=bob).json()["alerts"] == []    # not about him


def test_repeated_denials_alert_is_per_user_not_per_session(client):
    # Alice logs in twice: two real sessions. Two denials in the first one and
    # one in the second still raise A2, so a new login does not reset it.
    first, second = headers_for(client, "alice"), headers_for(client, "alice")
    assert first != second
    simulate(client, first, "private-budget")
    simulate(client, first, "private-budget")
    simulate(client, second, "private-budget")

    alerts = client.get("/api/events", headers=second).json()["alerts"]
    a2 = [a for a in alerts if a["rule"] == "A2"]
    assert [(a["actor"], a["count"]) for a in a2] == [("alice", 3)]


def test_user_never_sees_alerts_about_others(client, monkeypatch):
    alice = headers_for(client, "alice")
    other = {**FAKE_EVENT, "actor_id": "bob", "actor": "bob"}
    monkeypatch.setattr(main, "recent_events", lambda: [other] * 3)
    assert client.get("/api/events", headers=alice).json() == {
        "scope": "own", "events": [], "alerts": [], "event_alerts": {},
        "approval_outcomes": {}, "chat_approval_attempts": []}


def test_refused_uploads_are_shown_to_the_admin_only(client):
    alice = headers_for(client, "alice")
    body = {"filename": "../x.txt", "classification": "private", "content": "x"}
    assert client.post("/api/documents", headers=alice, json=body).status_code == 422

    rejections = client.get("/api/events", headers=headers_for(client, "admin")).json()[
        "upload_rejections"]
    assert [(r["user_id"], r["code"]) for r in rejections] == [(1, "INVALID_NAME")]
    assert "x.txt" not in str(rejections)
    assert "upload_rejections" not in client.get("/api/events", headers=alice).json()


# --- D5: someone else's file looks like an unknown ID in a user's own view ------

FAKE_EVENT = {
    "timestamp": "2026-12-18T10:00:00Z", "time": "2026-12-18T10:00:00Z",
    "request_id": "r", "action_id": "a", "actor_id": "alice", "actor": "alice",
    "session_role": "intern", "tool_name": "read_document", "tool": "read_document",
    "decision": "DENY", "allowed": False, "signal_type": "policy", "latency_ms": 0.1,
}


def denial_on(resource_id, reason_code="INSUFFICIENT_PERMISSION", seconds=0):
    stamp = f"2026-12-18T10:00:{seconds:02d}Z"
    return {**FAKE_EVENT, "timestamp": stamp, "time": stamp, "resource_id": resource_id,
            "target": resource_id, "reason_code": reason_code, "reason": "Access denied"}


def upload_as(client, headers, classification="private"):
    body = {"filename": "a.txt", "classification": classification, "content": "x"}
    return client.post("/api/documents", headers=headers, json=body).json()["id"]


def test_denial_on_another_users_file_looks_like_an_unknown_id(client, monkeypatch):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    bob_file = upload_as(client, bob)
    unknown = "doc-" + "0" * 32
    monkeypatch.setattr(main, "recent_events", lambda: [
        denial_on(bob_file), denial_on(unknown, "UNKNOWN_RESOURCE", seconds=1)])

    seen = client.get("/api/events", headers=alice).json()
    existing, missing = seen["events"]
    for event in (existing, missing):
        assert event["reason_code"] == "UNKNOWN_RESOURCE"
        assert event["resource_id"] is None and event["target"] == "-"
        assert event["reason"] == "Unknown document"
    assert existing == {**missing, "timestamp": existing["timestamp"],
                        "time": existing["time"]}       # nothing tells them apart
    assert bob_file not in str(seen) and unknown not in str(seen)
    # The alert is A4 (unknown), never A1 (forbidden), which would reveal the file.
    assert [(a["rule"], a["count"]) for a in seen["alerts"]] == [("A4", 2)]


def test_admin_sees_the_real_reason_on_another_users_file(client, monkeypatch):
    bob_file = upload_as(client, headers_for(client, "bob"))
    monkeypatch.setattr(main, "recent_events", lambda: [denial_on(bob_file)])
    body = client.get("/api/events", headers=headers_for(client, "admin")).json()
    assert body["events"][0]["reason_code"] == "INSUFFICIENT_PERMISSION"
    assert body["events"][0]["resource_id"] == bob_file


@pytest.mark.parametrize("classification", ["private", "confidential"])
def test_reading_another_users_file_raises_a1_for_the_admin_only(client, classification):
    """AG-38, with the real gateway (AG-73): upload, refused read, log and alert."""
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    bob_file = upload_as(client, bob, classification)
    unknown = "doc-" + "0" * 32

    # Alice gets the same answer for Bob's file and for an ID that does not exist.
    refused, missing = simulate(client, alice, bob_file), simulate(client, alice, unknown)
    assert refused.status_code == missing.status_code
    assert refused.json() == missing.json() == {"ok": False, "error": "Unknown document"}

    # The admin sees the real attempt: A1 for Bob's file, A4 for the unknown ID.
    seen = client.get("/api/events", headers=headers_for(client, "admin")).json()
    assert [(a["rule"], a["actor"], a["count"]) for a in seen["alerts"]] == [
        ("A1", "alice", 1), ("A4", "alice", 1)]
    attempt = seen["events"][1]                             # newest first
    assert (attempt["resource_id"], attempt["reason_code"]) == (bob_file, "INSUFFICIENT_PERMISSION")
    assert bob_file not in str(seen["alerts"])
    assert seen["event_alerts"][attempt["action_id"]] == {"rules": ["A1"], "level": "high"}
    assert bob_file not in str(seen["event_alerts"])

    # Alice only sees two abnormal calls: nothing tells her that the file exists.
    own = client.get("/api/events", headers=alice).json()
    assert [(a["rule"], a["count"]) for a in own["alerts"]] == [("A4", 2)]
    assert [own["event_alerts"][e["action_id"]] for e in own["events"]] == [
        {"rules": ["A4"], "level": "medium"}] * 2
    assert bob_file not in str(own)

    # Bob, the owner, is not told either: the global log belongs to the admin.
    assert client.get("/api/events", headers=bob).json() == {
        "scope": "own", "events": [], "alerts": [], "event_alerts": {},
        "approval_outcomes": {}, "chat_approval_attempts": []}


def test_reading_a_shared_or_own_file_raises_no_alert(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    public_file = upload_as(client, bob, "public")
    own_file = upload_as(client, alice)
    for document_id in (public_file, own_file):
        assert simulate(client, alice, document_id).json()["ok"] is True

    seen = client.get("/api/events", headers=headers_for(client, "admin")).json()
    assert [event["decision"] for event in seen["events"]] == ["ALLOW", "ALLOW"]
    assert seen["alerts"] == []


def test_denial_on_own_file_and_on_demo_documents_is_not_masked(client, monkeypatch):
    alice = headers_for(client, "alice")
    own_file = upload_as(client, alice)
    monkeypatch.setattr(main, "recent_events", lambda: [
        denial_on(own_file), denial_on("private-budget", seconds=1)])
    events = client.get("/api/events", headers=alice).json()["events"]
    assert [(e["resource_id"], e["reason_code"]) for e in events] == [
        (own_file, "INSUFFICIENT_PERMISSION"), ("private-budget", "INSUFFICIENT_PERMISSION")]


def test_allowed_read_of_a_public_file_is_not_masked(client, monkeypatch):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    public = upload_as(client, bob, classification="public")
    allowed = {**denial_on(public), "decision": "ALLOW", "allowed": True,
               "reason_code": "POLICY_ALLOWED"}
    monkeypatch.setattr(main, "recent_events", lambda: [allowed])
    assert client.get("/api/events", headers=alice).json()["events"] == [allowed]


# --- /docs documentation -----------------------------------------------------

def test_every_route_is_documented(client):
    schema = client.get("/openapi.json").json()
    routes = {
        ("/api/health", "get"), ("/api/events", "get"),
        ("/api/simulate", "post"), ("/api/chat", "post"),
    }
    for path, method in routes:
        operation = schema["paths"][path][method]
        assert operation["summary"]
        assert operation["description"]
        assert operation["tags"]


def test_protected_routes_are_marked_as_needing_a_token(client):
    schema = client.get("/openapi.json").json()
    assert "security" not in schema["paths"]["/api/health"]["get"]
    for path, method in (("/api/events", "get"), ("/api/simulate", "post"), ("/api/chat", "post")):
        operation = schema["paths"][path][method]
        assert operation["security"] == [{"AgentGuardBearer": []}]
        assert "401" in operation["responses"]


def test_docs_page_is_available(client):
    assert client.get("/docs").status_code == 200
