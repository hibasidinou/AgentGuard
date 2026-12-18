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


def test_manager_sees_events_of_every_user(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    simulate(client, alice, "private-budget")
    simulate(client, bob, "public-roadmap")

    actors = [event["actor"] for event in client.get("/api/events", headers=bob).json()["events"]]
    assert actors == ["bob", "alice"]            # newest first


def test_alerts_follow_the_same_visibility_rule(client):
    alice, bob = headers_for(client, "alice"), headers_for(client, "bob")
    for _ in range(3):                           # 3 denials -> repeated-denial alert
        simulate(client, alice, "private-budget")

    bob_alerts = client.get("/api/events", headers=bob).json()["alerts"]
    assert [(a["rule"], a["actor"]) for a in bob_alerts] == [("A1", "alice"), ("A2", "alice")]
    alice_alerts = client.get("/api/events", headers=alice).json()["alerts"]
    assert alice_alerts == bob_alerts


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


def test_intern_does_not_see_alerts_about_others(client, monkeypatch):
    alice = headers_for(client, "alice")
    monkeypatch.setattr(main, "alerts", lambda: [{"actor": "bob", "count": 3}])
    assert client.get("/api/events", headers=alice).json()["alerts"] == []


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
