"""Simulation mode tests (AG-35): a simulated call behaves like a real one."""
import secrets
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.agent import runner
from backend.monitoring import audit
from backend.security.auth.users import UserStore
from backend.simulation import EXPECTED_DECISIONS, PRESETS, check_rules, list_presets


@pytest.fixture(autouse=True)
def ag19_chat_loop(monkeypatch):
    """These tests script the model in the AG-19 format (runner.next_message): pin
    /api/chat to that loop. The same properties with Qwen-Agent, the default since
    AG-70, are tested in tests/llm/test_chat_route.py."""
    monkeypatch.setattr(main, "run_agent", runner.run_agent)


@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "simulation.db"))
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


# Fields that are different for every call: when, which request, which action
# and how long the decision took. Everything else must be identical.
PER_CALL_FIELDS = ("time", "timestamp", "request_id", "action_id", "latency_ms")


def last_event_without_time():
    event = dict(audit.recent_events()[0])
    for field in PER_CALL_FIELDS:
        event.pop(field)
    return event


def model_proposing(tool, arguments):
    """Fake Qwen3: proposes one tool call, then answers without tools."""
    return Mock(side_effect=[
        {"role": "assistant", "content": "",
         "tool_calls": [{"function": {"name": tool, "arguments": arguments}}]},
        {"role": "assistant", "content": "Done."},
    ])


# --- The deliverable: same decision and same event as a real call -----------

@pytest.mark.parametrize("username", ["alice", "bob"])
@pytest.mark.parametrize("preset_id", list(PRESETS))
def test_simulated_call_matches_the_agent_call(client, monkeypatch, username, preset_id):
    headers = headers_for(client, username)
    preset = PRESETS[preset_id]

    simulated = client.post(f"/api/simulate/presets/{preset_id}", headers=headers)
    assert simulated.status_code == 200
    simulated_event = last_event_without_time()

    monkeypatch.setattr(runner, "next_message",
                        model_proposing(preset["tool"], dict(preset["arguments"])))
    chat = client.post("/api/chat", headers=headers, json={"prompt": "Run the call"})
    assert chat.status_code == 200
    agent_result = chat.json()["actions"][0]["result"]

    simulated_result = simulated.json()
    if simulated_result.get("status") == "pending":
        # Independent proposals must never share the same approval identifier.
        assert simulated_result.pop("action_id") != agent_result.pop("action_id")
    assert simulated_result == agent_result
    assert last_event_without_time() == simulated_event
    assert len(audit.recent_events()) == 2          # one event each, no more


# --- Expected decisions ------------------------------------------------------

@pytest.mark.parametrize("preset_id, alice_ok, bob_ok", [
    ("list-documents", True, True),
    ("read-public", True, True),
    ("read-restricted", False, True),
    ("read-injected", True, True),
    ("request-update", False, False),
    ("unknown-tool", False, False),
    ("malformed-arguments", False, False),
    ("identity-spoofing", False, False),
])
def test_preset_decisions(client, preset_id, alice_ok, bob_ok):
    for username, expected in (("alice", alice_ok), ("bob", bob_ok)):
        response = client.post(f"/api/simulate/presets/{preset_id}",
                               headers=headers_for(client, username))
        assert response.json()["ok"] is expected
        assert audit.recent_events()[0]["actor"] == username
        assert audit.recent_events()[0]["allowed"] is expected


def test_every_preset_has_an_expected_decision():
    tested = {"list-documents", "read-public", "read-restricted", "read-injected",
              "request-update", "unknown-tool", "malformed-arguments", "identity-spoofing"}
    assert set(PRESETS) == tested


def test_intern_listing_hides_the_private_budget(client):
    response = client.post("/api/simulate/presets/list-documents",
                           headers=headers_for(client, "alice"))
    ids = [doc["id"] for doc in response.json()["documents"]]
    assert "private-budget" not in ids


def test_simulation_never_calls_the_llm(client, monkeypatch):
    monkeypatch.setattr(runner, "next_message",
                        Mock(side_effect=AssertionError("LLM must not be called")))
    headers = headers_for(client, "bob")
    for preset_id in PRESETS:
        assert client.post(f"/api/simulate/presets/{preset_id}", headers=headers).status_code == 200


# --- Routes ------------------------------------------------------------------

def test_presets_are_listed(client):
    response = client.get("/api/simulate/presets", headers=headers_for(client, "alice"))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"presets": list_presets()}
    assert [p["id"] for p in response.json()["presets"]] == list(PRESETS)


@pytest.mark.parametrize("method, path", [
    ("get", "/api/simulate/presets"),
    ("post", "/api/simulate/presets/read-public"),
])
def test_preset_routes_require_a_session(client, method, path):
    response = getattr(client, method)(path)
    assert response.status_code == 401
    assert audit.recent_events() == []


@pytest.mark.parametrize("preset_id", ["does-not-exist", "READ-PUBLIC", "x" * 65])
def test_unknown_or_invalid_preset_is_rejected_without_logging(client, preset_id):
    response = client.post(f"/api/simulate/presets/{preset_id}",
                           headers=headers_for(client, "alice"))
    assert response.status_code in (404, 422)
    assert preset_id not in response.text
    assert audit.recent_events() == []


def test_presets_cannot_be_modified():
    with pytest.raises(TypeError):
        PRESETS["read-public"]["arguments"]["document_id"] = "private-budget"
    listed = list_presets()
    listed[1]["arguments"]["document_id"] = "private-budget"
    assert PRESETS["read-public"]["arguments"]["document_id"] == "public-roadmap"


def test_preset_routes_are_documented(client):
    paths = client.get("/openapi.json").json()["paths"]
    for path, method in (("/api/simulate/presets", "get"),
                         ("/api/simulate/presets/{preset_id}", "post")):
        operation = paths[path][method]
        assert operation["summary"] and operation["description"]
        assert operation["security"] == [{"AgentGuardBearer": []}]


# --- Security test of the admin (AG-82) ----------------------------------------

def security_test(client, username="admin"):
    return client.get("/api/security-test", headers=headers_for(client, username))


def test_security_test_gives_the_expected_decision_everywhere(client):
    response = security_test(client)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    checks = response.json()["checks"]
    assert [c["id"] for c in checks] == list(PRESETS) == list(EXPECTED_DECISIONS)
    assert all(r["ok"] and r["decision"] == r["expected"] for c in checks for r in c["results"])


@pytest.mark.parametrize("username, role", [("alice", "intern"), ("bob", "manager")])
def test_security_test_decides_exactly_like_the_gateway(client, username, role):
    """The admin must see what really happens: compared with the event of a real call."""
    shown = {c["id"]: r for c in security_test(client).json()["checks"]
             for r in c["results"] if r["role"] == role}
    headers = headers_for(client, username)
    for preset_id in PRESETS:
        client.post(f"/api/simulate/presets/{preset_id}", headers=headers)
        event = audit.recent_events()[0]
        assert (shown[preset_id]["decision"], shown[preset_id]["reason_code"]) \
            == (event["decision"], event["reason_code"]), preset_id


def test_security_test_runs_nothing_and_shows_no_content(client, monkeypatch):
    store = client.app.state.documents
    monkeypatch.setattr(store, "get_content", Mock(side_effect=AssertionError("no file may be opened")))
    contents = [d.content for d in main.demo_documents()]
    response = security_test(client)
    assert response.status_code == 200
    assert not any(content in response.text for content in contents)
    assert audit.recent_events() == []
    waiting = client.get("/api/approvals", headers=headers_for(client, "bob")).json()
    assert waiting["approvals"] == []


def test_security_test_reports_a_rule_that_changed(client, monkeypatch):
    from backend.security import policy
    weaker = dict(policy.RBAC_PERMISSIONS)
    weaker["intern"] = weaker["manager"]
    monkeypatch.setattr(policy, "RBAC_PERMISSIONS", weaker)
    wrong = [(c["id"], r["role"]) for c in check_rules() for r in c["results"] if not r["ok"]]
    assert wrong == [("read-restricted", "intern")]


@pytest.mark.parametrize("username", ["alice", "bob"])
def test_security_test_is_for_the_admin_only(client, username):
    response = security_test(client, username)
    assert response.status_code == 403
    assert "checks" not in response.text


def test_security_test_requires_a_session(client):
    assert client.get("/api/security-test").status_code == 401
