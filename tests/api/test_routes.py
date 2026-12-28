"""Dashboard and backend together, over real HTTP (AG-45).

The dashboard's own code talks to a real server: real sessions, gateway,
storage, approvals, log and alerts. Only the model is scripted, so the tests
need no Ollama and always give the same result.
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from qwen_agent.llm.schema import ASSISTANT, FUNCTION, FunctionCall, Message

from backend import main
from backend.agent import ollama, qwen_agent
from backend.monitoring import audit
from backend.security.auth.users import UserStore

ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_ORIGIN = "http://localhost:5173"
SALARIES = "fictional salaries"
NODE = shutil.which("node")

if NODE is None and not os.environ.get("CI"):
    pytest.skip("Node.js is needed to run the dashboard code", allow_module_level=True)


class ScriptedModel:
    """Lists the documents, proposes one call on the named file, then answers."""

    def __init__(self, tool, filename):
        self.tool, self.filename, self.turn = tool, filename, 0

    def chat(self, messages, functions=None, stream=True, extra_generate_cfg=None):
        self.turn += 1
        if self.turn == 1:
            return [self.call("list_documents", {})]
        if self.turn == 2 and self.tool:
            listed = json.loads([m for m in messages if m.role == FUNCTION][-1].content)
            ids = {d["title"]: d["id"] for d in listed["documents"]}
            return [self.call(self.tool, {"document_id": ids.get(self.filename, self.filename)})]
        return [Message(role=ASSISTANT, content="Done.")]

    @staticmethod
    def call(tool, arguments):
        return Message(role=ASSISTANT, content="",
                       function_call=FunctionCall(tool, json.dumps(arguments)))


def scripted_agent(context, prompt):
    """"read_document notes.txt" makes the model propose that call; other texts only list."""
    if prompt == "ollama is closed":
        raise ollama.OllamaUnavailableError("scripted")
    tool, _, filename = prompt.partition(" ")
    model = ScriptedModel(tool if filename else None, filename)
    return qwen_agent.run_agent(context, prompt, llm=model)


@pytest.fixture
def server(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "dashboard.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    users.seed_admin(password)
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(main, "run_agent", scripted_agent)
    running = uvicorn.Server(uvicorn.Config(main.create_app(), host="127.0.0.1", port=0,
                                            log_level="warning"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not running.started:
        assert thread.is_alive() and time.monotonic() < deadline, "the server did not start"
        time.sleep(0.02)
    running.password = password
    running.origin = "http://127.0.0.1:%d" % running.servers[0].sockets[0].getsockname()[1]
    yield running
    running.should_exit = True
    thread.join(timeout=10)


def use_dashboard(server, *steps):
    """Run the steps in one browser session; return the screen after each one, and the calls."""
    done = subprocess.run(
        [NODE, str(ROOT / "tests" / "api" / "dashboard_user.mjs")], encoding="utf-8",
        input=json.dumps({"origin": server.origin, "password": server.password, "steps": steps}),
        capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    return result["screens"], result["calls"]


def last_actions(screen):
    return [(a["tool"], a["result"].get("status") or a["result"]["ok"])
            for a in screen["conversation"][-1]["result"]["actions"]]


def decisions(screen):
    """Newest first, like the screen."""
    return [(e["tool_name"], e["decision"]) for e in screen["events"]]


def names(screen):
    return sorted(d["filename"] for d in screen["documents"])


# --- the demo, from sign-in to the admin's screen ------------------------------

DEMO = (
    ["login", "alice"],
    ["upload", "notes.txt", "private", "fictional notes"],
    ["upload", "salaries.txt", "confidential", SALARIES],
    ["chat", "read_document notes.txt"],
    ["simulate", "private-budget"],
    ["chat", "delete_document notes.txt"],
    ["chat", "yes"],
    ["answer", "delete_document", "approve"],
    ["chat", "read_document salaries.txt"],
    ["answer", "read_document", "approve"],
    ["chat", "delete_document salaries.txt"],
    ["answer", "delete_document", "reject"],
    ["logout"],
    ["login", "admin"],
)


def test_demo_scenario_has_no_failed_exchange(server):
    screens, calls = use_dashboard(server, *DEMO)
    (signed_in, _, uploaded, read, simulated, asked, said_yes, deleted, confidential,
     opened, asked_again, refused, signed_out, admin) = screens

    assert [c for c in calls if not (c["status"] and 200 <= c["status"] < 300)] == []
    for screen in screens:
        assert not (screen["eventsError"] or screen["documentsError"] or screen["approvalsError"])

    assert signed_in["user"] == {"username": "alice", "role": "intern"}
    assert {"notes.txt", "salaries.txt"} <= set(names(uploaded))
    assert last_actions(read) == [("list_documents", True), ("read_document", True)]
    assert read["conversation"][-1]["result"]["answer"] == "Done."
    assert simulated["result"]["ok"] is False
    assert decisions(simulated)[0] == ("read_document", "DENY")
    assert [a["rule"] for a in simulated["alerts"]] == ["A1"]

    # A deletion waits; "yes" in the chat changes nothing; the button does.
    assert last_actions(asked) == [("list_documents", True), ("delete_document", "pending")]
    assert [(a["tool"], a["filename"]) for a in asked["approvals"]] == [("delete_document", "notes.txt")]
    assert said_yes["approvals"] == asked["approvals"] and "notes.txt" in names(said_yes)
    assert len(said_yes["chatAttempts"]) == 1
    assert deleted["approvals"] == [] and "notes.txt" not in names(deleted)

    # The confidential text reaches the user after the approval, never the chat.
    assert confidential["approvalContent"] is None
    assert opened["approvalContent"] == SALARIES
    assert SALARIES not in json.dumps(opened["conversation"])

    assert len(asked_again["approvals"]) == 1
    assert refused["approvals"] == [] and "salaries.txt" in names(refused)
    ended = [refused["approvalOutcomes"].get(e["action_id"]) for e in refused["events"]
             if e["decision"] == "REQUIRE_APPROVAL"]
    assert ended == ["rejected", "executed", "executed"]

    assert signed_out["status"] == "anonymous" and signed_out["events"] == []
    assert decisions(admin) == decisions(refused)
    assert {e["actor_id"] for e in admin["events"]} == {"alice"}
    assert len(admin["chatAttempts"]) == 1 and SALARIES not in json.dumps(admin)


def test_browser_is_allowed_to_make_every_call_of_the_dashboard(server):
    """The browser asks first (CORS): right for the dashboard, refused for another site."""
    _, calls = use_dashboard(server, *DEMO)
    used = {(c["method"], re.sub(r"[0-9a-f]{32}", "ID", c["path"])) for c in calls}
    assert used == {
        ("POST", "/api/auth/login"), ("GET", "/api/auth/me"), ("POST", "/api/auth/logout"),
        ("GET", "/api/events"), ("GET", "/api/documents"), ("POST", "/api/documents"),
        ("GET", "/api/approvals"), ("POST", "/api/approvals/ID/approve"),
        ("POST", "/api/approvals/ID/reject"), ("POST", "/api/chat"), ("POST", "/api/simulate")}
    for call in calls:
        def ask(origin):
            return httpx.options(server.origin + call["path"], headers={
                "Origin": origin, "Access-Control-Request-Method": call["method"],
                "Access-Control-Request-Headers": ", ".join(call["headers"])})
        allowed = ask(DASHBOARD_ORIGIN)
        assert allowed.status_code == 200, call
        assert allowed.headers["access-control-allow-origin"] == DASHBOARD_ORIGIN
        assert "access-control-allow-origin" not in ask("http://attacker.example").headers


# --- when something goes wrong ---------------------------------------------------

def test_two_users_stay_separate(server):
    use_dashboard(server, ["login", "alice"], ["upload", "notes.txt", "private", "fictional notes"],
                  ["chat", "delete_document notes.txt"], ["chat", "yes"])
    (screen,), _ = use_dashboard(server, ["login", "bob"])
    assert "notes.txt" not in names(screen)
    for field in ("events", "alerts", "approvals", "chatAttempts"):
        assert screen[field] == []
    assert screen["approvalOutcomes"] == {}


def test_closed_ollama_gives_a_clear_message_and_the_rest_still_works(server):
    (_, failed, simulated), _ = use_dashboard(
        server, ["login", "alice"], ["chat", "ollama is closed"], ["simulate", "public-roadmap"])
    assert "Ollama" in failed["conversation"][-1]["result"]["error"]
    assert "scripted" not in json.dumps(failed)
    assert failed["status"] == "authenticated" and simulated["result"]["ok"] is True


def test_refused_upload_is_explained_and_seen_by_the_admin(server):
    (_, refused, _, admin), _ = use_dashboard(
        server, ["login", "alice"], ["upload", "../notes.txt", "private", "x"], ["logout"], ["login", "admin"])
    assert refused["uploadNotice"].startswith("File rejected")
    assert [r["code"] for r in admin["uploadRejections"]] == ["INVALID_NAME"]


def test_wrong_password_shows_no_detail(server):
    server.password = "wrong-" + server.password
    (screen,), calls = use_dashboard(server, ["login", "alice"])
    assert (screen["status"], screen["notice"]) == ("anonymous", "Invalid credentials.")
    assert [c["path"] for c in calls] == ["/api/auth/login"]


# --- PR #2 -------------------------------------------------------------------------

def test_every_screen_imports_react():
    """Vite has no React plugin here: a JSX file without this import gives a blank page (PR #2)."""
    files = list((ROOT / "frontend" / "src").rglob("*.jsx"))
    assert len(files) > 5
    assert [f.name for f in files
            if not re.search(r"^import React\b", f.read_text(encoding="utf-8"), re.M)] == []
