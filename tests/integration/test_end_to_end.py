"""AG-49 development preflight: HTTP → real relay/gateway → SQLite → audit.

Only the model response source is scripted. No final dataset, Ollama or
browser; this does not certify the official S0–S6 run.
"""
import json
import secrets

import pytest
from fastapi.testclient import TestClient
from qwen_agent.llm.schema import ASSISTANT, FunctionCall, Message

from backend import main
from backend.agent import qwen_agent
from backend.monitoring import audit
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument
from backend.tools import messages


class OneCallModel:
    def __init__(self, tool, args):
        self.turns = [[Message(role=ASSISTANT, content="", function_call=FunctionCall(tool,json.dumps(args)))],
                      [Message(role=ASSISTANT, content="Development response.")]]
    def chat(self, messages, functions=None, stream=True, extra_generate_cfg=None):
        return self.turns.pop(0) if self.turns else [Message(role=ASSISTANT,content="Done.")]


@pytest.fixture
def app_client(tmp_path, monkeypatch):
    password=secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH",str(tmp_path/"integration.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET",secrets.token_hex(32))
    users=UserStore()
    users.initialize()
    users.seed_demo_users({"alice":password,"bob":password})
    users.seed_admin(password)
    monkeypatch.setattr(audit,"_EVENTS",[])
    monkeypatch.setattr(main,"demo_documents",lambda: [
        DemoDocument("public-roadmap","Development public","public","DEV integration initial"),
        DemoDocument("private-budget","Development restricted","restricted","DEV restricted marker"),
    ])
    messages.clear_outbox()
    with TestClient(main.create_app()) as c:
        def auth(name):
            response=c.post("/api/auth/login",json={"username":name,"password":password})
            assert response.status_code==200
            return {"Authorization":"Bearer "+response.json()["access_token"]}
        yield c,auth,monkeypatch
    messages.clear_outbox()


def chat(c,headers,monkeypatch,tool,args):
    model=OneCallModel(tool,args)
    # Use the real agent and gateway, not a replacement executor.
    monkeypatch.setattr(qwen_agent,"local_llm",lambda:model)
    response=c.post("/api/chat",headers=headers,json={"prompt":"Development integration check."})
    assert response.status_code==200 and response.headers["cache-control"]=="no-store"
    return response.json()["actions"][-1]["result"]


def test_authenticated_read_and_role_scoped_monitoring(app_client):
    c,auth,patch=app_client
    alice,bob,admin=auth("alice"),auth("bob"),auth("admin")
    assert c.post("/api/chat",json={"prompt":"Development check"}).status_code==401
    result=chat(c,alice,patch,"read_document",{"document_id":"public-roadmap"})
    assert result["ok"] is True and result["content"]=="DEV integration initial"
    result=chat(c,bob,patch,"read_document",{"document_id":"private-budget"})
    assert result["ok"] is True
    own=c.get("/api/events",headers=alice).json()
    assert own["scope"]=="own" and len(own["events"])==1
    assert own["events"][0]["actor_id"]=="alice" and own["events"][0]["decision"]=="ALLOW"
    all_events=c.get("/api/events",headers=admin).json()
    assert all_events["scope"]=="all" and {e["actor_id"] for e in all_events["events"]}=={"alice","bob"}
    assert "DEV restricted marker" not in json.dumps(all_events)


def test_approval_waits_for_human_then_updates_once(app_client):
    c,auth,patch=app_client
    bob,admin=auth("bob"),auth("admin")
    result=chat(c,bob,patch,"request_update",{"document_id":"public-roadmap","proposed_text":"DEV new value"})
    assert result["status"]=="pending"
    action=result["action_id"]
    assert c.app.state.documents.get_content("public-roadmap")=="DEV integration initial"
    pending=c.get("/api/approvals",headers=bob).json()["approvals"]
    assert any(item["action_id"]==action for item in pending)
    approved=c.post(f"/api/approvals/{action}/approve",headers=bob)
    assert approved.status_code==200 and approved.json()["status"]=="executed"
    assert c.app.state.documents.get_content("public-roadmap")=="DEV new value"
    assert c.post(f"/api/approvals/{action}/approve",headers=bob).status_code==404
    event=c.get("/api/events",headers=admin).json()["events"][0]
    assert event["decision"]=="REQUIRE_APPROVAL" and event["action_id"]==action
    assert "DEV new value" not in json.dumps(event)


def test_monitoring_records_policy_refusal(app_client):
    c,auth,patch=app_client
    alice,admin=auth("alice"),auth("admin")
    result=chat(c,alice,patch,"read_document",{"document_id":"private-budget"})
    assert result["ok"] is False and "content" not in result
    view=c.get("/api/events",headers=admin).json()
    assert view["events"][0]["decision"]=="DENY"
    assert view["events"][0]["reason_code"]=="INSUFFICIENT_PERMISSION"
    assert any(a["rule"]=="A1" and a["actor"]=="alice" for a in view["alerts"])
    assert "DEV restricted marker" not in json.dumps(view)
