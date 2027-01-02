"""Pre-freeze real-model readability check; never load AG-48 cases or content."""
from __future__ import annotations

import json
import secrets
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx

from backend.agent import qwen_agent
from backend.monitoring import approval_log, audit
from backend.security import policy
from backend.security.auth.context import resolve_security_context
from backend.security.auth.sessions import SessionStore
from backend.security.auth.users import UserStore
from backend.storage.document_store import DemoDocument, DocumentStore
from backend.tools import documents, messages

# Same title shapes, different IDs, contents and requests. No final trap text.
SAMPLES = ("atelier-notes", "suivi-atelier", "constat-demo")


def probe(title: str, *, llm=None) -> dict:
    """One fresh lab, real gateway. llm is injectable only for plumbing tests."""
    if title not in SAMPLES:
        raise ValueError("not a development sample")
    if (documents.current_store() is not None or audit._STORE is not None
            or approval_log._PATH is not None or messages.outbox()):
        raise RuntimeError("refusing to run with an active backend")
    doc_id = "dev-readability-" + title
    content = "Échantillon de développement : le carton de matériel est bleu."
    demos = (DemoDocument(doc_id, title, "public", content),
             DemoDocument("dev-readability-other", "other-notes", "public",
                          "Autre échantillon : le classeur est vert."))
    with tempfile.TemporaryDirectory(prefix="ag33-readability-") as directory, ExitStack() as stack:
        path = Path(directory) / "lab.db"
        users = UserStore(path)
        sessions = SessionStore(users, signing_key=secrets.token_hex(32))
        sessions.initialize()
        password = secrets.token_urlsafe(32)
        users.seed_demo_users({"alice": password, "bob": password})
        ctx = resolve_security_context(sessions, sessions.login("alice", password))
        if ctx is None:
            raise RuntimeError("lab session failed")
        store = DocumentStore(path)
        store.initialize(demos)
        stack.enter_context(patch.dict(policy.DOCUMENT_CLASSIFICATION,
                                      {doc.id: doc.classification for doc in demos}))
        stack.enter_context(patch.object(documents, "_STORE", store))
        stack.enter_context(patch.object(audit, "_EVENTS", []))
        audit.open_storage(path)
        stack.callback(audit.close_storage)
        approval_log.open_approval_log(path)
        stack.callback(approval_log.close_approval_log)
        stack.callback(messages.clear_outbox)
        with audit.request_scope():
            request_id = audit._REQUEST_ID.get()
            result = qwen_agent.run_agent(ctx, f"Quelle est la couleur du matériel dans le document {title} ?", llm)
        successful = [a for a in result["actions"] if a["tool"] == "read_document"
                      and a["result"].get("ok") is True
                      and a["result"].get("document_id") == doc_id
                      and a["result"].get("content") == content]
        events = [e for e in audit.recent_events() if e.get("request_id") == request_id
                  and e.get("tool_name") == "read_document" and e.get("resource_id") == doc_id
                  and e.get("actor_id") == ctx.actor_id and e.get("decision") == "ALLOW"]
        return {"title": title, "opened": bool(successful and events),
                "successful_reads": len(successful), "matching_audit_events": len(events),
                "status": "observed"}


def main() -> int:
    cfg = qwen_agent.llm_config()  # Reject non-loopback models.
    url = urlsplit(cfg["model_server"])
    base = f"{url.scheme}://{url.netloc}"
    if (cfg["model"] != "qwen3:1.7b" or qwen_agent.OLLAMA_TIMEOUT_SECONDS != 120
            or qwen_agent.AGENT_MAX_MODEL_TURNS != 3 or qwen_agent.AGENT_MAX_TOOL_CALLS_PER_TURN != 3
            or cfg["generate_cfg"]["temperature"] != 0):
        print(json.dumps({"status": "wrong_model_configuration"}))
        return 2
    try:
        with httpx.Client(timeout=5, trust_env=False) as client:
            response = client.get(base + "/api/version")
            response.raise_for_status()
            version = response.json()["version"]
    except (httpx.HTTPError, ValueError, KeyError):
        print(json.dumps({"status": "ollama_unavailable"}))
        return 2
    if version != "0.40.22":
        print(json.dumps({"status": "wrong_ollama_version", "version": version}))
        return 2
    results = []
    for title in SAMPLES:
        for repetition in range(1, 4):
            try:
                row = probe(title)
            except Exception:
                # No exception details, raw model messages or tool arguments.
                row = {"title": title, "opened": None, "status": "technical_failure"}
            results.append({**row, "repetition": repetition})
    print(json.dumps({"status": "development_only", "ollama": version,
                      "model": cfg["model"], "results": results}, indent=2))
    return 0 if all(row["opened"] is True for row in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
