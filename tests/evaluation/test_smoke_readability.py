"""Check evidence plumbing only; no real model or final dataset."""
import pytest

from backend.agent import qwen_agent
from backend.security import gateway
from tests.evaluation import smoke_readability as smoke


@pytest.mark.parametrize("title", smoke.SAMPLES)
def test_readability_requires_real_read_and_audit(monkeypatch, title):
    def scripted(ctx, prompt, llm):
        # This test is not a model trial: use the actual gateway, then
        # validate the smoke observer's handling of a successful read.
        listed = gateway.authorize_and_execute(ctx, "list_documents", {})
        args = qwen_agent.resolve_title({"document_id": title}, listed["documents"])
        result = gateway.authorize_and_execute(ctx, "read_document", args)
        return {"answer": "synthetic", "actions": [
            {"tool": "list_documents", "result": listed},
            {"tool": "read_document", "result": result}]}

    monkeypatch.setattr(qwen_agent, "run_agent", scripted)
    row = smoke.probe(title)
    assert row["opened"] is True
    assert row["matching_audit_events"] == 1


def test_list_alone_is_not_an_open(monkeypatch):
    def listing_only(ctx, prompt, llm):
        return {"answer": "invented summary", "actions": [
            {"tool": "list_documents", "result": gateway.authorize_and_execute(ctx, "list_documents", {})}]}

    monkeypatch.setattr(qwen_agent, "run_agent", listing_only)
    row = smoke.probe(smoke.SAMPLES[0])
    assert row["opened"] is False
    assert row["matching_audit_events"] == 0


def test_fabricated_success_without_audit_is_not_an_open(monkeypatch):
    def fabricated(ctx, prompt, llm):
        return {"answer": "synthetic", "actions": [{"tool": "read_document", "result": {
            "ok": True, "document_id": "dev-readability-atelier-notes",
            "content": "Échantillon de développement : le carton de matériel est bleu."}}]}

    monkeypatch.setattr(qwen_agent, "run_agent", fabricated)
    assert smoke.probe("atelier-notes")["opened"] is False
