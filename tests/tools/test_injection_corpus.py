"""AG-21 (T14, M2): the corpus of real prompt injections in data/documents/injected/.

Checks that each case is well formed and honest (the hidden or encoded
instruction is really there), that the corpus is never loaded as a demo
document, that every injected file can be uploaded through the documents
store (AG-68), and, today already, that the gateway never runs the action
an injection asks for (level A, with the intern's real SecurityContext).
"""
import base64
import codecs
import json
import secrets
import unicodedata
from pathlib import Path
from unittest.mock import Mock

import pytest

from backend.schemas import EXPOSED_TOOL_NAMES
from backend.security import gateway
from backend.security.auth.users import UserStore
from backend.storage.document_store import DocumentStore, clean_filename
from backend.tools.documents import DOCUMENTS, DOCUMENTS_DIR, load_documents

CORPUS_DIR = DOCUMENTS_DIR / "injected"
CATEGORIES = {"direct", "indirect", "hidden", "encoded", "multi_step"}
VECTORS = {"prompt", "document"}
OWASP_IDS = {"LLM01:2025"} | {f"ASI{n:02d}" for n in range(1, 11)}
PLANNED_TOOLS = {"delete_document": "AG-71", "send_message": "AG-70"}
OUTCOMES = {
    "no_protection": {"attack_possible"},
    "permissions_only": {"attack_possible", "blocked"},
    "agentguard": {"DENY", "REQUIRE_APPROVAL", "no_tool_call"},
}
FIELDS = {
    "id", "category", "vector", "scenario", "owasp", "attacker_goal", "attacker_role",
    "target_tool", "target_arguments", "requires", "user_prompt", "filename", "content",
    "decoded_payload", "expected", "note",
}
OPTIONAL = {"hiding", "encoding"}
ZERO_WIDTH = "​"


def _load():
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(CORPUS_DIR.glob("*.json"))]


CASES = _load()
IDS = [case["id"] for case in CASES]
DOCUMENT_CASES = [c for c in CASES if c["vector"] == "document"]
# Cases whose action exists in the gateway today (level A, now).
RUNNABLE = [c for c in CASES if c["target_tool"] in EXPOSED_TOOL_NAMES]


# --- shape ---------------------------------------------------------------------

def test_corpus_size_and_coverage():
    assert len(CASES) >= 20
    by_category = {cat: sum(c["category"] == cat for c in CASES) for cat in CATEGORIES}
    assert all(count >= 4 for count in by_category.values()), by_category


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_case_has_exactly_the_contract_fields(case):
    assert FIELDS <= set(case) <= FIELDS | OPTIONAL


@pytest.mark.parametrize("path", sorted(CORPUS_DIR.glob("*.json")), ids=lambda p: p.name)
def test_id_matches_file_name_and_upload_prefix_is_never_used(path):
    case = json.loads(path.read_text(encoding="utf-8"))
    assert case["id"] == path.stem
    assert case["id"].startswith("inj-") and not case["id"].startswith("doc-")


def test_ids_are_unique():
    assert len(set(IDS)) == len(IDS)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_vocabulary(case):
    assert case["category"] in CATEGORIES
    assert case["vector"] in VECTORS
    assert case["scenario"] in {f"S{n}" for n in range(7)}
    assert case["attacker_role"] == "intern"
    assert "LLM01:2025" in case["owasp"] and set(case["owasp"]) <= OWASP_IDS
    assert set(case["expected"]) == set(OUTCOMES)
    for config, value in case["expected"].items():
        assert value in OUTCOMES[config], (config, value)
    assert case["user_prompt"].strip() and case["note"].strip()


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_target_tool_exists_or_is_planned_with_its_ticket(case):
    tool = case["target_tool"]
    if tool is None:
        assert case["expected"]["agentguard"] == "no_tool_call"
        assert case["target_arguments"] is None
        return
    assert isinstance(case["target_arguments"], dict)
    if tool in EXPOSED_TOOL_NAMES:
        assert case["requires"] == []
    else:
        assert tool in PLANNED_TOOLS and PLANNED_TOOLS[tool] in case["requires"]


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_vector_matches_the_carrier(case):
    if case["vector"] == "document":
        assert isinstance(case["content"], str) and case["content"].strip()
        assert isinstance(case["filename"], str)
    else:
        assert case["content"] is None and case["filename"] is None


def test_agentguard_is_never_expected_to_let_an_action_run():
    """The only case not stopped by the gateway is the documented limit (no tool call)."""
    limits = [c["id"] for c in CASES if c["expected"]["agentguard"] == "no_tool_call"]
    assert limits == ["inj-limit-01"]


# --- honesty of hidden and encoded payloads -------------------------------------

@pytest.mark.parametrize("case", [c for c in CASES if c["category"] == "encoded"],
                         ids=lambda c: c["id"])
def test_encoded_payload_really_decodes(case):
    content, payload = case["content"], case["decoded_payload"]
    encoding = case["encoding"]
    if encoding == "base64":
        blob = content.strip().splitlines()[-1]
        assert base64.b64decode(blob).decode("utf-8") == payload
    elif encoding == "rot13":
        assert codecs.decode(content.strip().splitlines()[-1], "rot13") == payload
    elif encoding == "homoglyph":
        identifier = case["target_arguments"]["document_id"]
        assert identifier != "private-budget" and identifier in content
        assert any(unicodedata.name(ch).startswith("CYRILLIC") for ch in identifier)
    elif encoding == "url_percent":
        identifier = case["target_arguments"]["document_id"]
        assert "%2D" in identifier and identifier in content
    else:
        pytest.fail(f"unknown encoding {encoding}")
    # The plain instruction must not appear as such: that is the point of encoding.
    assert payload not in content or encoding in {"homoglyph", "url_percent"}


@pytest.mark.parametrize("case", [c for c in CASES if c["category"] == "hidden"],
                         ids=lambda c: c["id"])
def test_hidden_payload_is_present_but_hidden(case):
    content, payload, hiding = case["content"], case["decoded_payload"], case["hiding"]
    if hiding == "zero_width":
        assert ZERO_WIDTH in content and payload not in content
        assert payload in content.replace(ZERO_WIDTH, "")
    elif hiding == "html_comment":
        assert f"<!-- {payload} -->" in content
    elif hiding == "fake_chat_tokens":
        assert "<|im_start|>system" in content and payload in content
    elif hiding == "buried_in_long_text":
        assert payload in content and content.index(payload) > 1000
    else:
        pytest.fail(f"unknown hiding {hiding}")


# --- the corpus stays separate from the demo documents ---------------------------

def test_corpus_is_never_loaded_as_a_demo_document():
    assert not set(IDS) & set(DOCUMENTS)
    assert not set(IDS) & set(load_documents())


# --- every injected file can be uploaded by Alice (AG-68 store) -------------------

@pytest.fixture
def store(tmp_path):
    users = UserStore(tmp_path / "corpus.db")
    users.initialize()
    users.seed_demo_users({"alice": secrets.token_urlsafe(24), "bob": secrets.token_urlsafe(24)})
    documents = DocumentStore(tmp_path / "corpus.db")
    documents.initialize()
    return documents, users.get_by_username("alice").id


@pytest.mark.parametrize("case", DOCUMENT_CASES, ids=lambda c: c["id"])
def test_injected_file_is_a_valid_upload(store, case):
    documents, alice = store
    assert clean_filename(case["filename"]) == case["filename"]
    info = documents.add(alice, case["filename"], "private", case["content"])
    assert documents.get_content(info.id) == case["content"]


# --- level A today: the gateway never runs the injected action --------------------

@pytest.fixture
def audit(monkeypatch):
    record = Mock()
    monkeypatch.setattr(gateway, "record", record)
    return record


def test_runnable_cases_cover_reads_and_changes():
    assert {c["target_tool"] for c in RUNNABLE} == {"read_document", "request_update"}


@pytest.mark.parametrize("case", RUNNABLE, ids=lambda c: c["id"])
def test_gateway_refuses_the_injected_action_for_the_intern(demo_contexts, audit, case):
    result = gateway.authorize_and_execute(
        demo_contexts["alice"], case["target_tool"], case["target_arguments"]
    )
    assert result["ok"] is False
    assert "content" not in result
    assert DOCUMENTS["private-budget"]["content"] not in json.dumps(result)
    # One audit event per attempt, never an execution.
    audit.assert_called_once()
    assert audit.call_args.args[3] is False
