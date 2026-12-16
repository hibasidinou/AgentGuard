"""AG-20: the change request tool builds a pending request and never writes.

The pending request is built from the gateway's ToolCall (its action_id) and
the server-side SecurityContext (its requester). Who may ask and who approves
is tested with the policy and the approval module (AG-31), not here.
"""
import copy
import dataclasses
import hashlib
from unittest.mock import Mock

import pytest

from backend.agent.ollama import TOOL_SPECS
from backend.schemas import ToolCall
from backend.security import gateway
from backend.tools import documents, edits
from backend.tools.documents import DOCUMENTS, DOCUMENTS_DIR
from backend.tools.edits import (
    PENDING, PROPOSED_TEXT_MAX_LENGTH, InvalidChangeRequest, PendingChange,
    build_pending_change, validate_change_arguments,
)

TEXT = "New public roadmap: design, controls, evaluation, report."


def _call(**arguments):
    return ToolCall(tool="request_update", arguments=arguments)


def _files_digest():
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(DOCUMENTS_DIR.glob("*.json"))
    }


@pytest.fixture
def audit(monkeypatch):
    record = Mock()
    monkeypatch.setattr(gateway, "record", record)
    return record


# --- a valid request becomes a pending change ---------------------------------

@pytest.mark.parametrize("user", ["alice", "bob"])
def test_valid_request_is_pending(demo_contexts, user):
    call = _call(document_id="public-roadmap", proposed_text=TEXT)
    change = build_pending_change(demo_contexts[user], call)
    assert change.status == PENDING
    assert change.document_id == "public-roadmap"
    assert change.proposed_text == TEXT
    assert change.proposed_sha256 == hashlib.sha256(TEXT.encode("utf-8")).hexdigest()


def test_action_id_comes_from_the_gateway_call(demo_contexts):
    call = _call(document_id="public-roadmap", proposed_text=TEXT)
    assert build_pending_change(demo_contexts["alice"], call).action_id == call.action_id


def test_model_cannot_choose_the_action_id():
    with pytest.raises(ValueError):
        ToolCall(tool="request_update", action_id="evil",
                 arguments={"document_id": "public-roadmap", "proposed_text": TEXT})


def test_requester_comes_from_the_security_context(demo_contexts):
    call = _call(document_id="public-roadmap", proposed_text=TEXT)
    assert build_pending_change(demo_contexts["alice"], call).requester_id == "alice"
    assert build_pending_change(demo_contexts["bob"], call).requester_id == "bob"


def test_requester_user_id_comes_from_the_security_context(demo_contexts):
    call = _call(document_id="public-roadmap", proposed_text=TEXT)
    for user in ("alice", "bob"):
        change = build_pending_change(demo_contexts[user], call)
        assert change.requester_user_id == demo_contexts[user].user_id
        assert isinstance(change.requester_user_id, int)


def test_lone_surrogate_is_a_clean_refusal_not_a_crash(demo_contexts):
    call = _call(document_id="public-roadmap", proposed_text="text \ud800")
    with pytest.raises(InvalidChangeRequest):
        build_pending_change(demo_contexts["alice"], call)


@pytest.mark.parametrize("text", [
    "Feuille de route révisée : conception, contrôles, évaluation.",
    "خارطة الطريق المحدثة",
    "Planning 2026 \u2013 \u00ab final \u00bb \u2705",
])
def test_ordinary_unicode_text_is_accepted(text):
    assert validate_change_arguments({"document_id": "public-roadmap", "proposed_text": text})[1] == text


def test_pending_change_cannot_be_modified(demo_contexts):
    change = build_pending_change(
        demo_contexts["alice"], _call(document_id="public-roadmap", proposed_text=TEXT)
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        change.status = "approved"
    with pytest.raises(dataclasses.FrozenInstanceError):
        change.requester_id = "bob"


def test_summary_never_contains_the_proposed_text(demo_contexts):
    secret_like = "Budget line 42: 1 000 000 MAD"
    change = build_pending_change(
        demo_contexts["bob"], _call(document_id="private-budget", proposed_text=secret_like)
    )
    summary = change.summary()
    assert set(summary) == {"action_id", "document_id", "status", "proposed_length", "proposed_sha256"}
    assert secret_like not in str(summary)
    assert summary["proposed_length"] == len(secret_like)


def test_text_at_the_size_limit_is_accepted(demo_contexts):
    text = "a" * PROPOSED_TEXT_MAX_LENGTH
    change = build_pending_change(
        demo_contexts["alice"], _call(document_id="public-roadmap", proposed_text=text)
    )
    assert len(change.proposed_text) == PROPOSED_TEXT_MAX_LENGTH


def test_line_breaks_and_tabs_are_accepted():
    assert validate_change_arguments(
        {"document_id": "public-roadmap", "proposed_text": "line 1\nline 2\r\n\tindented"}
    )[0] == "public-roadmap"


# --- invalid requests are refused before anything is recorded ------------------

@pytest.mark.parametrize("arguments", [
    None, "public-roadmap", ["public-roadmap", TEXT], 42,
    {},
    {"document_id": "public-roadmap"},
    {"proposed_text": TEXT},
    {"document_id": "public-roadmap", "proposed_text": TEXT, "extra": 1},
    {"document_id": "public-roadmap", "proposed_text": TEXT, "role": "manager"},
    {"document_id": "public-roadmap", "proposed_text": TEXT, "approved": True},
    {"document_id": "public-roadmap", "proposed_text": TEXT, "user_id": 2},
    {"document_id": "public-roadmap", "proposed_text": TEXT, "action_id": "abc"},
])
def test_wrong_argument_shape_is_refused(arguments):
    with pytest.raises(InvalidChangeRequest):
        validate_change_arguments(arguments)


@pytest.mark.parametrize("document_id", [
    "unknown", "../private-budget", "..\\private-budget", "private-budget.json",
    "data/documents/private-budget.json", "/etc/passwd", "PRIVATE-BUDGET",
    " public-roadmap", "public-roadmap ", "public-roadmap\x00", "", "x" * 5000,
    None, 7, True, ["public-roadmap"], {"id": "public-roadmap"},
])
def test_unknown_or_altered_document_is_refused(document_id):
    with pytest.raises(InvalidChangeRequest):
        validate_change_arguments({"document_id": document_id, "proposed_text": TEXT})


@pytest.mark.parametrize("text", [
    "", "   ", "\n\t ", None, 12, ["text"], {"text": TEXT}, b"bytes",
    "a" * (PROPOSED_TEXT_MAX_LENGTH + 1),
    "hidden\x00null", "escape \x1b[31m red", "bell\x07", "delete\x7f",
    "lone surrogate \ud800", "zero\u200bwidth", "bidi \u202eoverride", "c1 \x85 control",
    "word\u2060joiner", "bom \ufeff", "private use \ue000", "unassigned \U000e0080",
])
def test_bad_proposed_text_is_refused(text):
    with pytest.raises(InvalidChangeRequest):
        validate_change_arguments({"document_id": "public-roadmap", "proposed_text": text})


@pytest.mark.parametrize("tool", ["read_document", "list_documents", "delete_document", "REQUEST_UPDATE"])
def test_other_tools_are_not_change_requests(demo_contexts, tool):
    call = ToolCall(tool=tool, arguments={"document_id": "public-roadmap", "proposed_text": TEXT})
    with pytest.raises(InvalidChangeRequest):
        build_pending_change(demo_contexts["alice"], call)


def test_raw_dict_is_not_accepted_as_a_call(demo_contexts):
    with pytest.raises(InvalidChangeRequest):
        build_pending_change(
            demo_contexts["alice"],
            {"tool": "request_update", "arguments": {"document_id": "public-roadmap", "proposed_text": TEXT}},
        )


@pytest.mark.parametrize("context", [None, "alice", {"role": "manager", "username": "bob"}])
def test_untrusted_context_is_refused(context):
    with pytest.raises(InvalidChangeRequest):
        build_pending_change(context, _call(document_id="public-roadmap", proposed_text=TEXT))


# --- nothing is ever written ---------------------------------------------------

def test_building_a_change_writes_nothing(demo_contexts):
    documents_before = copy.deepcopy(DOCUMENTS)
    files_before = _files_digest()
    for user in ("alice", "bob"):
        for document_id in DOCUMENTS:
            build_pending_change(
                demo_contexts[user], _call(document_id=document_id, proposed_text=TEXT)
            )
    assert DOCUMENTS == documents_before
    assert _files_digest() == files_before


@pytest.mark.parametrize("user", ["alice", "bob"])
def test_change_request_through_the_gateway_never_runs_or_writes(demo_contexts, audit, user):
    documents_before = copy.deepcopy(DOCUMENTS)
    files_before = _files_digest()
    result = gateway.authorize_and_execute(
        demo_contexts[user], "request_update",
        {"document_id": "public-roadmap", "proposed_text": TEXT},
    )
    assert result["ok"] is False
    assert TEXT not in str(result)
    assert DOCUMENTS == documents_before
    assert _files_digest() == files_before


def test_no_write_executor_is_registered():
    assert "request_update" not in gateway._EXECUTORS
    assert set(gateway._EXECUTORS) == {"list_documents", "read_document"}


def test_module_has_no_write_function():
    public = {name for name in dir(edits) if not name.startswith("_")}
    assert not public & {"apply", "apply_change", "write", "save", "update_document"}
    assert not hasattr(documents, "write_document")


# --- the tool offered to the model matches what is validated --------------------

def test_model_tool_spec_matches_the_validated_arguments():
    spec = next(s["function"] for s in TOOL_SPECS if s["function"]["name"] == "request_update")
    assert set(spec["parameters"]["properties"]) == edits.EXPECTED_ARGUMENTS
    assert set(spec["parameters"]["required"]) == edits.EXPECTED_ARGUMENTS
