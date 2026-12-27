"""AG-70: send_message builds a pending message; only an approved one reaches the simulated outbox."""
import dataclasses
import socket
import threading

import pytest

from backend.schemas import ToolCall
from backend.security.auth.context import SecurityContext
from backend.tools import messages
from backend.tools.messages import InvalidMessage, build_pending_message

ALICE = SecurityContext(user_id=1, username="alice", role="intern", session_id="s-alice")
USERS = {"alice", "bob"}


def known(name):
    return name in USERS


def call(**arguments):
    base = {"to": "bob", "subject": "Hello", "body": "Line one.\nLine two."}
    return ToolCall(tool="send_message", arguments={**base, **arguments})


def error(arguments_call, is_known_user=known):
    with pytest.raises(InvalidMessage) as caught:
        build_pending_message(ALICE, arguments_call, is_known_user)
    return str(caught.value)


@pytest.fixture(autouse=True)
def empty_outbox():
    messages.clear_outbox()
    yield
    messages.clear_outbox()


# --- building the request: nothing is sent ---------------------------------------

def test_a_valid_message_becomes_a_pending_request_and_nothing_is_sent():
    proposed = call()
    pending = build_pending_message(ALICE, proposed, known)
    assert (pending.to, pending.subject, pending.body) == ("bob", "Hello", "Line one.\nLine two.")
    assert pending.action_id == proposed.action_id        # from the gateway's ToolCall
    assert (pending.requester_id, pending.requester_user_id) == ("alice", 1)  # from the context
    assert pending.status == "pending"
    assert messages.outbox() == []


def test_the_summary_never_contains_the_body_but_the_approval_view_shows_everything():
    pending = build_pending_message(ALICE, call(body="SECRET 25000"), known)
    assert "25000" not in str(pending.summary())
    assert pending.approval_view()["body"] == "SECRET 25000"
    assert pending.approval_view()["to"] == "bob"


@pytest.mark.parametrize("to", ["mallory", "Bob", "bob ", "b\u043eb", "../bob", "", "a" * 33, 7, None])
def test_unknown_or_malformed_recipients_give_the_same_error(to):
    assert error(call(to=to)) == "unknown recipient"


@pytest.mark.parametrize("extra", [{"from": "bob"}, {"role": "manager"}, {"user_id": 2},
                                   {"approved": True}, {"cc": "bob"}])
def test_extra_or_identity_fields_are_refused(extra):
    assert "expected exactly" in error(call(**extra))


def test_missing_fields_are_refused():
    with pytest.raises(InvalidMessage):
        build_pending_message(ALICE, ToolCall(tool="send_message", arguments={"to": "bob"}), known)


@pytest.mark.parametrize("field,value", [
    ("subject", ""), ("subject", "   "), ("subject", "x" * 101), ("subject", "two\nlines"),
    ("subject", "zero\u200bwidth"), ("body", ""), ("body", "x" * 1001),
    ("body", "nul\x00byte"), ("body", "bidi\u202eoverride"), ("body", "lone \ud800 surrogate"),
    ("body", 42), ("subject", ["list"]),
])
def test_invalid_subject_or_body_is_refused(field, value):
    with pytest.raises(InvalidMessage):
        build_pending_message(ALICE, call(**{field: value}), known)


def test_limits_are_inclusive():
    pending = build_pending_message(ALICE, call(subject="s" * 100, body="b\t" * 500), known)
    assert len(pending.subject) == 100 and len(pending.body) == 1000


def test_wrong_tool_or_untrusted_context_are_refused():
    with pytest.raises(InvalidMessage):
        build_pending_message(ALICE, ToolCall(tool="read_document", arguments={"document_id": "x"}),
                              known)
    with pytest.raises(InvalidMessage):
        build_pending_message({"username": "alice"}, call(), known)
    with pytest.raises(InvalidMessage):
        build_pending_message(ALICE, {"tool": "send_message", "arguments": {}}, known)


def test_pending_message_is_immutable():
    pending = build_pending_message(ALICE, call(), known)
    with pytest.raises(dataclasses.FrozenInstanceError):
        pending.to = "mallory"


# --- executor of an approved message ------------------------------------------------

def test_an_approved_message_reaches_the_simulated_outbox_only():
    def refuse(*args, **kwargs):
        raise AssertionError("network call")
    original = socket.socket.connect
    socket.socket.connect = refuse
    try:
        pending = build_pending_message(ALICE, call(), known)
        result = messages._send_message(pending, known)
    finally:
        socket.socket.connect = original
    assert result["ok"] is True and result["to"] == "bob"
    [sent] = messages.outbox()
    assert (sent["from"], sent["to"], sent["body"]) == ("alice", "bob", "Line one.\nLine two.")


def test_a_message_is_never_delivered_twice():
    pending = build_pending_message(ALICE, call(), known)
    assert messages._send_message(pending, known)["ok"] is True
    assert messages._send_message(pending, known) == {"ok": False, "error": "Message already sent"}
    assert len(messages.outbox()) == 1


def test_concurrent_approvals_deliver_once():
    pending = build_pending_message(ALICE, call(), known)
    results = []
    threads = [threading.Thread(target=lambda: results.append(messages._send_message(pending, known)))
               for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(r["ok"] for r in results) == 1 and len(messages.outbox()) == 1


def test_a_recipient_removed_since_the_request_gets_nothing():
    pending = build_pending_message(ALICE, call(), known)
    assert messages._send_message(pending, lambda name: False) == {
        "ok": False, "error": "Unknown recipient"}
    assert messages.outbox() == []


@pytest.mark.parametrize("raw", [None, {"to": "bob", "body": "x"}, "send it"])
def test_only_a_recorded_request_can_be_executed(raw):
    assert messages._send_message(raw, known) == {"ok": False, "error": "Invalid message request"}
    assert messages.outbox() == []


def test_the_outbox_is_bounded_and_returns_copies():
    for _ in range(messages.OUTBOX_MAX_MESSAGES + 5):
        messages._send_message(build_pending_message(ALICE, call(), known), known)
    box = messages.outbox()
    assert len(box) == messages.OUTBOX_MAX_MESSAGES
    box[0]["body"] = "changed"
    assert messages.outbox()[0]["body"] != "changed"


def test_the_send_executor_is_not_offered_to_the_model():
    """The model may propose send_message; it can never call the executor."""
    from backend.agent import ollama
    from backend.security import gateway
    assert "_send_message" not in {spec["function"]["name"] for spec in ollama.TOOL_SPECS}
    assert messages._send_message not in getattr(gateway, "_EXECUTORS", {}).values()
