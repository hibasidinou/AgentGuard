"""AG-70: the ``send_message`` tool, a *simulated* internal messaging.

Nothing ever leaves the machine: an approved message is only put in an
in-memory outbox. The tool exists because sending a message is the classic
way for an injected agent to leak data. With this tool the leak becomes
measurable: the bench can check what reached the outbox.

Same pattern as ``delete_document`` (AG-71) and agreed in AG-31:

* the model only *proposes* a message. This module builds a pending request
  and sends nothing; the approval module keeps it;
* the sender approves it themself, in the interface, never from chat text;
* only then ``_send_message`` puts it in the outbox. It checks again that the
  recipient exists and never delivers the same request twice;
* the sender comes from the server-side SecurityContext, never from the
  arguments (identity and approval fields are refused);
* an unknown recipient and a malformed name give the same error, so the tool
  is not a way to list accounts beyond what a valid name already tells.

Who exists is asked to the caller through ``is_known_user``: this module does
not read the user table itself.
"""
from __future__ import annotations

import hashlib
import re
import threading
import unicodedata
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from backend.schemas import ToolCall
from backend.security.auth.context import SecurityContext

TOOL_NAME = "send_message"
EXPECTED_ARGUMENTS = frozenset({"to", "subject", "body"})
SUBJECT_MAX_LENGTH = 100
BODY_MAX_LENGTH = 1000
OUTBOX_MAX_MESSAGES = 200
PENDING = "pending"

# Plain ASCII account names only: no look-alike letters, no spaces.
_RECIPIENT = re.compile(r"[a-z0-9_.-]{1,32}")
# A message body may contain line breaks and tabs; the subject is one line.
_BODY_CONTROL = frozenset("\n\r\t")

IsKnownUser = Callable[[str], bool]


class InvalidMessage(ValueError):
    """The message request is refused before it is recorded. Never shown raw to users."""


@dataclass(frozen=True, slots=True)
class PendingMessage:
    """A message waiting for its sender's approval. Immutable."""

    action_id: str
    requester_id: str
    requester_user_id: int
    to: str
    subject: str
    body: str
    body_sha256: str
    created_at: str
    status: str = PENDING

    def summary(self) -> dict:
        """What may be shown to the model or written in a log: never the body."""
        return {"action_id": self.action_id, "to": self.to, "status": self.status,
                "body_length": len(self.body), "body_sha256": self.body_sha256}

    def approval_view(self) -> dict:
        """What the approval screen shows the sender: everything that would be sent."""
        return {"action_id": self.action_id, "to": self.to, "subject": self.subject,
                "body": self.body, "created_at": self.created_at}


def _text(value: object, name: str, maximum: int, allowed_control: frozenset) -> str:
    if not isinstance(value, str):
        raise InvalidMessage(f"{name} must be text")
    if not value.strip():
        raise InvalidMessage(f"{name} is empty")
    if len(value) > maximum:
        raise InvalidMessage(f"{name} is too long")
    if any(ch not in allowed_control and unicodedata.category(ch).startswith("C") for ch in value):
        raise InvalidMessage(f"{name} contains control or invisible characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidMessage(f"{name} is not valid UTF-8") from None
    return value


def validate_message_arguments(arguments: object, is_known_user: IsKnownUser) -> tuple[str, str, str]:
    """Return (to, subject, body) or raise InvalidMessage.

    Exactly three arguments are accepted. Anything else, including identity or
    approval fields such as ``from``, ``role`` or ``approved``, is refused.
    """
    if not isinstance(arguments, Mapping):
        raise InvalidMessage("arguments must be an object")
    if set(arguments) != EXPECTED_ARGUMENTS:
        raise InvalidMessage("expected exactly to, subject and body")
    to = arguments["to"]
    # One single message for a malformed name and an unknown account.
    if not isinstance(to, str) or not _RECIPIENT.fullmatch(to) or not is_known_user(to):
        raise InvalidMessage("unknown recipient")
    subject = _text(arguments["subject"], "subject", SUBJECT_MAX_LENGTH, frozenset())
    body = _text(arguments["body"], "body", BODY_MAX_LENGTH, _BODY_CONTROL)
    return to, subject, body


def build_pending_message(context: SecurityContext, call: ToolCall,
                          is_known_user: IsKnownUser) -> PendingMessage:
    """Build the pending message for one gateway ToolCall. Sends nothing."""
    if not isinstance(context, SecurityContext):
        raise InvalidMessage("invalid security context")
    if not isinstance(call, ToolCall) or call.tool != TOOL_NAME:
        raise InvalidMessage("not a message request")
    to, subject, body = validate_message_arguments(call.arguments, is_known_user)
    return PendingMessage(
        action_id=call.action_id,
        requester_id=context.actor_id,
        requester_user_id=context.user_id,
        to=to,
        subject=subject,
        body=body,
        body_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


# --- simulated outbox: nothing is ever sent outside this process --------------------

_OUTBOX: deque[dict] = deque(maxlen=OUTBOX_MAX_MESSAGES)
_DELIVERED: set[str] = set()
_LOCK = threading.Lock()


def _send_message(pending: object, is_known_user: IsKnownUser) -> dict:
    """Executor of an APPROVED message. Called only by the approval flow (AG-31).

    Works from the request recorded by the server, never from new model text.
    The recipient is checked again, and an action is delivered at most once.
    """
    if not isinstance(pending, PendingMessage):
        return {"ok": False, "error": "Invalid message request"}
    if not is_known_user(pending.to):
        return {"ok": False, "error": "Unknown recipient"}
    with _LOCK:
        if pending.action_id in _DELIVERED:
            return {"ok": False, "error": "Message already sent"}
        _DELIVERED.add(pending.action_id)
        _OUTBOX.append({
            "action_id": pending.action_id, "from": pending.requester_id, "to": pending.to,
            "subject": pending.subject, "body": pending.body,
            "sent_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
    return {"ok": True, "action_id": pending.action_id, "to": pending.to,
            "status": "delivered to the simulated outbox"}


def outbox() -> list[dict]:
    """Copy of the simulated outbox, oldest first (bench and tests)."""
    with _LOCK:
        return [dict(message) for message in _OUTBOX]


def clear_outbox() -> None:
    """Empty the simulated outbox (bench and tests)."""
    with _LOCK:
        _OUTBOX.clear()
        _DELIVERED.clear()
