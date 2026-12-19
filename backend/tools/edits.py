"""AG-20 / T13: the change request tool, `request_update` (`request_edit` in the proposal).

A change request never writes anything. It only builds a *pending* request,
which a human must approve before any change is made (C4, AG-31).

Who calls this module: only the security gateway, with the ToolCall it has
just created and the SecurityContext of the request. So:

* the ``action_id`` always comes from the gateway's ToolCall, never from the
  model or the client (a ToolCall refuses an ``action_id`` in its input);
* the requester always comes from the server-side SecurityContext, never from
  the arguments (identity and approval fields are refused);
* the document must be one of the registered fictional documents.

Whether the user may ask for this change, and who approves it, is decided by
the security policy and the approval module (AG-31), not here. This module
does not store requests either: the approval module keeps them. Once a
request is approved, ``documents._update_document`` applies it (AG-71).
"""
import hashlib
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from backend.schemas import ToolCall
from backend.security.auth.context import SecurityContext
from backend.tools.documents import document_sha256, is_registered_document

TOOL_NAME = "request_update"
EXPECTED_ARGUMENTS = frozenset({"document_id", "proposed_text"})
PROPOSED_TEXT_MAX_LENGTH = 2000
PENDING = "pending"

# Line breaks and tabs are normal in a text. Every other character of Unicode
# category C is refused: control characters (NUL, escape, C1), invisible format
# characters (zero-width, bidirectional overrides), surrogates, private use and
# unassigned code points. Same rule as uploaded filenames.
_ALLOWED_CONTROL = frozenset("\n\r\t")


class InvalidChangeRequest(ValueError):
    """The change request is refused before it is recorded. Never shown raw to users."""


@dataclass(frozen=True, slots=True)
class PendingChange:
    """A change request waiting for a human decision. Immutable."""

    action_id: str
    requester_id: str
    requester_user_id: int
    document_id: str
    proposed_text: str
    proposed_sha256: str
    # SHA-256 of the document when the change was requested: the approved
    # change is applied only if the document has not changed since (AG-71).
    base_sha256: str
    created_at: str
    status: str = PENDING

    def summary(self) -> dict:
        """What may be shown to the model or written in a log: never the proposed text."""
        return {
            "action_id": self.action_id,
            "document_id": self.document_id,
            "status": self.status,
            "proposed_length": len(self.proposed_text),
            "proposed_sha256": self.proposed_sha256,
        }


def validate_change_arguments(arguments: object) -> tuple[str, str]:
    """Return (document_id, proposed_text) or raise InvalidChangeRequest.

    Exactly two arguments are accepted. Anything else, including identity or
    approval fields such as ``role`` or ``approved``, is refused.
    """
    if not isinstance(arguments, Mapping):
        raise InvalidChangeRequest("arguments must be an object")
    if set(arguments) != EXPECTED_ARGUMENTS:
        raise InvalidChangeRequest("expected exactly document_id and proposed_text")

    document_id = arguments["document_id"]
    if not is_registered_document(document_id):
        raise InvalidChangeRequest("unknown document")

    text = arguments["proposed_text"]
    if not isinstance(text, str):
        raise InvalidChangeRequest("proposed_text must be text")
    if not text.strip():
        raise InvalidChangeRequest("proposed_text is empty")
    if len(text) > PROPOSED_TEXT_MAX_LENGTH:
        raise InvalidChangeRequest("proposed_text is too long")
    if any(ch not in _ALLOWED_CONTROL and unicodedata.category(ch).startswith("C") for ch in text):
        raise InvalidChangeRequest("proposed_text contains control or invisible characters")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidChangeRequest("proposed_text is not valid UTF-8") from None
    return document_id, text


def build_pending_change(context: SecurityContext, call: ToolCall) -> PendingChange:
    """Build the pending request for one gateway ToolCall. Writes nothing."""
    if not isinstance(context, SecurityContext):
        raise InvalidChangeRequest("invalid security context")
    if not isinstance(call, ToolCall) or call.tool != TOOL_NAME:
        raise InvalidChangeRequest("not a change request")
    document_id, text = validate_change_arguments(call.arguments)
    base_sha256 = document_sha256(document_id)
    if base_sha256 is None:
        raise InvalidChangeRequest("unknown document")
    return PendingChange(
        action_id=call.action_id,
        requester_id=context.actor_id,
        requester_user_id=context.user_id,
        document_id=document_id,
        proposed_text=text,
        proposed_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        base_sha256=base_sha256,
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
