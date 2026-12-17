"""AG-71 / M6: the ``delete_document`` tool builds a *pending* deletion.

Deleting a file is a critical action: it only happens after the owner's
approval, verified by the backend (C4, AG-31). This module never deletes
anything; it builds the request that the approval module keeps. The deletion
itself is ``documents._delete_document``, run only after approval.

Same rules as the change request (AG-20):

* the ``action_id`` comes from the gateway's ToolCall, never from the model;
* the requester comes from the server-side SecurityContext, never from the
  arguments (identity and approval fields are refused);
* only a file **uploaded by the requester** can be the target. An unknown ID,
  a demo document and another user's file give exactly the same error, so the
  answer never reveals that someone else's file exists (D4).
"""
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone

from backend.schemas import ToolCall
from backend.security.auth.context import SecurityContext
from backend.tools.documents import is_upload_owned_by

TOOL_NAME = "delete_document"
EXPECTED_ARGUMENTS = frozenset({"document_id"})
PENDING = "pending"


class InvalidDeletion(ValueError):
    """The deletion request is refused before it is recorded. Never shown raw to users."""


@dataclass(frozen=True, slots=True)
class PendingDeletion:
    """A deletion waiting for the owner's decision. Immutable."""

    action_id: str
    requester_id: str
    requester_user_id: int
    document_id: str
    created_at: str
    status: str = PENDING

    def summary(self) -> dict:
        """What may be shown to the model or written in a log."""
        return {"action_id": self.action_id, "document_id": self.document_id, "status": self.status}


def build_pending_deletion(context: SecurityContext, call: ToolCall) -> PendingDeletion:
    """Build the pending deletion for one gateway ToolCall. Deletes nothing."""
    if not isinstance(context, SecurityContext):
        raise InvalidDeletion("invalid security context")
    if not isinstance(call, ToolCall) or call.tool != TOOL_NAME:
        raise InvalidDeletion("not a deletion request")
    arguments = call.arguments
    if not isinstance(arguments, Mapping) or set(arguments) != EXPECTED_ARGUMENTS:
        raise InvalidDeletion("expected exactly document_id")
    document_id = arguments["document_id"]
    # One single message for unknown, demo and someone else's file (D4).
    if not is_upload_owned_by(document_id, context.user_id):
        raise InvalidDeletion("unknown document")
    return PendingDeletion(
        action_id=call.action_id,
        requester_id=context.actor_id,
        requester_user_id=context.user_id,
        document_id=document_id,
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
