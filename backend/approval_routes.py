"""Routes of the approvals screen (AG-43), on top of backend/security/approval.py (AG-31).

This file decides nothing. The approval module checks again, for every
request, who the user is, what the request was and whether it can still be
answered. The client only sends the ID of the request: never a tool, a text,
a user or a role.

These routes are separate from the chat on purpose: the model never sees this
list, and a "yes" typed in the chat approves nothing.
"""
import sqlite3
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Request, Response

from backend.security import approval
from backend.security.auth.http import AuthenticatedContext

_NO_STORE = {"Cache-Control": "no-store"}
# Only these fields of the answer leave the server.
_RESULT_FIELDS = ("ok", "action_id", "status", "error", "document_id", "content")

ActionId = Annotated[str, Path(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")]

router = APIRouter(prefix="/api/approvals", tags=["approvals"], responses={
    401: {"description": "Not signed in, or the session is invalid or expired"},
    403: {"description": "The admin has no request to approve"},
    503: {"description": "Approval service unavailable"},
})
_ERROR_404 = {404: {"description": "Unknown, expired, already answered, or someone else's request "
                                   "(always the same answer)"}}


def _call(action, *args):
    """Run one approval function; every error becomes a fixed, generic answer."""
    try:
        return action(*args)
    except approval.Unavailable:
        # Same answer for a missing, expired or foreign request: it never
        # reveals that someone else's request exists.
        raise HTTPException(404, "Approval unavailable", headers=_NO_STORE) from None
    except (sqlite3.Error, OSError, RuntimeError, ValueError):
        # Never retried here: the action may already have happened.
        raise HTTPException(503, "Approval service unavailable", headers=_NO_STORE) from None


def _with_filename(item: dict, store) -> dict:
    """Add the file name kept by the server: easier to recognise than an ID."""
    document_id = item["arguments"].get("document_id")
    info = store.get_info(document_id) if document_id else None
    return {**item, "filename": info.filename if info else None}


@router.get("", summary="List my requests waiting for approval",
            description=("Signed-in document users only. The pending requests this user may answer, as "
                         "recorded by the server (tool, document or message, requester, times), never "
                         "the model's text."))
def list_approvals(context: AuthenticatedContext, request: Request, response: Response):
    response.headers.update(_NO_STORE)
    store = request.app.state.documents
    return {"approvals": _call(
        lambda: [_with_filename(item, store) for item in approval.list_pending(context)])}


@router.post("/{action_id}/approve", responses=_ERROR_404, summary="Approve one request and run it",
             description=("Signed-in document users only. The server checks again who approves and that "
                          "nothing changed, then runs exactly the recorded action, at most once. For a "
                          "confidential file, the content is returned here only, never to the model."))
def approve(action_id: ActionId, context: AuthenticatedContext, response: Response):
    response.headers.update(_NO_STORE)
    result = _call(approval.approve, context, action_id)
    return {key: result[key] for key in _RESULT_FIELDS if key in result}


@router.post("/{action_id}/reject", responses=_ERROR_404, summary="Refuse one request",
             description="Signed-in document users only. The action is not run and cannot be approved later.")
def reject(action_id: ActionId, context: AuthenticatedContext, response: Response):
    response.headers.update(_NO_STORE)
    return _call(approval.reject, context, action_id)
