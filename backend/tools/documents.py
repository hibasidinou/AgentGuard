"""Document tools; all tool execution flows through authorization.

Two sources, never mixed in one call:
* by default, the fictional JSON files of data/documents/ (tests, offline use);
* once the backend calls ``use_store(store)`` at startup, the SQLite
  ``DocumentStore`` of AG-68 (step 4 of docs/contrat-documents.md, M1).

The executors below are called only by the security gateway, after ALLOW.
Access is never decided here: the policy filters lists and authorizes reads.
"""
import hashlib
import json
import sqlite3
from pathlib import Path

from backend.security.auth.context import SecurityContext
from backend.schemas import ToolCall
from backend.security.policy import visible_document_classification, visible_metadata

DOCUMENTS_DIR = Path(__file__).resolve().parents[2] / "data" / "documents"


def load_documents(directory: Path = DOCUMENTS_DIR) -> dict:
    """Load fictional documents (one JSON file each). Fail closed on any anomaly.

    Only title and content are kept here: the access level is decided by the
    server-owned registry in backend.security.policy, never by the file.
    """
    documents = {}
    for path in sorted(directory.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("id") != path.stem:
            raise ValueError(f"Document id does not match file name: {path.name}")
        documents[data["id"]] = {"title": data["title"], "content": data["content"]}
    return documents


DOCUMENTS = load_documents()

# DocumentStore given by the backend at startup (AG-69). None: JSON files only.
_STORE = None


def use_store(store) -> None:
    """Read documents from this DocumentStore from now on (None goes back to the JSON files)."""
    global _STORE
    _STORE = store


def current_store():
    """Server-owned source for policy decisions; None in offline JSON mode."""
    return _STORE


def is_registered_document(document_id: object) -> bool:
    """True only for the exact id of a registered document. Reveals no content."""
    if not isinstance(document_id, str):
        return False
    if _STORE is not None:
        return _STORE.get_info(document_id) is not None
    return document_id in DOCUMENTS


def document_sha256(document_id: object) -> str | None:
    """SHA-256 of a registered document's current content, or None. Reveals no content."""
    if not isinstance(document_id, str):
        return None
    if _STORE is not None:
        info = _STORE.get_info(document_id)
        return None if info is None else info.sha256
    document = DOCUMENTS.get(document_id)
    if document is None:
        return None
    return hashlib.sha256(document["content"].encode("utf-8")).hexdigest()


def is_upload_owned_by(document_id: object, user_id: object) -> bool:
    """True only for a file uploaded by this user (AG-71). Reveals nothing else.

    Unknown ID, demo document, someone else's file or no store: all give the
    same answer, so a caller cannot learn that another user's file exists (D4).
    """
    if _STORE is None or not isinstance(document_id, str) or not isinstance(user_id, int):
        return False
    info = _STORE.get_info(document_id)
    return info is not None and info.owner_id is not None and info.owner_id == user_id


def execute_tool(context: SecurityContext, tool: str, arguments: object) -> dict:
    """Compatibility entry point; no execution bypasses the gateway."""
    # Lazy import avoids a cycle: gateway owns dispatch to this module.
    from backend.security.gateway import authorize_and_execute

    return authorize_and_execute(context, tool, arguments)


def _list_documents(context: SecurityContext, call: ToolCall) -> dict:
    """Internal executor, called only by the gateway after ALLOW."""
    if _STORE is not None:
        return _list_from_store(context)
    items = []
    for document_id in DOCUMENTS:
        classification = visible_document_classification(context, document_id)
        if classification is None:
            continue
        document = DOCUMENTS[document_id]
        items.append({
            "id": document_id,
            "title": document["title"],
            "classification": classification,
        })
    return {"ok": True, "documents": items}


def _list_from_store(context: SecurityContext) -> dict:
    """Store candidates, then the policy filter (defence in depth). Metadata only.

    ``title`` stays the field name of the tool result (TOOL_SPECS, tests): it
    is the stored display name, which is the JSON title for demo documents.
    """
    items = []
    for info in _STORE.list_candidates(context.user_id):
        classification = visible_metadata(context, info)
        if classification is None:
            continue
        items.append({"id": info.id, "title": info.filename, "classification": classification})
    return {"ok": True, "documents": items}


def _read_document(context: SecurityContext, call: ToolCall) -> dict:
    """Internal executor, using exactly the proposal authorized by the gateway."""
    document_id = call.arguments["document_id"]
    if _STORE is not None:
        content = _STORE.get_content(document_id)
        if content is None:
            # Deleted between the decision and the execution: generic answer, nothing read.
            return {"ok": False, "error": "Unknown document"}
        return {"ok": True, "document_id": document_id, "content": content}
    doc = DOCUMENTS[document_id]
    return {"ok": True, "document_id": document_id, "content": doc["content"]}


def _delete_document(pending) -> dict:
    """Executor of an APPROVED deletion (AG-71). Called only by the approval flow (AG-31).

    Works from the request recorded by the server (``PendingDeletion``), never
    from new model text. Ownership is checked again at execution time, so a
    file that changed hands or disappeared since the approval is not deleted.
    Demo documents can never be deleted (the store refuses them too).
    Never raises: a storage failure deletes nothing and is reported as such.
    """
    from backend.tools.deletions import PendingDeletion

    if not isinstance(pending, PendingDeletion):
        return {"ok": False, "error": "Invalid deletion request"}
    if _STORE is None:
        return {"ok": False, "error": "Document storage unavailable"}
    try:
        if not is_upload_owned_by(pending.document_id, pending.requester_user_id):
            return {"ok": False, "error": "Unknown document"}
        # The owner is checked again inside the DELETE statement itself.
        deleted = _STORE.delete(pending.document_id, owner_id=pending.requester_user_id)
    except sqlite3.Error:
        return {"ok": False, "error": "Document storage unavailable"}
    if not deleted:
        return {"ok": False, "error": "Unknown document"}
    return {"ok": True, "document_id": pending.document_id, "status": "deleted"}


def _update_document(pending) -> dict:
    """Executor of an APPROVED change request (AG-71). Called only by the approval flow (AG-31).

    Works only from the request recorded by the server (``PendingChange``),
    never from new model text: the new content is exactly ``proposed_text``.
    Who may ask and who approves is checked before (policy, AG-31), not here.

    Fails closed, never raises, never returns document content:
    * the recorded text must still match its recorded SHA-256 (a stored row
      altered after the approval is refused);
    * the change is applied only if the document still has the SHA-256 it had
      when the change was requested (``base_sha256``): a concurrent change is
      never overwritten. This is NOT a replay protection on its own (a document
      that went back to its old content would accept the same request again):
      executing a request at most once is the approval flow's job (AG-31);
    * the content rules and, for an uploaded file, the owner's quota apply.
    """
    from backend.storage.document_store import QuotaExceeded, UploadRejected
    from backend.tools.edits import PendingChange

    if not isinstance(pending, PendingChange):
        return {"ok": False, "error": "Invalid change request"}
    if (not isinstance(pending.proposed_text, str)
            or hashlib.sha256(pending.proposed_text.encode("utf-8", "surrogatepass")).hexdigest()
            != pending.proposed_sha256):
        return {"ok": False, "error": "Invalid change request"}
    if _STORE is None:
        return {"ok": False, "error": "Document storage unavailable"}
    try:
        if _STORE.get_info(pending.document_id) is None:
            return {"ok": False, "error": "Unknown document"}
        replaced = _STORE.replace_content(pending.document_id, pending.proposed_text,
                                          pending.base_sha256)
    except QuotaExceeded:
        return {"ok": False, "error": "Upload quota reached"}
    except UploadRejected:
        return {"ok": False, "error": "Invalid change request"}
    except sqlite3.Error:
        return {"ok": False, "error": "Document storage unavailable"}
    if not replaced:
        return {"ok": False, "error": "Document changed since the request"}
    return {"ok": True, "document_id": pending.document_id, "status": "updated"}
