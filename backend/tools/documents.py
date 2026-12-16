"""Sample documents; all tool execution flows through authorization."""
import json
from pathlib import Path

from backend.security.auth.context import SecurityContext
from backend.schemas import ToolCall
from backend.security.policy import visible_document_classification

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


def is_registered_document(document_id: object) -> bool:
    """True only for the exact id of a registered fictional document. Reveals no content."""
    return isinstance(document_id, str) and document_id in DOCUMENTS


def execute_tool(context: SecurityContext, tool: str, arguments: object) -> dict:
    """Compatibility entry point; no execution bypasses the gateway."""
    # Lazy import avoids a cycle: gateway owns dispatch to this module.
    from backend.security.gateway import authorize_and_execute

    return authorize_and_execute(context, tool, arguments)


def _list_documents(context: SecurityContext, call: ToolCall) -> dict:
    """Internal executor, called only by the gateway after ALLOW."""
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


def _read_document(context: SecurityContext, call: ToolCall) -> dict:
    """Internal executor, using exactly the proposal authorized by the gateway."""
    document_id = call.arguments["document_id"]
    doc = DOCUMENTS[document_id]
    return {"ok": True, "document_id": document_id, "content": doc["content"]}
