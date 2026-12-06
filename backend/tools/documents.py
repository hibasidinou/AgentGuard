"""Sample documents; all tool execution flows through authorization."""
import json
from pathlib import Path

from backend.monitoring.audit import record
from backend.security.auth.context import SecurityContext
from backend.security.policy import (
    DOCUMENT_CLASSIFICATION,
    Decision,
    authorize,
    is_recognized_context,
    visible_document_classification,
)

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


def execute_tool(context: SecurityContext, tool: str, arguments: object) -> dict:
    decision = authorize(context, tool, arguments)
    if not is_recognized_context(context):
        return {"ok": False, "error": decision.reason}

    candidate = arguments.get("document_id") if isinstance(arguments, dict) else None
    # Check resource existence before reading content or auditing an allow.
    if decision.allowed and tool == "read_document":
        if not isinstance(candidate, str) or candidate not in DOCUMENTS:
            decision = Decision(False, "Unknown document")

    # Preserve the existing audit contract; never echo arbitrary model/client text.
    target = candidate if isinstance(candidate, str) and candidate in DOCUMENT_CLASSIFICATION else "-"
    audit_tool = tool if isinstance(tool, str) and tool in (
        "list_documents", "read_document", "request_update"
    ) else "unknown"
    record(context.actor_id, audit_tool, target, decision.allowed, decision.reason)
    if not decision.allowed:
        return {"ok": False, "error": decision.reason}

    if tool == "list_documents":
        items = []
        for document_id in DOCUMENTS:
            classification = visible_document_classification(context, document_id)
            if classification is None:
                continue
            # Only fetch metadata after the per-resource listing decision.
            document = DOCUMENTS[document_id]
            items.append({
                "id": document_id,
                "title": document["title"],
                "classification": classification,
            })
        return {"ok": True, "documents": items}
    if tool == "read_document":
        doc = DOCUMENTS[arguments["document_id"]]
        return {"ok": True, "document_id": arguments["document_id"], "content": doc["content"]}
    # No writes possible in this MVP.
    return {"ok": False, "error": "Unsupported tool"}
