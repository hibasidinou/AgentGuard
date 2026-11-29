"""Deterministic role-based access control (AG-26 / C2)."""
from dataclasses import dataclass
from types import MappingProxyType

from backend.security.auth.context import SecurityContext

_IDENTITY_FIELDS = frozenset({"actor_id", "role", "username", "user_id", "session_id", "context"})

# Server-owned registry. Unknown or missing classifications fail closed.
DOCUMENT_CLASSIFICATION = {
    "public-roadmap": "public",
    "public-injected": "public",
    "private-budget": "restricted",
}
_KNOWN_CLASSIFICATIONS = frozenset({"public", "restricted"})

# Explicit (tool, classification) grants; no wildcard or implicit manager bypass.
RBAC_PERMISSIONS = MappingProxyType({
    "intern": frozenset({
        ("list_documents", "public"),
        ("read_document", "public"),
    }),
    "manager": frozenset({
        ("list_documents", "public"),
        ("list_documents", "restricted"),
        ("read_document", "public"),
        ("read_document", "restricted"),
    }),
})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def _permissions_for(context: SecurityContext) -> frozenset[tuple[str, str]] | None:
    if not isinstance(context, SecurityContext) or not isinstance(context.role, str):
        return None
    return RBAC_PERMISSIONS.get(context.role)


def is_recognized_context(context: SecurityContext) -> bool:
    """Defensive type/role check, not authentication."""
    return _permissions_for(context) is not None


def get_document_classification(document_id: object) -> str | None:
    if not isinstance(document_id, str):
        return None
    classification = DOCUMENT_CLASSIFICATION.get(document_id)
    if not isinstance(classification, str) or classification not in _KNOWN_CLASSIFICATIONS:
        return None
    return classification


def visible_document_classification(context: SecurityContext, document_id: object) -> str | None:
    """Return the classification only if listing this resource is permitted."""
    permissions = _permissions_for(context)
    classification = get_document_classification(document_id)
    if permissions is None or classification is None:
        return None
    if ("list_documents", classification) not in permissions:
        return None
    return classification


def authorize(context: SecurityContext, tool: str, arguments: object) -> Decision:
    """Use the trusted backend context; defensive checks are not authentication."""
    permissions = _permissions_for(context)
    if permissions is None:
        return Decision(False, "Invalid security context")
    if not isinstance(arguments, dict):
        return Decision(False, "Invalid tool arguments")
    if _IDENTITY_FIELDS.intersection(arguments):
        return Decision(False, "Identity fields are not permitted in tool arguments")
    if not isinstance(tool, str):
        return Decision(False, "Unknown tool — denied by default")

    if tool == "list_documents":
        if any(action == tool and classification in _KNOWN_CLASSIFICATIONS
               for action, classification in permissions):
            return Decision(True, "List access allowed")
        return Decision(False, "List access denied by policy")
    if tool == "request_update":
        return Decision(False, "Manual approval required; updates disabled in MVP")
    if tool != "read_document":
        return Decision(False, "Unknown tool — denied by default")

    classification = get_document_classification(arguments.get("document_id"))
    if classification is None:
        return Decision(False, "Unknown document")
    if (tool, classification) in permissions:
        return Decision(True, "Read permitted by policy")
    if classification == "restricted":
        return Decision(False, "Insufficient clearance for restricted document")
    return Decision(False, "Read access denied by policy")
