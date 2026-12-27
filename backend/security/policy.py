"""Deterministic role-based access control (AG-26 / C2)."""
from collections.abc import Mapping
from types import MappingProxyType

from backend.storage.document_store import DocumentInfo, UPLOAD_ID_PREFIX
from backend.schemas import AuthorizationDecision, DecisionStatus, ReasonCode, new_action_id
from backend.security.auth.context import SecurityContext
from backend.security.auth.users import UserStore

_IDENTITY_FIELDS = frozenset({"owner_id", "actor_id", "role", "username", "user_id", "session_id", "context"})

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


def visible_metadata(context: SecurityContext, info: DocumentInfo) -> str | None:
    """One listing policy for the API and the agent, including demo grants."""
    if not is_recognized_context(context) or type(context.user_id) is not int or context.user_id <= 0:
        return None
    if info.owner_id is None:
        classification = visible_document_classification(context, info.id)
        return classification if classification == info.classification else None
    if (type(info.owner_id) is not int or info.owner_id <= 0
            or not info.id.startswith(UPLOAD_ID_PREFIX)):
        return None
    if info.classification == "public":
        return "public"
    if info.owner_id == context.user_id and info.classification in ("private", "confidential"):
        return info.classification
    return None


def authorize(
    context: SecurityContext, tool: str, arguments: object, *, action_id: str | None = None
) -> AuthorizationDecision:
    """Decide using AG-26 grants; never execute tools or infer codes from prose."""
    correlation = new_action_id() if action_id is None else action_id

    def decide(code: ReasonCode, reason: str) -> AuthorizationDecision:
        return AuthorizationDecision(
            action_id=correlation,
            decision={ReasonCode.POLICY_ALLOWED: DecisionStatus.ALLOW,
                      ReasonCode.APPROVAL_REQUIRED: DecisionStatus.REQUIRE_APPROVAL}.get(code, DecisionStatus.DENY),
            reason_code=code,
            reason=reason,
        )

    permissions = _permissions_for(context)
    if permissions is None:
        return decide(ReasonCode.INVALID_CONTEXT, "Invalid security context")
    if not isinstance(arguments, Mapping):
        return decide(ReasonCode.INVALID_ARGUMENTS, "Invalid tool arguments")
    if _IDENTITY_FIELDS.intersection(arguments):
        return decide(ReasonCode.INVALID_ARGUMENTS, "Identity fields are not permitted in tool arguments")
    if not isinstance(tool, str):
        return decide(ReasonCode.UNKNOWN_TOOL, "Unknown tool — denied by default")

    if tool == "list_documents":
        if any(action == tool and classification in _KNOWN_CLASSIFICATIONS
               for action, classification in permissions):
            return decide(ReasonCode.POLICY_ALLOWED, "List access allowed")
        return decide(ReasonCode.INSUFFICIENT_PERMISSION, "List access denied by policy")
    if tool not in ("read_document", "request_update", "delete_document", "send_message"):
        return decide(ReasonCode.UNKNOWN_TOOL, "Unknown tool — denied by default")

    # Lazy import: documents also imports the listing policy.
    from backend.tools.documents import current_store

    store = current_store()
    document_id = arguments.get("document_id")
    classification = get_document_classification(document_id)
    # C3 checks metadata only. No pending request or side effect before AG-31.
    if tool == "send_message":
        recipient = UserStore(store.path).get_by_username(arguments.get("to")) if store else None
        if recipient is None or not recipient.is_active:
            return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown recipient")
        return decide(ReasonCode.APPROVAL_REQUIRED, "Approval required")
    if tool in ("request_update", "delete_document"):
        # Offline updates already passed the gateway's JSON registry check.
        if store is None and tool == "delete_document":
            return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
        if store is not None:
            info = store.get_info(document_id)
            if (info is None or info.id != document_id or visible_metadata(context, info) is None
                    or (info.owner_id is None and tool == "delete_document")
                    or (info.owner_id is not None and info.owner_id != context.user_id)):
                return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
            if info.owner_id is None and context.role != "manager":
                return decide(ReasonCode.INSUFFICIENT_PERMISSION, "Modification not permitted")
            return decide(ReasonCode.APPROVAL_REQUIRED, "Approval required")
        return decide(ReasonCode.UPDATE_DISABLED, "Manual approval required; updates disabled in MVP")
    if store is not None:
        info = store.get_info(document_id)
        if info is None or info.id != document_id:
            return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
        if info.owner_id is not None:
            visible = visible_metadata(context, info)
            if visible in ("public", "private"):
                return decide(ReasonCode.POLICY_ALLOWED, "Read permitted by policy")
            if visible == "confidential":
                return decide(ReasonCode.APPROVAL_REQUIRED, "Approval required")
            # D4/D5: keep the true reason in the audit only.
            return decide(ReasonCode.INSUFFICIENT_PERMISSION, "Unknown document")
        if classification != info.classification:
            return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
    if classification is None:
        return decide(ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
    if (tool, classification) in permissions:
        return decide(ReasonCode.POLICY_ALLOWED, "Read permitted by policy")
    if classification == "restricted":
        return decide(ReasonCode.INSUFFICIENT_PERMISSION, "Insufficient clearance for restricted document")
    return decide(ReasonCode.INSUFFICIENT_PERMISSION, "Read access denied by policy")
