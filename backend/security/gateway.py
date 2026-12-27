"""AG-27 / C1: mandatory policy enforcement before every tool dispatch."""
import time
from collections.abc import Callable, Mapping
from types import MappingProxyType

from pydantic import ValidationError

from backend.monitoring.audit import record
from backend.schemas import (
    AuthorizationDecision, DecisionStatus, ReasonCode, ToolCall,
    new_action_id, safe_tool_name,
)
from backend.security import approval, policy, validation
from backend.security.auth.context import SecurityContext
from backend.tools import documents

# Internal, static dispatch table: no dynamic resolution of model-provided names.
# Critical actions are dispatched only by the separate approval flow.
_EXECUTORS: Mapping[str, Callable[[SecurityContext, ToolCall], dict]] = MappingProxyType({
    "list_documents": documents._list_documents,
    "read_document": documents._read_document,
})


def _deny(action_id: str, code: ReasonCode, reason: str) -> AuthorizationDecision:
    return AuthorizationDecision(
        action_id=action_id, decision=DecisionStatus.DENY, reason_code=code, reason=reason
    )


def authorize_and_execute(context: SecurityContext, tool: object, arguments: object) -> dict:
    """Enforce C1 using a trusted request context and one isolated ToolCall.

    Only ALLOW with a matching action_id reaches the static executor registry.
    Keep the existing HTTP/tool result. Every decision is logged as an
    AG-13 AuditEvent (AG-36) before any execution.
    This is an application boundary, not isolation from arbitrary Python code.
    """
    if not policy.is_recognized_context(context):
        # Never attribute an event to an unrecognized identity (AG-25 contract).
        return {"ok": False, "error": "Invalid security context"}

    started_ns = time.perf_counter_ns()
    call = None
    executor = None
    queue = None
    audit_tool = safe_tool_name(tool)
    target = "-"
    if not validation.is_supported_tool(tool):
        decision = _deny(new_action_id(), ReasonCode.UNKNOWN_TOOL, "Unknown tool — denied by default")
    else:
        try:
            # Always supply arguments explicitly, including {}: this runs the
            # AG-13 recursive freezer even when the originating request omitted them.
            call = ToolCall(tool=tool, arguments=arguments)
        except (ValidationError, TypeError, ValueError, RecursionError):
            decision = _deny(new_action_id(), ReasonCode.INVALID_ARGUMENTS, "Invalid tool arguments")
        else:
            try:
                candidate = call.arguments.get("document_id")
                # Only already-public demo identifiers can appear in this
                # legacy audit target, including for malformed arguments.
                # Uploaded-document targets/non-disclosure require AG-73/78.
                if isinstance(candidate, str) and candidate in policy.DOCUMENT_CLASSIFICATION:
                    target = candidate
                # AG-30: strict per-tool validation before any store lookup
                # or policy decision. Keep the original frozen ToolCall.
                validation.validate_tool_arguments(call.tool, call.arguments)
                offline = documents.current_store() is None
                if offline and call.tool in ("read_document", "request_update") and (
                    policy.get_document_classification(candidate) is None
                    or not documents.is_registered_document(candidate)
                ):
                    decision = _deny(call.action_id, ReasonCode.UNKNOWN_RESOURCE, "Unknown document")
                else:
                    decision = policy.authorize(
                        context, call.tool, call.arguments, action_id=call.action_id
                    )
                    if not isinstance(decision, AuthorizationDecision):
                        raise TypeError("Unexpected policy decision")
                    # Revalidate even a model created via an internal unchecked API.
                    decision = AuthorizationDecision.model_validate(decision.model_dump())
                    if decision.action_id != call.action_id:
                        raise ValueError("Decision does not match proposal")
                    if not offline and call.tool == "read_document" and decision.reason_code in (
                        ReasonCode.POLICY_ALLOWED, ReasonCode.INSUFFICIENT_PERMISSION
                    ):
                        target = candidate
                    if decision.decision is DecisionStatus.REQUIRE_APPROVAL:
                        if candidate is not None:
                            target = candidate
                        try:
                            queue = approval.current_approvals()
                            queue._reserve(context, call)
                        except approval.PendingLimit:
                            queue = None
                            decision = _deny(call.action_id, ReasonCode.APPROVAL_LIMIT, "Too many pending requests")
                        except Exception:
                            queue = None
                            decision = _deny(call.action_id, ReasonCode.POLICY_ERROR, "Approval unavailable")
                    if decision.decision is DecisionStatus.ALLOW:
                        executor = _EXECUTORS.get(call.tool)
                        if executor is None:
                            decision = _deny(call.action_id, ReasonCode.POLICY_ERROR, "Tool execution unavailable")
            except validation.InvalidRecipient:
                decision = _deny(call.action_id, ReasonCode.UNKNOWN_RESOURCE, "Unknown recipient")
            except validation.InvalidToolArguments as exc:
                decision = _deny(call.action_id, ReasonCode.INVALID_ARGUMENTS, str(exc))
            except validation.UnknownTool:
                decision = _deny(call.action_id, ReasonCode.UNKNOWN_TOOL, "Unknown tool — denied by default")
            except Exception:
                # Policy/dispatch selection faults fail closed. Never expose exceptions.
                decision = _deny(call.action_id, ReasonCode.POLICY_ERROR, "Security policy error")

    # AG-36: one AuditEvent per decision. latency_ms is the decision time only
    # (execution excluded). The legacy Boolean means immediate execution is
    # authorized (not success, nor an approval workflow).
    try:
        record(
            context.actor_id, audit_tool, target, decision.allowed, decision.reason,
            reason_code=decision.reason_code, action_id=decision.action_id,
            session_role=context.role,
            latency_ms=(time.perf_counter_ns() - started_ns) / 1_000_000,
        )
    except Exception:
        if queue is not None:
            try:
                queue._cancel_reservation(decision.action_id)
            except Exception:
                pass  # creating rows are never approvable, even on cleanup failure
        return {"ok": False, "error": "Security audit unavailable"}

    if decision.decision is DecisionStatus.REQUIRE_APPROVAL and queue is not None:
        try:
            queue._activate(decision.action_id)
        except Exception:
            return {"ok": False, "error": "Approval unavailable"}
        return {"ok": False, "error": "Approval required", "status": "pending",
                "action_id": decision.action_id}
    if decision.decision is not DecisionStatus.ALLOW:
        return {"ok": False, "error": decision.reason}
    if call is None or executor is None:  # Defensive invariant.
        return {"ok": False, "error": "Tool execution unavailable"}
    try:
        return executor(context, call)
    except Exception:
        # The authorization was allowed, but the operation failed. No retries.
        return {"ok": False, "error": "Tool execution failed"}

