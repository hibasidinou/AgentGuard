"""Shared message formats between the agent, the security layer and the log (AG-13).

Three messages travel through AgentGuard for every tool call:

1. ``ToolCall``: what the agent (or the simulation page) *asks* to do.
   It is untrusted: the tool name may be unknown and the arguments may be
   anything. Being a valid ``ToolCall`` never means being allowed.
2. ``AuthorizationDecision``: what the security layer *answers*:
   ALLOW, DENY or REQUIRE_APPROVAL, with a stable ``reason_code``.
3. ``AuditEvent``: what is *written in the log* afterwards. It never
   contains prompts, tool arguments or document content.

The same ``action_id`` links the three messages of one call, so a log line
can be traced back to the exact request and decision.

This module only describes formats. Who builds each message, and how the
existing code moves to these formats, is explained in docs/contrats-api.md.
"""
import math
import uuid
from datetime import datetime, timezone
from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType
from typing import Any, Literal, get_args

from pydantic import (
    BaseModel, ConfigDict, Field, field_serializer, field_validator, model_validator,
)

# --- Shared vocabulary -------------------------------------------------------

# C3 validates every known proposal, even before a tool is advertised.
ToolName = Literal["list_documents", "read_document", "request_update", "delete_document", "send_message"]
TOOL_NAMES: tuple[str, ...] = get_args(ToolName)
# AG-31/70: expand only once the approval flow and adapters are connected.
EXPOSED_TOOL_NAMES = ("list_documents", "read_document", "request_update")

# Written in the log instead of a tool name that is not in TOOL_NAMES, so
# arbitrary text from the model never reaches the log or the dashboard.
UNKNOWN_TOOL = "unknown"

# Same roles as backend/security/auth/users.py.
SessionRole = Literal["intern", "manager", "admin"]

# Short identifiers: action_id, request_id, resource_id, signal_type.
_SAFE_ID_PATTERN = r"^[A-Za-z0-9_.:-]{1,64}$"


class DecisionStatus(str, Enum):
    """The three possible answers of the security layer."""

    ALLOW = "ALLOW"                        # the tool may run
    DENY = "DENY"                          # the tool must not run
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"  # the tool waits for a human (C4)


class ReasonCode(str, Enum):
    """Why a decision was taken. Programs compare these codes, never the text."""

    POLICY_ALLOWED = "POLICY_ALLOWED"
    INVALID_CONTEXT = "INVALID_CONTEXT"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    UNKNOWN_RESOURCE = "UNKNOWN_RESOURCE"
    INSUFFICIENT_PERMISSION = "INSUFFICIENT_PERMISSION"
    UPDATE_DISABLED = "UPDATE_DISABLED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_LIMIT = "APPROVAL_LIMIT"
    POLICY_ERROR = "POLICY_ERROR"


def new_action_id() -> str:
    """A fresh random identifier for one tool call."""
    return uuid.uuid4().hex


def _freeze(value: Any) -> Any:
    """Return a read-only copy of a JSON value.

    Dictionaries become read-only mappings and lists become tuples, at every
    level. Changing the original dictionary afterwards has no effect on the
    copy, and the copy itself cannot be changed.
    """
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("argument names must be text")
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError("arguments may only contain JSON values")


def _thaw(value: Any) -> Any:
    """Plain (editable) copy of a frozen value, for JSON output only."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _check_code_matches_decision(decision: "DecisionStatus", reason_code: "ReasonCode") -> None:
    """Reject contradictory pairs, for example ALLOW + INSUFFICIENT_PERMISSION.

    Used by both the decision and the log event, so the log can never say
    something the security layer could not have decided.
    """
    allow = decision is DecisionStatus.ALLOW
    approval = decision is DecisionStatus.REQUIRE_APPROVAL
    if allow != (reason_code is ReasonCode.POLICY_ALLOWED):
        raise ValueError("ALLOW goes with POLICY_ALLOWED, and only with it")
    if approval != (reason_code is ReasonCode.APPROVAL_REQUIRED):
        raise ValueError("REQUIRE_APPROVAL goes with APPROVAL_REQUIRED, and only with it")


class _Contract(BaseModel):
    # extra="forbid": an unexpected field is an error, not silently ignored.
    # strict=True: no automatic conversion (for example "3" is not 3).
    # frozen=True: a message cannot be changed once created.
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# --- 1. Tool call proposed by the agent --------------------------------------

class ToolCall(_Contract):
    """A tool call *proposed* by the model or the simulation page (untrusted).

    ``tool`` is kept as plain text on purpose: an unknown name must still
    reach the security layer so that it can be denied and logged
    (UNKNOWN_TOOL), instead of crashing earlier. Checking each tool's
    arguments in detail is AG-30 (C3).

    Identity never comes from here: the user and role always come from the
    server-side session (SecurityContext), never from the model or the client.
    """

    # Always generated by the backend: an action_id sent by the model or the
    # client is refused (see _action_id_comes_from_backend below).
    action_id: str = Field(default_factory=new_action_id, pattern=_SAFE_ID_PATTERN)
    tool: str = Field(min_length=1, max_length=64)
    # Read-only once the ToolCall exists (see _freeze_arguments below), so the
    # arguments checked by the security layer are the ones used by the tool.
    arguments: Mapping[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _action_id_comes_from_backend(cls, data: Any) -> Any:
        if isinstance(data, Mapping) and "action_id" in data:
            raise ValueError("action_id is generated by the backend and cannot be provided")
        return data

    @field_validator("arguments", mode="after")
    @classmethod
    def _freeze_arguments(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return _freeze(value)

    @field_serializer("arguments")
    def _arguments_as_json(self, value: Mapping[str, Any]) -> dict[str, Any]:
        # Output (JSON, model_dump) gives plain dicts and lists again.
        return _thaw(value)


# --- 2. Decision of the security layer ---------------------------------------

class AuthorizationDecision(_Contract):
    """The answer of the security layer for one ToolCall.

    ``reason`` is a short sentence written by the server for humans. It must
    never contain the prompt, the arguments or document content.
    """

    action_id: str = Field(pattern=_SAFE_ID_PATTERN)
    # strict=False here only so the plain text "ALLOW" is accepted as well as
    # DecisionStatus.ALLOW; any value outside the list is still rejected.
    decision: DecisionStatus = Field(strict=False)
    reason_code: ReasonCode = Field(strict=False)
    reason: str = Field(default="", max_length=200)

    @property
    def allowed(self) -> bool:
        """True only for ALLOW: REQUIRE_APPROVAL does not run the tool either.

        Kept so the existing code that reads ``decision.allowed`` keeps working.
        """
        return self.decision is DecisionStatus.ALLOW

    @model_validator(mode="after")
    def _code_matches_decision(self):
        _check_code_matches_decision(self.decision, self.reason_code)
        return self


# --- 3. Event written in the log ---------------------------------------------

class AuditEvent(_Contract):
    """One line of the security log (C6): one event per decided tool call.

    Field list from AG-13, plus ``action_id`` (links the event to its call
    and decision) and ``actor_id`` (needed by the repeated-denial alert).
    """

    timestamp: datetime
    request_id: str = Field(pattern=_SAFE_ID_PATTERN)
    action_id: str = Field(pattern=_SAFE_ID_PATTERN)
    actor_id: str = Field(min_length=1, max_length=64)
    session_role: SessionRole | None
    tool_name: ToolName | Literal["unknown"]
    resource_id: str | None = Field(default=None, pattern=_SAFE_ID_PATTERN)
    decision: DecisionStatus = Field(strict=False)
    reason_code: ReasonCode = Field(strict=False)
    # Kind of suspicious behaviour, if any (vocabulary fixed with the alert
    # rules in AG-38). A denial alone is not proof of a prompt injection.
    signal_type: str | None = Field(default=None, pattern=_SAFE_ID_PATTERN)
    latency_ms: float = Field(ge=0)

    @field_validator("timestamp")
    @classmethod
    def _must_be_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a time zone")
        return value.astimezone(timezone.utc)

    @field_validator("latency_ms")
    @classmethod
    def _must_be_finite(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("latency_ms must be a finite number")
        return value

    @model_validator(mode="after")
    def _code_matches_decision(self):
        # Same rule as AuthorizationDecision: no contradictory line in the log.
        _check_code_matches_decision(self.decision, self.reason_code)
        return self


def safe_tool_name(tool: object) -> str:
    """Tool name as it may appear in the log: a known name, or 'unknown'."""
    return tool if isinstance(tool, str) and tool in TOOL_NAMES else UNKNOWN_TOOL

