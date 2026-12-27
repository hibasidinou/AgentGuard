"""AG-30 / C3: strict validation of the existing frozen tool proposal.

This module only validates shape, never authorizes or executes tools. The
gateway must pass the same immutable ToolCall to policy and execution, not
the Pydantic model's output. Registry and ownership checks are separate.
"""
import unicodedata
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from backend.tools.edits import PROPOSED_TEXT_MAX_LENGTH

# Same safe identifier vocabulary as AG-13. Values are exact: no stripping,
# case folding, Unicode normalization or interpretation as file paths.
DocumentId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")]


class _Arguments(BaseModel):
    model_config = ConfigDict(
        strict=True, extra="forbid", frozen=True, hide_input_in_errors=True
    )


class ListDocumentsArguments(_Arguments):
    pass


class ReadDocumentArguments(_Arguments):
    document_id: DocumentId


class DeleteDocumentArguments(ReadDocumentArguments):
    # A valid demo ID must reach the same D4 decision as any non-owned ID.
    pass


class SendMessageArguments(_Arguments):
    # Keep in sync with AG-70's simulated outbox. No lookup during validation.
    to: Annotated[str, Field(pattern=r"^[a-z0-9_.-]{1,32}$")]
    subject: Annotated[str, Field(min_length=1, max_length=100)]
    body: Annotated[str, Field(min_length=1, max_length=1000)]

    @field_validator("subject")
    @classmethod
    def single_line(cls, value: str) -> str:
        if "\u2028" in value or "\u2029" in value:
            raise ValueError("Invalid subject")
        return _checked_text(value, "")

    @field_validator("body")
    @classmethod
    def message_body(cls, value: str) -> str:
        return _checked_text(value, "\t\r\n")


def _checked_text(value: str, allowed: str) -> str:
    if not value.strip() or any(
        char not in allowed and unicodedata.category(char).startswith("C")
        for char in value
    ):
        raise ValueError("Invalid text")
    return value


class RequestUpdateArguments(ReadDocumentArguments):
    # Existing AG-20 change-request constraints; no write is enabled here.
    proposed_text: Annotated[str, Field(min_length=1, max_length=PROPOSED_TEXT_MAX_LENGTH)]

    @field_validator("proposed_text")
    @classmethod
    def text_is_valid(cls, value: str) -> str:
        return _checked_text(value, "\t\r\n")


_SCHEMAS = MappingProxyType({
    "list_documents": ListDocumentsArguments,
    "read_document": ReadDocumentArguments,
    "request_update": RequestUpdateArguments,
    "delete_document": DeleteDocumentArguments,
    "send_message": SendMessageArguments,
})
_IDENTITY_FIELDS = frozenset({"actor_id", "role", "username", "user_id", "session_id", "context"})


class UnknownTool(ValueError):
    """Tool is not in the explicit validation registry."""


class InvalidToolArguments(ValueError):
    """Fixed message only, never any input."""


class InvalidRecipient(InvalidToolArguments):
    """Malformed recipient, publicly indistinguishable from an absent account."""


def is_supported_tool(tool: object) -> bool:
    return isinstance(tool, str) and tool in _SCHEMAS


def validate_tool_arguments(tool: object, arguments: object) -> None:
    """Validate a frozen mapping without modification or coercion."""
    if not is_supported_tool(tool):
        raise UnknownTool("Unknown tool — denied by default")
    if not isinstance(arguments, Mapping):
        raise InvalidToolArguments("Invalid tool arguments")
    if _IDENTITY_FIELDS.intersection(arguments):
        raise InvalidToolArguments("Identity fields are not permitted in tool arguments")
    try:
        # Copy only for validation; the immutable ToolCall is retained.
        _SCHEMAS[tool].model_validate(dict(arguments))
    except ValidationError as exc:
        errors = exc.errors(include_input=False, include_url=False)
        bad_recipient = (tool == "send_message" and len(errors) == 1
                         and errors[0]["loc"] == ("to",) and errors[0]["type"] != "missing")
    except (TypeError, ValueError):
        # Do not attach a validation error containing untrusted input.
        bad_recipient = False
    else:
        return
    if bad_recipient:
        raise InvalidRecipient("Unknown recipient")
    raise InvalidToolArguments("Invalid tool arguments")
