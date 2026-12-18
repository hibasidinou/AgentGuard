"""AG-72: validate uploaded text and its display name before persistence.

Nothing here authenticates the uploader, executes text, writes a database
row or checks quotas. The store must enforce its quota in the transaction
that inserts the validated document.
"""
import unicodedata
from typing import Literal

from backend.config import DOCUMENT_FILENAME_MAX_LENGTH, DOCUMENT_MAX_BYTES

UploadValidationCode = Literal["FILE_TOO_LARGE", "INVALID_NAME", "INVALID_CONTENT"]
_VALID_CODES = frozenset(("FILE_TOO_LARGE", "INVALID_NAME", "INVALID_CONTENT"))


class UploadValidationError(ValueError):
    """Generic public message and an input-free code for the admin-only log."""

    def __init__(self, code: UploadValidationCode) -> None:
        if code not in _VALID_CODES:
            raise ValueError("Invalid upload rejection code")
        self.code: UploadValidationCode = code
        super().__init__("File rejected")


def validate_upload_filename(filename: object) -> str:
    """Return the normalized display name using AG-68's existing D3 rules."""
    if not isinstance(filename, str):
        raise UploadValidationError("INVALID_NAME")
    name = unicodedata.normalize("NFC", filename.strip())
    if not 1 <= len(name) <= DOCUMENT_FILENAME_MAX_LENGTH:
        raise UploadValidationError("INVALID_NAME")
    if "/" in name or "\\" in name:
        raise UploadValidationError("INVALID_NAME")
    if any(unicodedata.category(char).startswith("C") for char in name):
        raise UploadValidationError("INVALID_NAME")
    return name


def validate_upload_content(content: object) -> bytes:
    """Return the exact UTF-8 bytes of non-empty text, without normalization.

    The JSON API receives decoded text, not original file bytes. Reject
    malformed Unicode and C0/C1 controls (except TAB, CR and LF), but do
    not claim to identify the original file format. Text stays untrusted.
    """
    if not isinstance(content, str) or not content:
        raise UploadValidationError("INVALID_CONTENT")
    # For valid Unicode the UTF-8 byte count is at least the code point count.
    # Avoid a needless allocation for very large strings from direct callers.
    if len(content) > DOCUMENT_MAX_BYTES:
        raise UploadValidationError("FILE_TOO_LARGE")
    try:
        data = content.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        # Raise outside the handler so the original exception containing
        # user text is not attached as __context__ or __cause__.
        data = None
    if data is None:
        raise UploadValidationError("INVALID_CONTENT")
    if len(data) > DOCUMENT_MAX_BYTES:
        raise UploadValidationError("FILE_TOO_LARGE")
    if any(unicodedata.category(char) == "Cc" and char not in "\t\r\n" for char in content):
        raise UploadValidationError("INVALID_CONTENT")
    return data


def validate_upload(filename: object, content: object) -> tuple[str, bytes]:
    """Return (normalized display name, exact UTF-8 bytes) or a fixed error.

    Name validation runs first. File size is measured in bytes, not chars.
    The returned bytes are the authoritative input for size and SHA-256.
    """
    return validate_upload_filename(filename), validate_upload_content(content)
