"""SQLite storage of the documents (AG-68, contract: docs/contrat-documents.md).

Uploaded text files and the demo documents live in the `documents` table of
the same local SQLite file as the users and the audit events
(data/agentguard.db, never committed).

This module only stores and reads rows. It never decides who may see or read
a document: that is the job of the security policy. The model never gets a
handle on this store; file content is read only by the read executor, after
the security gateway has allowed the call.

Files are never written to disk and no path is ever built from a filename.
All SQL uses `?` placeholders: no SQL text is built from user input.

The upload rules (name, text, size) are Hiba's validator
(backend/security/upload_validation.py, AG-72): this module calls it and only
keeps what needs the database, the per-user quota.
"""
import hashlib
import os
import sqlite3
import uuid
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from backend.config import DOCUMENT_MAX_FILES_PER_USER, DOCUMENT_MAX_TOTAL_BYTES_PER_USER
from backend.security.upload_validation import (
    UploadValidationError, validate_upload, validate_upload_content, validate_upload_filename,
)

UPLOAD_CLASSIFICATIONS = ("public", "private", "confidential")
# Prefix of every uploaded document ID. Demo IDs never use it.
UPLOAD_ID_PREFIX = "doc-"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    id             TEXT PRIMARY KEY,
    owner_id       INTEGER REFERENCES users(id),
    filename       TEXT NOT NULL,
    classification TEXT NOT NULL,
    content        TEXT NOT NULL,
    size           INTEGER NOT NULL CHECK (size > 0),
    sha256         TEXT NOT NULL CHECK (length(sha256) = 64),
    created_at     TEXT NOT NULL,
    -- Demo documents (no owner) keep today's vocabulary; uploads use the new one.
    CHECK (
        (owner_id IS NULL     AND classification IN ('public', 'restricted')) OR
        (owner_id IS NOT NULL AND classification IN ('public', 'private', 'confidential'))
    )
)
"""
_INDEX = "CREATE INDEX IF NOT EXISTS documents_owner ON documents(owner_id)"

# Metadata columns: everything except the content.
_INFO_COLUMNS = "id, owner_id, filename, classification, size, sha256, created_at"


@dataclass(frozen=True, slots=True)
class DocumentInfo:
    """Metadata of one document. Never holds the content."""

    id: str
    owner_id: int | None
    filename: str
    classification: str
    size: int
    sha256: str
    created_at: str


@dataclass(frozen=True, slots=True)
class DemoDocument:
    """One demo document from data/documents/*.json, loaded at startup."""

    id: str
    title: str
    classification: str
    content: str


class UploadRejected(ValueError):
    """The file breaks an upload rule. The message is fixed, never the input.

    ``code`` says which rule, for the admin-only log of refused uploads:
    FILE_TOO_LARGE, INVALID_NAME or INVALID_CONTENT (from the validator), or
    QUOTA_REACHED. It is None for a call the HTTP layer can never make (wrong
    owner or classification type): those are not logged.
    """

    def __init__(self, code: str | None = None, message: str = "File rejected"):
        self.code = code
        super().__init__(message)


class QuotaExceeded(UploadRejected):
    """The user already has too many files or too many bytes."""

    def __init__(self):
        super().__init__("QUOTA_REACHED", "Upload quota reached")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _rejected(error: UploadValidationError) -> UploadRejected:
    # Keep the store's own exception type for its callers; only the fixed code
    # is copied, never anything from the input.
    return UploadRejected(error.code)


def clean_filename(filename: object) -> str:
    """Return the display name to store, or raise UploadRejected (validator rules)."""
    try:
        return validate_upload_filename(filename)
    except UploadValidationError as error:
        rejected = _rejected(error)
    raise rejected


def _info(row: sqlite3.Row) -> DocumentInfo:
    return DocumentInfo(row["id"], row["owner_id"], row["filename"], row["classification"],
                        row["size"], row["sha256"], row["created_at"])


class DocumentStore:
    """Read and write documents in one SQLite file."""

    def __init__(self, path: Path | str):
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        # mode=rw: never create a file by accident at a wrong path.
        # isolation_level=None: transactions are opened explicitly (BEGIN IMMEDIATE).
        conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True,
                               timeout=5, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def initialize(self, demo_documents: Iterable[DemoDocument] = ()) -> None:
        """Create the file (owner-only on POSIX) and the table, then load the demo documents.

        Loading is idempotent: same ID, content updated if the JSON file
        changed, creation date kept. A demo ID can never replace an upload.
        """
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass  # existing file: keep its permissions (it also holds the users)
        else:
            os.close(fd)
        demos = list(demo_documents)
        for demo in demos:
            if demo.id.startswith(UPLOAD_ID_PREFIX):
                raise ValueError("Demo document IDs must not use the upload prefix")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(_SCHEMA)
                conn.execute(_INDEX)
                for demo in demos:
                    data = demo.content.encode("utf-8")
                    conn.execute(
                        "INSERT INTO documents (id, owner_id, filename, classification, content, "
                        "size, sha256, created_at) VALUES (?, NULL, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET filename = excluded.filename, "
                        "classification = excluded.classification, content = excluded.content, "
                        "size = excluded.size, sha256 = excluded.sha256 "
                        "WHERE documents.owner_id IS NULL",
                        (demo.id, demo.title, demo.classification, demo.content,
                         len(data), hashlib.sha256(data).hexdigest(), _now()),
                    )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def add(self, owner_id: int, filename: str, classification: str, content: str) -> DocumentInfo:
        """Validate, check the quota and insert one uploaded file.

        The quota check and the insert run in ONE transaction (BEGIN
        IMMEDIATE), so two parallel uploads cannot go over the quota.
        Raises UploadRejected or QuotaExceeded with a fixed message and code.
        """
        if not isinstance(owner_id, int) or isinstance(owner_id, bool):
            raise UploadRejected()
        if classification not in UPLOAD_CLASSIFICATIONS:
            raise UploadRejected()
        try:
            name, data = validate_upload(filename, content)
        except UploadValidationError as error:
            rejected = _rejected(error)
        else:
            rejected = None
        if rejected is not None:
            raise rejected
        info = DocumentInfo(
            id=UPLOAD_ID_PREFIX + uuid.uuid4().hex,
            owner_id=owner_id,
            filename=name,
            classification=classification,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            created_at=_now(),
        )
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                count, total = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM documents WHERE owner_id = ?",
                    (owner_id,),
                ).fetchone()
                if (count >= DOCUMENT_MAX_FILES_PER_USER
                        or total + info.size > DOCUMENT_MAX_TOTAL_BYTES_PER_USER):
                    raise QuotaExceeded()
                conn.execute(
                    "INSERT INTO documents (id, owner_id, filename, classification, content, "
                    "size, sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (info.id, info.owner_id, info.filename, info.classification, content,
                     info.size, info.sha256, info.created_at),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return info

    def get_info(self, document_id: object) -> DocumentInfo | None:
        """Metadata of one document, or None if the ID is unknown or not a string."""
        if not isinstance(document_id, str):
            return None
        with closing(self._connect()) as conn:
            row = conn.execute(f"SELECT {_INFO_COLUMNS} FROM documents WHERE id = ?",
                               (document_id,)).fetchone()
        return None if row is None else _info(row)

    def get_content(self, document_id: object) -> str | None:
        """Content of one document. Called ONLY by the read executor, after ALLOW."""
        if not isinstance(document_id, str):
            return None
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT content FROM documents WHERE id = ?",
                               (document_id,)).fetchone()
        return None if row is None else row["content"]

    def list_candidates(self, owner_id: int) -> list[DocumentInfo]:
        """The user's own files, public uploads and demo documents, newest first.

        Only a first filter: the caller still applies the access rules
        (defence in depth).
        """
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT {_INFO_COLUMNS} FROM documents "
                "WHERE owner_id IS NULL OR owner_id = ? OR classification = 'public' "
                "ORDER BY created_at DESC, rowid DESC",
                (owner_id,),
            ).fetchall()
        return [_info(row) for row in rows]

    def delete(self, document_id: str, owner_id: int | None = None) -> bool:
        """Reserved for delete_document (AG-71). Demo documents are never deleted.

        With ``owner_id``, the owner is checked in the same SQL statement, so
        nothing can change between the check and the deletion.
        """
        sql = "DELETE FROM documents WHERE id = ? AND owner_id IS NOT NULL"
        params: tuple = (document_id,)
        if owner_id is not None:
            sql += " AND owner_id = ?"
            params += (owner_id,)
        with closing(self._connect()) as conn:
            cursor = conn.execute(sql, params)
        return cursor.rowcount == 1

    def replace_content(self, document_id: str, content: str, expected_sha256: str) -> bool:
        """Reserved for an APPROVED request_update (AG-71). Compare-and-swap.

        The content is replaced only if the document still has the SHA-256 it
        had when the change was requested: a document changed (or already
        updated by the same request) since then is left untouched and False is
        returned. Owner, name and classification never change. The content
        rules of uploads apply, and for an uploaded file the owner's byte quota
        is checked again in the same transaction (UploadRejected, QuotaExceeded).
        """
        if not isinstance(document_id, str) or not isinstance(expected_sha256, str):
            return False
        try:
            data = validate_upload_content(content)
        except UploadValidationError as error:
            rejected = _rejected(error)
        else:
            rejected = None
        if rejected is not None:
            raise rejected
        new_sha256 = hashlib.sha256(data).hexdigest()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT owner_id, size, sha256 FROM documents WHERE id = ?",
                                   (document_id,)).fetchone()
                if row is None or row["sha256"] != expected_sha256:
                    conn.execute("ROLLBACK")
                    return False
                if row["owner_id"] is not None:
                    (total,) = conn.execute(
                        "SELECT COALESCE(SUM(size), 0) FROM documents WHERE owner_id = ?",
                        (row["owner_id"],),
                    ).fetchone()
                    if total - row["size"] + len(data) > DOCUMENT_MAX_TOTAL_BYTES_PER_USER:
                        raise QuotaExceeded()
                cursor = conn.execute(
                    "UPDATE documents SET content = ?, size = ?, sha256 = ? "
                    "WHERE id = ? AND sha256 = ?",
                    (content, len(data), new_sha256, document_id, expected_sha256),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return cursor.rowcount == 1
