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
"""
import hashlib
import os
import sqlite3
import unicodedata
import uuid
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from backend.config import (
    DOCUMENT_FILENAME_MAX_LENGTH, DOCUMENT_MAX_BYTES,
    DOCUMENT_MAX_FILES_PER_USER, DOCUMENT_MAX_TOTAL_BYTES_PER_USER,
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
    """The file breaks an upload rule. The message is fixed, never the input."""


class QuotaExceeded(UploadRejected):
    """The user already has too many files or too many bytes."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _encoded_content(content: object) -> bytes:
    """Return the UTF-8 bytes of a valid text content, or raise UploadRejected."""
    if not isinstance(content, str) or "\x00" in content:
        raise UploadRejected("File rejected")
    try:
        data = content.encode("utf-8")  # a lone surrogate is not valid text
    except UnicodeEncodeError:
        raise UploadRejected("File rejected") from None
    if not 0 < len(data) <= DOCUMENT_MAX_BYTES:
        raise UploadRejected("File rejected")
    return data


def clean_filename(filename: object) -> str:
    """Return the display name to store, or raise UploadRejected.

    Trimmed and Unicode NFC. Refused: empty, too long, a slash or backslash,
    and control or invisible format characters (Unicode category "C"), which
    could hide or reverse part of the name on screen.
    """
    if not isinstance(filename, str):
        raise UploadRejected("File rejected")
    name = unicodedata.normalize("NFC", filename.strip())
    if not 1 <= len(name) <= DOCUMENT_FILENAME_MAX_LENGTH:
        raise UploadRejected("File rejected")
    if "/" in name or "\\" in name:
        raise UploadRejected("File rejected")
    if any(unicodedata.category(char).startswith("C") for char in name):
        raise UploadRejected("File rejected")
    return name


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
        Raises UploadRejected or QuotaExceeded with a fixed message.
        """
        if not isinstance(owner_id, int) or isinstance(owner_id, bool):
            raise UploadRejected("File rejected")
        if classification not in UPLOAD_CLASSIFICATIONS:
            raise UploadRejected("File rejected")
        name = clean_filename(filename)
        data = _encoded_content(content)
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
                    raise QuotaExceeded("Upload quota reached")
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

    def delete(self, document_id: str) -> bool:
        """Reserved for delete_document (AG-71, step P2). Not exposed in P1."""
        with closing(self._connect()) as conn:
            cursor = conn.execute("DELETE FROM documents WHERE id = ? AND owner_id IS NOT NULL",
                                  (document_id,))
        return cursor.rowcount == 1
