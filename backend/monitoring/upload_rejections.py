"""Log of refused uploads (AG-72), separate from the tool-call audit log.

An upload is not a tool call (decision D9), so it is not an AuditEvent. A
refused upload is written here instead, in its own table of the same local
SQLite file (data/agentguard.db, never committed).

Each row holds only three things:

* the time (UTC);
* the server-side user ID, or NULL when the request was refused before the
  session was read (request body too large, refused by the size middleware);
* a fixed code: FILE_TOO_LARGE, INVALID_NAME, INVALID_CONTENT or QUOTA_REACHED.

Never the file name, the content, its hash, a token, an IP address or a
header. The user only ever sees the generic message; the code is for the
admin view (D5, AG-78).

Known limit, accepted for the local demo: refusals before login need no
session, so someone could fill this table by repeating oversized requests.

Rows are written on their own connection, so a refusal stays logged even
though the upload transaction that refused it is rolled back.
"""
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

REJECTION_CODES = ("FILE_TOO_LARGE", "INVALID_NAME", "INVALID_CONTENT", "QUOTA_REACHED")

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS upload_rejections (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    user_id   INTEGER,
    code      TEXT NOT NULL CHECK (code IN ({", ".join(f"'{c}'" for c in REJECTION_CODES)}))
)
"""


class UploadRejectionLog:
    """Write and read the refused uploads in one SQLite file."""

    def __init__(self, path: Path | str):
        self.path = Path(path)

    def _connect(self) -> sqlite3.Connection:
        # mode=rw: never create a file by accident at a wrong path.
        conn = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize(self) -> None:
        """Create the file (owner-only on POSIX) and the table if missing."""
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass  # existing file: keep its permissions (it also holds the users)
        else:
            os.close(fd)
        with closing(self._connect()) as conn, conn:
            conn.execute(_SCHEMA)

    def record(self, user_id: int | None, code: str) -> None:
        """Save one refusal. Raises ValueError for a bad code or user ID."""
        if code not in REJECTION_CODES:
            raise ValueError("Invalid upload rejection code")
        if user_id is not None and (not isinstance(user_id, int) or isinstance(user_id, bool)):
            raise ValueError("Invalid user ID")
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        with closing(self._connect()) as conn, conn:
            conn.execute("INSERT INTO upload_rejections (timestamp, user_id, code) VALUES (?, ?, ?)",
                         (timestamp, user_id, code))

    def latest(self, limit: int = 100) -> list[dict]:
        """The newest refusals first, for the admin view (AG-78)."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT timestamp, user_id, code FROM upload_rejections ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]
