"""SQLite storage of the audit events (AG-37).

The events of the audit log (backend/monitoring/audit.py) are written to the
same local SQLite file as the users (data/agentguard.db, never committed), in
their own table. They are therefore still there after the backend restarts.

Only the backend writes here: the model never gets a database handle, it only
proposes tool calls that the security gateway checks and logs.

The table has one column per AuditEvent field (AG-13), plus the short fixed
`reason` text still shown by the dashboard. Nothing else is stored: no prompt,
no tool arguments, no document content, no token, no password.
"""
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from backend.schemas import AuditEvent

# Order of the AuditEvent fields, used for both writing and reading.
EVENT_COLUMNS = (
    "timestamp", "request_id", "action_id", "actor_id", "session_role",
    "tool_name", "resource_id", "decision", "reason_code", "signal_type", "latency_ms",
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    request_id   TEXT NOT NULL,
    action_id    TEXT NOT NULL,
    actor_id     TEXT,
    session_role TEXT,
    tool_name    TEXT NOT NULL,
    resource_id  TEXT,
    decision     TEXT NOT NULL,
    reason_code  TEXT NOT NULL,
    signal_type  TEXT,
    latency_ms   REAL NOT NULL,
    reason       TEXT NOT NULL
)
"""

_INSERT = (
    f"INSERT INTO audit_events ({', '.join(EVENT_COLUMNS)}, reason) "
    f"VALUES ({', '.join('?' for _ in EVENT_COLUMNS)}, ?)"
)


class EventStore:
    """Read and write audit events in one SQLite file."""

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

    def add(self, event: dict) -> None:
        """Save one already validated event. Raises sqlite3.Error on failure."""
        values = [event[column] for column in EVENT_COLUMNS] + [event["reason"]]
        with closing(self._connect()) as conn, conn:
            conn.execute(_INSERT, values)

    def latest(self, limit: int) -> list[tuple[dict, str]]:
        """Return the `limit` newest events, oldest first, as (AuditEvent fields, reason).

        Every selected row is checked again with the AuditEvent model: an
        invalid row in the loaded window stops loading (ValueError). Older
        rows outside the limit are not scanned by this startup check.
        """
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT {', '.join(EVENT_COLUMNS)}, reason FROM audit_events "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        loaded = []
        for row in reversed(rows):
            fields = {column: row[column] for column in EVENT_COLUMNS}
            checked = AuditEvent.model_validate_json(json.dumps(fields)).model_dump(mode="json")
            loaded.append((checked, row["reason"]))
        return loaded

    def count(self) -> int:
        with closing(self._connect()) as conn:
            return conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
