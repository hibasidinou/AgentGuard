"""Log of what happens to an approval request (AG-31, control C6).

The gateway already writes one AuditEvent when a request is created
(REQUIRE_APPROVAL) or refused because of the limit (DENY). What happens next
is not a new decision of the gateway, so it is written here, in its own table
of the same local SQLite file (data/agentguard.db, never committed):

* ``approved`` / ``rejected``: the approver answered;
* ``expired``: the request was too old to be answered;
* ``executed`` / ``failed``: result of the executor, after an approval.

The ``action_id`` is the one of the gateway event, so an incident can be
followed from the request to its execution.

Never the proposed text, the message, the document content, a file name or an
error message: only fixed words and short identifiers.

How the approval module uses it:

* ``record_approval`` raises if the event is invalid or cannot be saved.
  Record ``approved`` BEFORE running the executor, and do not run it if this
  call raises (fail closed).
* ``executed`` / ``failed`` are recorded after the executor: if that write
  fails, the action already happened and must not be run again.
* Call it OUTSIDE any open write transaction on the same file. It uses its own
  connection, and SQLite allows one writer at a time: inside a transaction it
  would wait, then raise "database is locked".

This module only writes what it is told. It does not check who may approve:
that is the job of backend/security/approval.py.
"""
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field

from backend.schemas import SessionRole, ToolName

ApprovalEventName = Literal["approved", "rejected", "expired", "executed", "failed"]
APPROVAL_EVENTS: tuple[str, ...] = get_args(ApprovalEventName)

_COLUMNS = ("timestamp", "event", "action_id", "actor_id", "session_role", "tool", "resource_id")

_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS approval_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    event        TEXT NOT NULL CHECK (event IN ({", ".join(f"'{e}'" for e in APPROVAL_EVENTS)})),
    action_id    TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    session_role TEXT NOT NULL,
    tool         TEXT NOT NULL,
    resource_id  TEXT
)
"""

# Same short identifiers as AuditEvent (backend/schemas.py).
_SAFE_ID = r"^[A-Za-z0-9_.:-]{1,64}$"


class _ApprovalEvent(BaseModel):
    """Checks one event before it is saved (same rules as AuditEvent)."""

    # hide_input_in_errors: a refused value never appears in an error message.
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    event: ApprovalEventName
    action_id: str = Field(pattern=_SAFE_ID)
    actor_id: str = Field(min_length=1, max_length=64)
    session_role: SessionRole
    tool: ToolName
    resource_id: str | None = Field(default=None, pattern=_SAFE_ID)


# SQLite file, set by open_approval_log() when the backend starts.
_PATH: Path | None = None


def _connect(path: Path) -> sqlite3.Connection:
    # mode=rw: never create a file by accident at a wrong path.
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def open_approval_log(path: Path | str) -> None:
    """Create the file (owner-only on POSIX) and the table if missing, then accept events."""
    global _PATH
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        pass  # existing file: keep its permissions (it also holds the users)
    else:
        os.close(fd)
    with closing(_connect(path)) as conn, conn:
        conn.execute(_SCHEMA)
    _PATH = path


def close_approval_log() -> None:
    """Stop accepting events (backend shutdown)."""
    global _PATH
    _PATH = None


def record_approval(
    *, event: str, action_id: str, actor_id: str, session_role: str, tool: str,
    resource_id: str | None = None,
) -> None:
    """Save one step of an approval request. Raises if it is not saved.

    ``actor_id`` and ``session_role`` come from the SecurityContext of the user
    who caused the step, never from the client or the model.

    ValueError: invalid event. RuntimeError: the log is not open.
    sqlite3.Error: the write failed.
    """
    checked = _ApprovalEvent(
        event=event, action_id=action_id, actor_id=actor_id,
        session_role=session_role, tool=tool, resource_id=resource_id,
    )
    path = _PATH
    if path is None:
        raise RuntimeError("Approval log is not open")
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    values = {"timestamp": timestamp, **checked.model_dump()}
    with closing(_connect(path)) as conn, conn:
        conn.execute(
            f"INSERT INTO approval_events ({', '.join(_COLUMNS)}) "
            f"VALUES ({', '.join('?' for _ in _COLUMNS)})",
            [values[column] for column in _COLUMNS],
        )


def recent_approvals(limit: int = 100) -> list[dict]:
    """The newest events first, for the dashboard. The caller filters by user."""
    path = _PATH
    if path is None:
        return []
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            f"SELECT {', '.join(_COLUMNS)} FROM approval_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]
