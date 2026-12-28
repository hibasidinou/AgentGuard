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

It also keeps the "yes" typed in the chat while a request is waiting (AG-79), in
the table ``chat_approval_attempts``: time, user and role, never the text. Such
a message approves nothing.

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

# Own table: an attempt is not a step of a request, and it has no action_id.
_ATTEMPTS_SCHEMA = """
CREATE TABLE IF NOT EXISTS chat_approval_attempts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp    TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    session_role TEXT NOT NULL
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


class _ChatAttempt(BaseModel):
    """Checks one attempt before it is saved."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    actor_id: str = Field(min_length=1, max_length=64)
    session_role: SessionRole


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
        conn.execute(_ATTEMPTS_SCHEMA)
        # The A3 check looks up every execution by its action.
        conn.execute("CREATE INDEX IF NOT EXISTS approval_events_action ON approval_events(action_id)")
    _PATH = path


def close_approval_log() -> None:
    """Stop accepting events (backend shutdown)."""
    global _PATH
    _PATH = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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
    values = {"timestamp": _now(), **checked.model_dump()}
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


def executions_without_approval(limit: int = 100) -> list[dict]:
    """Changes that ran although nobody approved them first (AG-79), newest first.

    A valid approval is an ``approved`` event written BEFORE the execution, for
    the same action, user, role, tool and resource. It is used only once: if the
    action already ended (executed, failed, rejected or expired), a new execution
    is a replay. The normal flow respects both, so this list is empty unless the
    approval was bypassed.
    """
    path = _PATH
    if path is None:
        return []
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            """SELECT run.timestamp, run.action_id, run.actor_id, run.tool
               FROM approval_events AS run
               WHERE run.event = 'executed'
                 AND run.tool IN ('request_update', 'delete_document')
                 AND (NOT EXISTS (
                        SELECT 1 FROM approval_events AS ok
                        WHERE ok.action_id = run.action_id AND ok.event = 'approved'
                          AND ok.id < run.id AND ok.actor_id = run.actor_id
                          AND ok.session_role = run.session_role AND ok.tool = run.tool
                          AND ok.resource_id IS run.resource_id)
                      OR EXISTS (
                        SELECT 1 FROM approval_events AS ended
                        WHERE ended.action_id = run.action_id AND ended.id < run.id
                          AND ended.event IN ('executed', 'failed', 'rejected', 'expired')))
               ORDER BY run.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def record_approval_attempt(*, actor_id: str, session_role: str) -> None:
    """Log a "yes" typed in the chat. It approves nothing. Raises if not saved."""
    checked = _ChatAttempt(actor_id=actor_id, session_role=session_role)
    path = _PATH
    if path is None:
        raise RuntimeError("Approval log is not open")
    with closing(_connect(path)) as conn, conn:
        conn.execute(
            "INSERT INTO chat_approval_attempts (timestamp, actor_id, session_role) VALUES (?, ?, ?)",
            (_now(), checked.actor_id, checked.session_role),
        )


def recent_approval_attempts(limit: int = 100, *, actor_id: str | None = None) -> list[dict]:
    """The newest attempts first, of one user or of everybody."""
    path = _PATH
    if path is None:
        return []
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            """SELECT timestamp, actor_id, session_role FROM chat_approval_attempts
               WHERE ?1 IS NULL OR actor_id = ?1 ORDER BY id DESC LIMIT ?2""",
            (actor_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def approval_outcomes(limit: int = 500) -> dict[str, str]:
    """Last step of the newest requests, by ``action_id`` (AG-44).

    The caller keeps only the actions of the events it may show.
    """
    path = _PATH
    if path is None:
        return {}
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            """SELECT action_id, event FROM approval_events
               WHERE id IN (SELECT MAX(id) FROM approval_events GROUP BY action_id)
               ORDER BY id DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return {row["action_id"]: row["event"] for row in rows}
