"""AG-31 / C4: server-owned approval queue and one-shot execution.

Only the gateway reserves/activates a request. HTTP handlers must resolve a
fresh SecurityContext and call list_pending, approve or reject, separately
from chat. No approval operation accepts tool arguments from the client.
"""
import json
import sqlite3
from contextlib import closing, contextmanager
from dataclasses import asdict
import time

from backend.monitoring.approval_log import record_approval
from backend.schemas import DecisionStatus, ToolCall
from backend.security import policy, validation
from backend.security.auth.context import SecurityContext
from backend.tools import deletions, documents, edits, messages

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    action_id TEXT PRIMARY KEY,
    requester INTEGER NOT NULL REFERENCES users(id),
    actor_id TEXT NOT NULL,
    role TEXT NOT NULL,
    tool TEXT NOT NULL CHECK(tool IN ('read_document','delete_document','request_update','send_message')),
    resource_id TEXT,
    classification TEXT,
    digest TEXT,
    payload TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN
        ('creating','pending','approved','rejected','expired','executed','failed'))
)
"""
LIMIT = 3
TTL_SECONDS = 600


class Unavailable(ValueError):
    def __init__(self):
        super().__init__("Approval unavailable")


class PendingLimit(ValueError):
    def __init__(self):
        super().__init__("Too many pending requests")


class Approvals:
    def __init__(self, store, *, clock=None):
        self._store = store
        self._uri = store.path.resolve().as_uri() + "?mode=rw"
        self._clock = clock or time.time
        with self._transaction() as db:
            db.execute(_SCHEMA)
            db.execute("CREATE INDEX IF NOT EXISTS approvals_user ON approvals(requester,status,expires)")

    @contextmanager
    def _transaction(self):
        with closing(sqlite3.connect(self._uri, uri=True, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db

    @staticmethod
    def _actor(db, ctx):
        if (not isinstance(ctx, SecurityContext) or type(ctx.user_id) is not int
                or not 0 < ctx.user_id < 2**63 or ctx.role not in ("intern", "manager")):
            raise Unavailable()
        if not db.execute(
            """SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id
               WHERE u.id=? AND u.username=? AND u.role=? AND u.is_active=1
               AND s.id=? AND s.revoked_at IS NULL AND s.expires_at>?""",
            (ctx.user_id, ctx.username, ctx.role, ctx.session_id, time.time()),
        ).fetchone():
            raise Unavailable()

    def _known_user(self, name):
        with closing(sqlite3.connect(self._uri, uri=True)) as db:
            return db.execute("SELECT 1 FROM users WHERE username=? AND is_active=1", (name,)).fetchone() is not None

    @staticmethod
    def _log(row, event, ctx=None):
        record_approval(event=event, action_id=row["action_id"],
                        actor_id=ctx.actor_id if ctx else row["actor_id"],
                        session_role=ctx.role if ctx else row["role"],
                        tool=row["tool"], resource_id=row["resource_id"])

    def _expire(self):
        # Lazy expiry: on every queue operation, including quota checks.
        with self._transaction() as db:
            now = self._clock()
            rows = db.execute("SELECT * FROM approvals WHERE status='pending' AND expires<=?",
                              (now,)).fetchall()
            db.execute("UPDATE approvals SET status='expired',payload='{}' "
                       "WHERE status IN ('creating','pending') AND expires<=?", (now,))
        for row in rows:
            self._log(row, "expired")

    @staticmethod
    def _document(db, ctx, tool, doc_id):
        row = db.execute("SELECT owner_id,classification,sha256 FROM documents WHERE id=?", (doc_id,)).fetchone()
        if row is None:
            raise Unavailable()
        owner, classification = row["owner_id"], row["classification"]
        if owner is None:
            if (tool != "request_update" or ctx.role != "manager"
                    or policy.get_document_classification(doc_id) != classification):
                raise Unavailable()
        elif (owner != ctx.user_id or not doc_id.startswith("doc-")
              or classification not in ("public", "private", "confidential")
              or (tool == "read_document" and classification != "confidential")):
            raise Unavailable()
        return row

    def _reserve(self, ctx: SecurityContext, call: ToolCall) -> None:
        """Reserve quota atomically; a creating row cannot be listed or approved."""
        if not isinstance(call, ToolCall):
            raise Unavailable()
        validation.validate_tool_arguments(call.tool, call.arguments)
        if policy.authorize(ctx, call.tool, call.arguments,
                            action_id=call.action_id).decision is not DecisionStatus.REQUIRE_APPROVAL:
            raise Unavailable()
        self._expire()
        args = dict(call.arguments)
        if call.tool == "request_update":
            payload = asdict(edits.build_pending_change(ctx, call))
        elif call.tool == "delete_document":
            payload = asdict(deletions.build_pending_deletion(ctx, call))
        elif call.tool == "send_message":
            payload = asdict(messages.build_pending_message(ctx, call, self._known_user))
        elif call.tool == "read_document":
            payload = args
        else:
            raise Unavailable()
        doc_id = args.get("document_id")
        with self._transaction() as db:
            self._actor(db, ctx)
            doc = self._document(db, ctx, call.tool, doc_id) if doc_id else None
            if call.tool == "request_update" and payload["base_sha256"] != doc["sha256"]:
                raise Unavailable()
            if call.tool == "send_message" and not db.execute(
                    "SELECT 1 FROM users WHERE username=? AND is_active=1", (payload["to"],)).fetchone():
                raise Unavailable()
            now = self._clock()
            count = db.execute("SELECT count(*) FROM approvals WHERE requester=? "
                               "AND status IN ('creating','pending') AND expires>?",
                               (ctx.user_id, now)).fetchone()[0]
            if count >= LIMIT:
                raise PendingLimit()
            db.execute("""INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,'creating')""",
                       (call.action_id, ctx.user_id, ctx.actor_id, ctx.role, call.tool, doc_id,
                        doc["classification"] if doc else None, doc["sha256"] if doc else None,
                        json.dumps(payload), now, now + TTL_SECONDS))

    def _activate(self, action_id):
        """Only after the gateway's creation audit succeeded."""
        with self._transaction() as db:
            if db.execute("UPDATE approvals SET status='pending' WHERE action_id=? "
                          "AND status='creating' AND expires>?", (action_id, self._clock())).rowcount != 1:
                raise Unavailable()

    def _cancel_reservation(self, action_id):
        with self._transaction() as db:
            db.execute("UPDATE approvals SET status='failed',payload='{}' WHERE action_id=? "
                       "AND status='creating'", (action_id,))

    @staticmethod
    def _view(row):
        payload = json.loads(row["payload"])
        args = {key: payload[key] for key in
                ("document_id", "proposed_text", "to", "subject", "body") if key in payload}
        return {"action_id": row["action_id"], "tool": row["tool"], "arguments": args,
                "requester_id": row["actor_id"], "created_at": row["created"],
                "expires_at": row["expires"], "status": "pending"}

    def _check_resource(self, db, ctx, row):
        if row["role"] != ctx.role:
            raise Unavailable()
        if row["resource_id"] is not None:
            doc = self._document(db, ctx, row["tool"], row["resource_id"])
            if doc["classification"] != row["classification"] or doc["sha256"] != row["digest"]:
                raise Unavailable()
        elif row["tool"] == "send_message":
            if not db.execute("SELECT 1 FROM users WHERE username=? AND is_active=1",
                              (json.loads(row["payload"])["to"],)).fetchone():
                raise Unavailable()
        else:
            raise Unavailable()

    def list_pending(self, ctx: SecurityContext) -> list[dict]:
        self._expire()
        with self._transaction() as db:
            self._actor(db, ctx)
            rows = db.execute("SELECT * FROM approvals WHERE requester=? AND status='pending' AND expires>? "
                              "ORDER BY created, action_id", (ctx.user_id, self._clock())).fetchall()
            views = []
            for row in rows:
                try:
                    self._check_resource(db, ctx, row)
                except Unavailable:
                    continue
                views.append(self._view(row))
            return views

    def _claim(self, ctx, action_id, status):
        if type(action_id) is not str or not 1 <= len(action_id) <= 64:
            raise Unavailable()
        self._expire()
        with self._transaction() as db:
            self._actor(db, ctx)
            now = self._clock()
            row = db.execute("SELECT * FROM approvals WHERE action_id=? AND requester=? "
                             "AND status='pending' AND expires>?", (action_id, ctx.user_id, now)).fetchone()
            if row is None:
                raise Unavailable()
            if status == "approved":
                self._check_resource(db, ctx, row)
            if db.execute("UPDATE approvals SET status=?,payload='{}' WHERE action_id=? "
                          "AND requester=? AND status='pending' AND expires>?",
                          (status, action_id, ctx.user_id, now)).rowcount != 1:
                raise Unavailable()
            return row

    def reject(self, ctx: SecurityContext, action_id: str) -> dict:
        row = self._claim(ctx, action_id, "rejected")
        self._log(row, "rejected", ctx)
        return {"ok": True, "action_id": action_id, "status": "rejected"}

    def _execute(self, ctx, row):
        # Recheck immediately before dispatch, after the approved event.
        with self._transaction() as db:
            self._actor(db, ctx)
            self._check_resource(db, ctx, row)
            if self._clock() >= row["expires"]:
                raise Unavailable()
            if row["tool"] == "read_document":
                # Read under the same lock as owner/classification/digest checks.
                # Result goes ONLY to the authenticated approval HTTP handler.
                content = db.execute("SELECT content FROM documents WHERE id=?",
                                     (row["resource_id"],)).fetchone()[0]
                return {"ok": True, "document_id": row["resource_id"], "content": content}
        if documents.current_store() is not self._store:
            raise Unavailable()
        payload = json.loads(row["payload"])
        if row["tool"] == "delete_document":
            return documents._delete_document(deletions.PendingDeletion(**payload))
        if row["tool"] == "request_update":
            return documents._update_document(edits.PendingChange(**payload))
        if row["tool"] == "send_message":
            return messages._send_message(messages.PendingMessage(**payload), self._known_user)
        raise Unavailable()

    def approve(self, ctx: SecurityContext, action_id: str) -> dict:
        row = self._claim(ctx, action_id, "approved")
        success = False
        try:
            self._log(row, "approved", ctx)
            result = self._execute(ctx, row)
            success = result.get("ok") is True
        except Exception:
            result = {"ok": False, "error": "Approval execution unavailable"}
        status = "executed" if success else "failed"
        # Never retry, including on persistence/audit failure. The claim was
        # already committed and the stored payload erased.
        with self._transaction() as db:
            db.execute("UPDATE approvals SET status=? WHERE action_id=? AND status='approved'",
                       (status, action_id))
        self._log(row, status, ctx)
        return {**result, "action_id": action_id, "status": status}


def current_approvals() -> Approvals:
    store = documents.current_store()
    if store is None:
        raise Unavailable()
    return Approvals(store)


def list_pending(context: SecurityContext) -> list[dict]:
    return current_approvals().list_pending(context)


def approve(context: SecurityContext, action_id: str) -> dict:
    return current_approvals().approve(context, action_id)


def reject(context: SecurityContext, action_id: str) -> dict:
    return current_approvals().reject(context, action_id)
