"""Log of the approval requests (AG-31, C6): what is saved, refused and never stored."""
import secrets
import sqlite3
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.monitoring import approval_log, audit
from backend.monitoring.approval_log import (
    APPROVAL_EVENTS, close_approval_log, open_approval_log, recent_approvals, record_approval,
)
from backend.security.auth.users import UserStore

VALID = {"event": "approved", "action_id": "a1b2", "actor_id": "alice",
         "session_role": "intern", "tool": "delete_document", "resource_id": "doc-1"}


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "agentguard.db"
    open_approval_log(path)
    yield path
    close_approval_log()


@pytest.mark.parametrize("event", APPROVAL_EVENTS)
def test_each_step_is_saved(log, event):
    assert record_approval(**{**VALID, "event": event}) is None
    (saved,) = recent_approvals()
    assert saved.pop("timestamp").endswith("Z")
    assert saved == {**VALID, "event": event}


def test_resource_is_optional(log):
    values = {key: value for key, value in VALID.items() if key != "resource_id"}
    record_approval(**{**values, "tool": "send_message"})
    assert recent_approvals()[0]["resource_id"] is None


def test_newest_first_limited_and_kept_after_a_restart(log):
    for event in ("approved", "executed"):
        record_approval(**{**VALID, "event": event})
    close_approval_log()
    open_approval_log(log)
    assert [e["event"] for e in recent_approvals()] == ["executed", "approved"]
    assert [e["event"] for e in recent_approvals(limit=1)] == ["executed"]


@pytest.mark.parametrize("field, value", [
    ("event", "pending"), ("event", "APPROVED"), ("event", None),
    ("action_id", ""), ("action_id", "a b"), ("action_id", "x" * 65), ("action_id", 7),
    ("actor_id", ""), ("actor_id", None), ("actor_id", "x" * 65),
    ("session_role", "owner"), ("session_role", None),
    ("tool", "unknown"), ("tool", "rm -rf"),
    ("resource_id", "SECRET text of a document"), ("resource_id", ""),
])
def test_invalid_event_is_refused_and_not_saved(log, field, value):
    with pytest.raises(ValueError) as error:
        record_approval(**{**VALID, field: value})
    assert "SECRET" not in str(error.value)
    assert recent_approvals() == []


def test_content_cannot_be_passed(log):
    with pytest.raises(TypeError):
        record_approval(**VALID, proposed_text="SECRET")


def test_closed_log_refuses_the_event():
    close_approval_log()
    with pytest.raises(RuntimeError):
        record_approval(**VALID)
    assert recent_approvals() == []


def test_failed_write_raises(log):
    with closing(sqlite3.connect(log)) as conn, conn:
        conn.execute("DROP TABLE approval_events")
    with pytest.raises(sqlite3.Error):
        record_approval(**VALID)


def test_call_inside_an_open_transaction_raises(log, monkeypatch):
    """Documented rule: the approval module commits before it logs."""
    real_connect = sqlite3.connect
    monkeypatch.setattr(approval_log.sqlite3, "connect",
                        lambda *args, **kwargs: real_connect(*args, **{**kwargs, "timeout": 0}))
    with closing(real_connect(log, isolation_level=None)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.OperationalError):
            record_approval(**VALID)
        conn.execute("COMMIT")
    record_approval(**VALID)
    assert len(recent_approvals()) == 1


def test_missing_file_is_not_created_by_a_write(log):
    log.unlink()
    with pytest.raises(sqlite3.Error):
        record_approval(**VALID)
    assert not log.exists()


def test_the_app_opens_the_log_at_startup_and_closes_it(tmp_path, monkeypatch):
    path = tmp_path / "app.db"
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    password = secrets.token_urlsafe(24)
    users.seed_demo_users({"alice": password, "bob": password})
    users.seed_admin(password)
    monkeypatch.setattr(audit, "_EVENTS", [])
    with TestClient(main.create_app()):
        record_approval(**VALID)
        assert len(recent_approvals()) == 1
    with pytest.raises(RuntimeError):
        record_approval(**VALID)
