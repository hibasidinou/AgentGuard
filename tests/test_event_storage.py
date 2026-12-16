"""Tests of the SQLite storage of audit events (AG-37).

Deliverable checked here: events are still there after the backend restarts.
Also: only fixed fields are stored, a failed write blocks the tool call
(fail closed), and an invalid row stops the startup.
"""
import secrets
import sqlite3
import subprocess
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock

import pytest
from fastapi.testclient import TestClient

from backend import main
from backend.config import PROJECT_ROOT
from backend.monitoring import audit
from backend.monitoring.storage import EVENT_COLUMNS, EventStore
from backend.security.auth.users import UserStore
from backend.tools.documents import DOCUMENTS

PASSWORD = secrets.token_urlsafe(24)


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = tmp_path / "agentguard.db"
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": PASSWORD, "bob": PASSWORD})
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    return path


def login(client, username):
    response = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def simulate(client, headers, tool, arguments):
    return client.post("/api/simulate", headers=headers,
                       json={"tool": tool, "arguments": arguments}).json()


def events_seen_by(client, username):
    return client.get("/api/events", headers=login(client, username)).json()


def rows(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(row) for row in conn.execute("SELECT * FROM audit_events ORDER BY id")]


# --- Events survive a restart -------------------------------------------------

def test_events_and_alerts_are_kept_after_a_restart(db_path):
    with TestClient(main.create_app()) as client:
        alice = login(client, "alice")
        simulate(client, alice, "list_documents", {})
        for _ in range(3):
            simulate(client, alice, "read_document", {"document_id": "private-budget"})
        before = events_seen_by(client, "bob")       # bob is the manager
    assert len(before["events"]) == 4
    assert before["alerts"]                          # 3 denials -> alert

    audit._EVENTS.clear()                            # the old process is gone
    with TestClient(main.create_app()) as client:    # a new backend start
        after = events_seen_by(client, "bob")
    assert after == before


def test_each_call_writes_exactly_one_row(db_path):
    with TestClient(main.create_app()) as client:
        alice = login(client, "alice")
        simulate(client, alice, "list_documents", {})
        simulate(client, alice, "read_document", {"document_id": "private-budget"})
        memory = list(reversed(audit.recent_events()))     # oldest first
    stored = rows(db_path)
    assert len(stored) == 2
    for row, event in zip(stored, memory):
        assert {column: row[column] for column in EVENT_COLUMNS} == {
            column: event[column] for column in EVENT_COLUMNS}
        assert row["reason"] == event["reason"]
    assert [row["decision"] for row in stored] == ["ALLOW", "DENY"]


def test_concurrent_writes_keep_cache_and_sqlite_in_same_order(db_path, monkeypatch):
    audit.open_storage(db_path)
    # Pause A after its actual SQLite commit until B attempts to acquire the
    # same lock. No sleeps or scheduler-dependent ordering assumptions.
    first_persisted = Event()
    contender_waiting = Event()
    lock = Lock()

    class ObservedLock:
        def __enter__(self):
            if first_persisted.is_set():
                contender_waiting.set()
            lock.acquire()
            return self

        def __exit__(self, *exc):
            lock.release()

    monkeypatch.setattr(audit, "_LOCK", ObservedLock())
    original_add = EventStore.add

    def interleaved_add(store, event):
        assert lock.locked()
        original_add(store, event)
        if event["action_id"] == "act-first":
            first_persisted.set()
            assert contender_waiting.wait(10), "second writer did not contend"
        else:
            # A must have published its committed event before B can write.
            assert [e["action_id"] for e in audit._EVENTS] == ["act-first"]

    monkeypatch.setattr(EventStore, "add", interleaved_add)
    # With a one-event alert window, reversing ALLOW and DENY changes the alert.
    monkeypatch.setattr(audit, "ALERT_RECENT_EVENTS_WINDOW", 1)
    monkeypatch.setattr(audit, "ALERT_REPEATED_DENIALS_COUNT", 1)

    def write(action_id, denied):
        return audit.record(
            "alice", "list_documents", "-", not denied,
            "List access denied by policy" if denied else "List access allowed",
            reason_code=(audit.ReasonCode.INSUFFICIENT_PERMISSION if denied
                         else audit.ReasonCode.POLICY_ALLOWED),
            action_id=action_id, session_role="intern", latency_ms=0.1,
        )

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(write, "act-first", True)
            assert first_persisted.wait(10), "first write did not commit"
            second = pool.submit(write, "act-second", False)
            first.result(timeout=15)
            second.result(timeout=15)
        assert [row["action_id"] for row in rows(db_path)] == ["act-first", "act-second"]
        before = audit.recent_events()
        assert [e["action_id"] for e in before] == ["act-second", "act-first"]
        assert audit.alerts() == []
        audit.close_storage()
        audit.open_storage(db_path)
        assert audit.recent_events() == before
        assert audit.alerts() == []
    finally:
        audit.close_storage()


def test_the_table_only_has_fixed_audit_columns(db_path):
    with TestClient(main.create_app()):
        pass
    with closing(sqlite3.connect(db_path)) as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(audit_events)")]
    assert columns == ["id", *EVENT_COLUMNS, "reason"]


def test_no_secret_or_document_content_is_stored(db_path):
    marker = "SECRET-ARGUMENT-MARKER"
    with TestClient(main.create_app()) as client:
        alice = login(client, "alice")
        token = alice["Authorization"].removeprefix("Bearer ")
        session = client.app.state.sessions.validate(token)
        assert session is not None and session.session_id
        assert simulate(client, alice, "read_document", {"document_id": "public-roadmap"})["ok"]
        assert not simulate(client, alice, "request_update", {"document_id": "public-roadmap",
                                                              "proposed_text": marker})["ok"]
        bob = login(client, "bob")
        assert simulate(client, bob, "read_document", {"document_id": "private-budget"})["ok"]
    stored = rows(db_path)
    assert len(stored) == 3
    secrets_to_exclude = (PASSWORD, token, marker, session.session_id,
                          DOCUMENTS["public-roadmap"]["content"],
                          DOCUMENTS["private-budget"]["content"])
    for secret in secrets_to_exclude:
        assert secret
        assert all(secret not in value for row in stored
                   for value in row.values() if isinstance(value, str))


# --- Fail closed ----------------------------------------------------------------

def test_a_failed_write_blocks_the_tool_and_shows_nothing(db_path):
    with TestClient(main.create_app()) as client:
        alice = login(client, "alice")
        with closing(sqlite3.connect(db_path)) as conn, conn:
            conn.execute("DROP TABLE audit_events")          # storage now broken
        answer = simulate(client, alice, "list_documents", {})
        assert answer == {"ok": False, "error": "Security audit unavailable"}
        assert audit.recent_events() == []


def test_an_invalid_row_stops_the_startup(db_path):
    with TestClient(main.create_app()) as client:
        simulate(client, login(client, "alice"), "list_documents", {})
    with closing(sqlite3.connect(db_path)) as conn, conn:
        conn.execute("UPDATE audit_events SET decision = 'MAYBE'")
    with pytest.raises(RuntimeError, match="Audit storage initialization failed"):
        with TestClient(main.create_app()):
            pass


def test_storage_is_closed_when_the_backend_stops(db_path):
    with TestClient(main.create_app()):
        assert audit._STORE is not None
    assert audit._STORE is None


# --- EventStore and audit without the app ------------------------------------

def test_latest_returns_the_newest_events_oldest_first(db_path):
    audit.open_storage(db_path)
    try:
        for number in range(5):
            audit.record("alice", "list_documents", "-", True, "Allowed",
                         reason_code=audit.ReasonCode.POLICY_ALLOWED,
                         action_id=f"act-{number}", session_role="intern", latency_ms=0.1)
    finally:
        audit.close_storage()
    latest = EventStore(db_path).latest(3)
    assert [fields["action_id"] for fields, _ in latest] == ["act-2", "act-3", "act-4"]
    assert EventStore(db_path).count() == 5


def test_without_open_storage_the_log_stays_in_memory(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "_EVENTS", [])
    monkeypatch.setattr(audit, "_STORE", None)
    monkeypatch.chdir(tmp_path)
    audit.record("alice", "list_documents", "-", True, "Allowed",
                 reason_code=audit.ReasonCode.POLICY_ALLOWED,
                 action_id="act-memory", session_role="intern", latency_ms=0.1)
    assert len(audit.recent_events()) == 1
    assert list(tmp_path.iterdir()) == []                   # no file created


def test_the_database_file_is_never_committed():
    result = subprocess.run(
        ["git", "check-ignore", "-q", "data/agentguard.db"],
        cwd=PROJECT_ROOT, capture_output=True,
    )
    if result.returncode == 128:
        pytest.skip("git not available")
    assert result.returncode == 0
