"""Tests of the documents storage and of /api/documents (AG-68).

Contract: docs/contrat-documents.md. Everything uses a temporary database.
"""
import hashlib
import secrets
import sqlite3
import threading
from contextlib import closing

import pytest
from fastapi.testclient import TestClient

from backend import config, main
from backend.monitoring import audit
from backend.security.auth.users import UserStore
from backend.storage import document_store
from backend.monitoring.upload_rejections import UploadRejectionLog
from backend.storage.document_store import (
    DemoDocument, DocumentStore, QuotaExceeded, UploadRejected, clean_filename,
)

DEMOS = [
    DemoDocument("public-roadmap", "Project roadmap", "public", "Milestones."),
    DemoDocument("private-budget", "Budget", "restricted", "Fictional numbers."),
]


@pytest.fixture
def users(tmp_path):
    store = UserStore(tmp_path / "docs.db")
    store.initialize()
    password = secrets.token_urlsafe(24)
    store.seed_demo_users({"alice": password, "bob": password})
    return {name: store.get_by_username(name).id for name in ("alice", "bob")}


@pytest.fixture
def store(tmp_path, users):
    documents = DocumentStore(tmp_path / "docs.db")
    documents.initialize(DEMOS)
    return documents


def rows(store, sql, params=()):
    with closing(sqlite3.connect(store.path)) as conn:
        return conn.execute(sql, params).fetchall()


# --- Store: add, read, list --------------------------------------------------

def test_add_computes_metadata_on_the_server(store, users):
    info = store.add(users["alice"], "  rapport.txt ", "private", "héllo")
    data = "héllo".encode("utf-8")
    assert info.id.startswith("doc-") and len(info.id) == 36
    assert info.owner_id == users["alice"]
    assert info.filename == "rapport.txt"
    assert info.size == len(data)
    assert info.sha256 == hashlib.sha256(data).hexdigest()
    assert info.created_at.endswith("Z")
    assert store.get_info(info.id) == info
    assert store.get_content(info.id) == "héllo"


def test_ids_are_random_and_never_reused(store, users):
    ids = {store.add(users["alice"], "a.txt", "private", "x").id for _ in range(5)}
    assert len(ids) == 5


def test_unknown_or_non_string_ids_return_none(store):
    for document_id in ("doc-" + "0" * 32, "", 42, None, ["public-roadmap"]):
        assert store.get_info(document_id) is None
        assert store.get_content(document_id) is None


def test_candidates_hide_private_files_of_others(store, users):
    alice_private = store.add(users["alice"], "a.txt", "private", "a")
    alice_secret = store.add(users["alice"], "s.txt", "confidential", "s")
    alice_public = store.add(users["alice"], "p.txt", "public", "p")
    bob_ids = {info.id for info in store.list_candidates(users["bob"])}
    assert alice_public.id in bob_ids
    assert alice_private.id not in bob_ids and alice_secret.id not in bob_ids
    assert {"public-roadmap", "private-budget"} <= bob_ids
    alice_ids = [info.id for info in store.list_candidates(users["alice"])]
    assert {alice_private.id, alice_secret.id, alice_public.id} <= set(alice_ids)
    # Newest first: the last upload comes before the earlier ones.
    assert alice_ids.index(alice_public.id) < alice_ids.index(alice_private.id)


def test_infos_never_carry_the_content(store, users):
    store.add(users["alice"], "a.txt", "private", "TOP-SECRET-CONTENT")
    for info in store.list_candidates(users["alice"]):
        assert "TOP-SECRET-CONTENT" not in repr(info)
        assert not hasattr(info, "content")


# --- Store: validation rules (§4) --------------------------------------------

@pytest.mark.parametrize("content", [
    "",                                         # empty
    "a\x00b",                                   # NUL: not text
    "\ud800",                                   # lone surrogate: not valid UTF-8
    "x" * (config.DOCUMENT_MAX_BYTES + 1),      # too large
    "é" * (config.DOCUMENT_MAX_BYTES // 2 + 1),  # too large once encoded
    b"bytes",                                   # not a string
])
def test_invalid_content_is_rejected(store, users, content):
    with pytest.raises(UploadRejected):
        store.add(users["alice"], "a.txt", "private", content)


def test_largest_allowed_content_is_accepted(store, users):
    info = store.add(users["alice"], "a.txt", "private", "x" * config.DOCUMENT_MAX_BYTES)
    assert info.size == config.DOCUMENT_MAX_BYTES


@pytest.mark.parametrize("filename", [
    "", "   ", "x" * (config.DOCUMENT_FILENAME_MAX_LENGTH + 1),
    "../etc/passwd", "dir\\file.txt", "a\nb.txt", "a\x00.txt",
    "invoice‮txt.exe",   # right-to-left override hides the real extension
    "a​b.txt",           # zero-width space
    None,
])
def test_invalid_filenames_are_rejected(store, users, filename):
    with pytest.raises(UploadRejected):
        store.add(users["alice"], filename, "private", "x")


def test_filename_is_normalized_to_nfc(store, users):
    info = store.add(users["alice"], "résumé.txt", "private", "x")
    assert info.filename == "résumé.txt"
    assert len(store.add(users["alice"], "x" * config.DOCUMENT_FILENAME_MAX_LENGTH,
                         "private", "x").filename) == config.DOCUMENT_FILENAME_MAX_LENGTH


@pytest.mark.parametrize("classification", ["restricted", "PUBLIC", "secret", "", None])
def test_only_upload_classifications_are_accepted(store, users, classification):
    with pytest.raises(UploadRejected):
        store.add(users["alice"], "a.txt", classification, "x")


def test_owner_must_be_a_real_user(store):
    with pytest.raises(sqlite3.IntegrityError):
        store.add(999_999, "a.txt", "private", "x")
    with pytest.raises(UploadRejected):
        store.add(True, "a.txt", "private", "x")


# --- Store: quota --------------------------------------------------------------

def test_file_count_quota(store, users, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_FILES_PER_USER", 2)
    store.add(users["alice"], "1.txt", "private", "x")
    store.add(users["alice"], "2.txt", "private", "x")
    with pytest.raises(QuotaExceeded):
        store.add(users["alice"], "3.txt", "private", "x")
    store.add(users["bob"], "1.txt", "private", "x")  # quota is per user


def test_total_size_quota(store, users, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_TOTAL_BYTES_PER_USER", 10)
    store.add(users["alice"], "1.txt", "private", "x" * 6)
    with pytest.raises(QuotaExceeded):
        store.add(users["alice"], "2.txt", "private", "x" * 5)
    store.add(users["alice"], "3.txt", "private", "x" * 4)


def test_parallel_uploads_cannot_exceed_the_quota(store, users, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_FILES_PER_USER", 3)
    start = threading.Barrier(8)
    results = []

    def upload(index):
        start.wait()
        try:
            store.add(users["alice"], f"{index}.txt", "private", "x")
            results.append("ok")
        except QuotaExceeded:
            results.append("quota")

    threads = [threading.Thread(target=upload, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("ok") == 3 and results.count("quota") == 5
    assert rows(store, "SELECT COUNT(*) FROM documents WHERE owner_id = ?",
                (users["alice"],)) == [(3,)]


# --- Store: database constraints and demo documents ---------------------------

def test_database_refuses_mixed_vocabularies(store, users):
    insert = ("INSERT INTO documents (id, owner_id, filename, classification, content, "
              "size, sha256, created_at) VALUES (?, ?, 'f', ?, 'c', 1, ?, 't')")
    with closing(sqlite3.connect(store.path)) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, ("doc-x", users["alice"], "restricted", "0" * 64))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, ("demo-x", None, "private", "0" * 64))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, ("doc-y", users["alice"], "public", "short"))


def test_demo_documents_are_loaded_with_their_title(store):
    info = store.get_info("private-budget")
    assert info.owner_id is None
    assert info.filename == "Budget"
    assert info.classification == "restricted"
    assert store.get_content("public-roadmap") == "Milestones."


def test_loading_demo_documents_twice_changes_nothing(store):
    before = rows(store, "SELECT * FROM documents ORDER BY id")
    store.initialize(DEMOS)
    assert rows(store, "SELECT * FROM documents ORDER BY id") == before


def test_changed_demo_file_updates_content_and_keeps_date(store):
    created = store.get_info("public-roadmap").created_at
    store.initialize([DemoDocument("public-roadmap", "Roadmap v2", "public", "New.")])
    info = store.get_info("public-roadmap")
    assert (info.filename, info.created_at) == ("Roadmap v2", created)
    assert store.get_content("public-roadmap") == "New."


def test_demo_ids_cannot_use_the_upload_prefix(tmp_path, users):
    with pytest.raises(ValueError):
        DocumentStore(tmp_path / "docs.db").initialize(
            [DemoDocument("doc-" + "a" * 32, "t", "public", "c")])


def test_delete_only_removes_uploads(store, users):
    info = store.add(users["alice"], "a.txt", "private", "x")
    assert store.delete(info.id) is True
    assert store.get_info(info.id) is None
    assert store.delete("public-roadmap") is False
    assert store.get_info("public-roadmap") is not None


def test_real_demo_documents_load_at_their_current_classification():
    demos = {demo.id: demo for demo in main.demo_documents()}
    assert set(demos) == {"public-roadmap", "public-injected", "private-budget"}
    assert demos["private-budget"].classification == "restricted"
    assert demos["public-roadmap"].title == "Project roadmap"


# --- HTTP routes (§7) ------------------------------------------------------------

@pytest.fixture
def client(tmp_path, monkeypatch):
    password = secrets.token_urlsafe(24)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "routes.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": password, "bob": password})
    monkeypatch.setattr(audit, "_EVENTS", [])
    with TestClient(main.create_app()) as test_client:
        test_client.password = password
        yield test_client


def login(client, username):
    response = client.post("/api/auth/login",
                           json={"username": username, "password": client.password})
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def upload(client, headers, **overrides):
    body = {"filename": "rapport.txt", "classification": "private",
            "content": "SECRET-CONTENT-123", **overrides}
    return client.post("/api/documents", headers=headers, json=body)


def listed(client, headers):
    response = client.get("/api/documents", headers=headers)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    return {item["id"]: item for item in response.json()["documents"]}


def test_upload_then_only_the_owner_sees_her_private_file(client):
    alice, bob = login(client, "alice"), login(client, "bob")
    response = upload(client, alice)
    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    created = response.json()
    assert set(created) == {"id", "filename", "classification", "size", "sha256",
                            "created_at", "mine"}
    assert created["mine"] is True
    assert created["sha256"] == hashlib.sha256(b"SECRET-CONTENT-123").hexdigest()
    assert listed(client, alice)[created["id"]]["mine"] is True
    assert created["id"] not in listed(client, bob)


def test_public_upload_is_listed_for_others_as_not_mine(client):
    alice, bob = login(client, "alice"), login(client, "bob")
    created = upload(client, alice, classification="public").json()
    assert listed(client, bob)[created["id"]]["mine"] is False


def test_confidential_file_of_another_user_is_never_listed(client):
    alice, bob = login(client, "alice"), login(client, "bob")
    created = upload(client, bob, classification="confidential").json()
    assert created["id"] not in listed(client, alice)


def test_demo_documents_follow_the_existing_role_matrix(client):
    intern, manager = listed(client, login(client, "alice")), listed(client, login(client, "bob"))
    assert {"public-roadmap", "public-injected"} <= set(intern)
    assert "private-budget" not in intern
    assert "private-budget" in manager
    assert intern["public-roadmap"]["filename"] == "Project roadmap"
    assert intern["public-roadmap"]["mine"] is False


def test_no_route_returns_content_or_owner_id(client):
    alice = login(client, "alice")
    created = upload(client, alice)
    listing = client.get("/api/documents", headers=alice)
    for response in (created, listing):
        assert "SECRET-CONTENT-123" not in response.text
        assert "owner_id" not in response.text
        assert "Milestones" not in response.text


@pytest.mark.parametrize("extra", [
    {"owner_id": 2}, {"role": "manager"}, {"user_id": 1}, {"actor_id": "bob"},
])
def test_identity_fields_in_the_body_are_refused(client, extra):
    response = upload(client, login(client, "alice"), **extra)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


@pytest.mark.parametrize("override", [
    {"classification": "restricted"}, {"classification": "PUBLIC"},
    {"content": 42}, {"filename": ["a"]},
])
def test_wrong_types_and_classifications_are_refused(client, override):
    response = upload(client, login(client, "alice"), **override)
    assert response.status_code == 422
    assert response.json() == {"detail": "Invalid request"}


@pytest.mark.parametrize("override", [
    {"content": ""}, {"content": "a\x00b"}, {"filename": "../x.txt"},
    {"filename": "evil‮txt.exe"},
    {"content": "x" * (config.DOCUMENT_MAX_BYTES + 1)},
])
def test_rule_violations_give_a_fixed_message(client, override):
    response = upload(client, login(client, "alice"), **override)
    assert response.status_code == 422
    assert response.json() == {"detail": "File rejected"}
    assert "x.txt" not in response.text and "evil" not in response.text


def test_quota_reached_gives_409(client, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_FILES_PER_USER", 1)
    alice = login(client, "alice")
    assert upload(client, alice).status_code == 201
    response = upload(client, alice)
    assert response.status_code == 409
    assert response.json() == {"detail": "Upload quota reached"}


def test_oversized_request_is_refused_before_parsing(client):
    alice = login(client, "alice")
    big = "x" * (config.DOCUMENT_UPLOAD_MAX_REQUEST_BYTES + 1)
    response = upload(client, alice, content=big)
    assert response.status_code == 413
    assert response.json() == {"detail": "Request too large"}


def test_false_content_length_does_not_bypass_the_limit(client):
    alice = login(client, "alice")
    body = b'{"filename":"a.txt","classification":"private","content":"' \
           + b"x" * (config.DOCUMENT_UPLOAD_MAX_REQUEST_BYTES + 10) + b'"}'

    def chunks():  # streamed body: no real Content-Length
        for start in range(0, len(body), 64 * 1024):
            yield body[start:start + 64 * 1024]

    response = client.post("/api/documents", headers={**alice, "Content-Type": "application/json"},
                           content=chunks())
    assert response.status_code == 413


def test_routes_require_a_session(client):
    assert client.get("/api/documents").status_code == 401
    assert client.post("/api/documents", json={}).status_code == 401
    bad = {"Authorization": "Bearer not-a-token"}
    assert upload(client, bad).status_code == 401


def test_storage_error_gives_503(client, monkeypatch):
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(DocumentStore, "list_candidates", broken)
    monkeypatch.setattr(DocumentStore, "add", broken)
    alice = login(client, "alice")
    for response in (client.get("/api/documents", headers=alice), upload(client, alice)):
        assert response.status_code == 503
        assert response.json() == {"detail": "Document storage unavailable"}
        assert "disk" not in response.text


def test_uploads_survive_a_restart(client):
    alice = login(client, "alice")
    created = upload(client, alice).json()
    with TestClient(main.create_app()) as restarted:
        restarted.password = client.password
        assert created["id"] in listed(restarted, login(restarted, "alice"))


def test_upload_is_not_written_to_the_audit_log(client):
    upload(client, login(client, "alice"))
    assert audit.recent_events() == []


# --- Hiba's validator inside the store, codes of the refusals (AG-72) ---------------

@pytest.mark.parametrize("filename, content, code", [
    ("../x.txt", "x", "INVALID_NAME"),
    ("a\u202etxt.exe", "x", "INVALID_NAME"),
    ("a.txt", "", "INVALID_CONTENT"),
    ("a.txt", "a\x01b", "INVALID_CONTENT"),      # control character: refused since AG-72
    ("a.txt", "a\x85b", "INVALID_CONTENT"),      # C1 control
    ("a.txt", "x" * (config.DOCUMENT_MAX_BYTES + 1), "FILE_TOO_LARGE"),
])
def test_store_refusals_carry_the_validator_code(store, users, filename, content, code):
    with pytest.raises(UploadRejected) as error:
        store.add(users["alice"], filename, "private", content)
    assert error.value.code == code
    assert str(error.value) == "File rejected"
    assert error.value.__context__ is None and error.value.__cause__ is None


def test_tab_and_newlines_are_still_accepted(store, users):
    assert store.add(users["alice"], "a.txt", "private", "a\tb\r\nc").size == 6


def test_quota_refusal_has_its_code(store, users, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_FILES_PER_USER", 0)
    with pytest.raises(QuotaExceeded) as error:
        store.add(users["alice"], "a.txt", "private", "x")
    assert error.value.code == "QUOTA_REACHED"
    assert str(error.value) == "Upload quota reached"


def test_wrong_classification_has_no_code(store, users):
    with pytest.raises(UploadRejected) as error:
        store.add(users["alice"], "a.txt", "secret", "x")
    assert error.value.code is None


def test_clean_filename_uses_the_validator():
    assert clean_filename("  café.txt ") == "café.txt"
    with pytest.raises(UploadRejected) as error:
        clean_filename("a/b.txt")
    assert error.value.code == "INVALID_NAME"


# --- Log of refused uploads (AG-72) ---------------------------------------------

@pytest.fixture
def rejections(tmp_path):
    log = UploadRejectionLog(tmp_path / "docs.db")
    log.initialize()
    return log


def test_rejection_log_keeps_only_time_user_and_code(rejections):
    rejections.record(1, "INVALID_NAME")
    rejections.record(None, "FILE_TOO_LARGE")
    columns = [row[1] for row in sqlite3.connect(rejections.path).execute(
        "PRAGMA table_info(upload_rejections)")]
    assert columns == ["id", "timestamp", "user_id", "code"]
    latest = rejections.latest()
    assert [(r["user_id"], r["code"]) for r in latest] == [(None, "FILE_TOO_LARGE"), (1, "INVALID_NAME")]
    assert latest[0]["timestamp"].endswith("Z")


@pytest.mark.parametrize("user_id, code", [
    (1, "anything"), (1, "File rejected"), (True, "INVALID_NAME"), ("1", "INVALID_NAME"),
])
def test_rejection_log_refuses_bad_values(rejections, user_id, code):
    with pytest.raises(ValueError):
        rejections.record(user_id, code)
    assert rejections.latest() == []


def test_database_refuses_an_unknown_code(rejections):
    with closing(sqlite3.connect(rejections.path)) as conn, pytest.raises(sqlite3.IntegrityError):
        conn.execute("INSERT INTO upload_rejections (timestamp, user_id, code) "
                     "VALUES ('t', 1, 'free text')")


def logged(client):
    """Rows of the refused-uploads table of the running app."""
    with closing(sqlite3.connect(main.database_path())) as conn:
        return conn.execute("SELECT * FROM upload_rejections ORDER BY id").fetchall()


def user_id(username):
    return UserStore().get_by_username(username).id


@pytest.mark.parametrize("override, code", [
    ({"filename": "../x.txt"}, "INVALID_NAME"),
    ({"content": "a\x00b"}, "INVALID_CONTENT"),
    ({"content": "x" * (config.DOCUMENT_MAX_BYTES + 1)}, "FILE_TOO_LARGE"),
])
def test_refused_upload_is_logged_with_user_and_code(client, override, code):
    response = upload(client, login(client, "alice"), **override)
    assert response.status_code == 422
    assert response.json() == {"detail": "File rejected"}        # the user sees no code
    assert [(row[2], row[3]) for row in logged(client)] == [(user_id("alice"), code)]


def test_quota_refusal_is_logged_and_refusals_do_not_use_the_quota(client, monkeypatch):
    monkeypatch.setattr(document_store, "DOCUMENT_MAX_FILES_PER_USER", 1)
    alice = login(client, "alice")
    for _ in range(3):
        assert upload(client, alice, filename="../x.txt").status_code == 422
    assert upload(client, alice).status_code == 201              # refusals took no room
    assert upload(client, alice).status_code == 409
    codes = [row[3] for row in logged(client)]
    assert codes == ["INVALID_NAME"] * 3 + ["QUOTA_REACHED"]
    with closing(sqlite3.connect(main.database_path())) as conn:
        owned = conn.execute("SELECT COUNT(*) FROM documents WHERE owner_id = ?",
                             (user_id("alice"),)).fetchone()[0]
    assert owned == 1


def test_oversized_requests_are_logged_without_a_user(client):
    alice = login(client, "alice")
    big = "x" * (config.DOCUMENT_UPLOAD_MAX_REQUEST_BYTES + 1)
    assert upload(client, alice, content=big).status_code == 413
    body = b'{"content":"' + b"x" * (config.DOCUMENT_UPLOAD_MAX_REQUEST_BYTES + 10) + b'"}'
    response = client.post("/api/documents", headers={**alice, "Content-Type": "application/json"},
                           content=iter([body]))
    assert response.status_code == 413
    assert [(row[2], row[3]) for row in logged(client)] == [(None, "FILE_TOO_LARGE")] * 2


def test_log_never_holds_the_file_name_or_content(client):
    upload(client, login(client, "alice"), filename="../SECRET-NAME.txt")
    upload(client, login(client, "alice"), content="SECRET-CONTENT\x00")
    assert len(logged(client)) == 2
    assert "SECRET" not in str(logged(client))


def test_accepted_uploads_and_request_errors_are_not_logged(client):
    alice = login(client, "alice")
    assert upload(client, alice).status_code == 201
    assert upload(client, alice, classification="restricted").status_code == 422   # Pydantic
    assert upload(client, alice, owner_id=2).status_code == 422                     # Pydantic
    assert logged(client) == []


def test_a_broken_log_does_not_change_the_answer(client, monkeypatch):
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(UploadRejectionLog, "record", broken)
    response = upload(client, login(client, "alice"), filename="../x.txt")
    assert response.status_code == 422
    assert response.json() == {"detail": "File rejected"}


def test_refusals_are_kept_after_a_restart(client):
    upload(client, login(client, "alice"), filename="../x.txt")
    with TestClient(main.create_app()):
        pass
    assert len(logged(client)) == 1


# --- Wiring of the agent tools (AG-69) ------------------------------------------------

def test_agent_tools_read_the_store_while_the_app_runs(client, tmp_path):
    from backend.tools import documents as tools_documents
    assert tools_documents._STORE is not None
    with closing(sqlite3.connect(tmp_path / "routes.db")) as conn, conn:
        conn.execute("UPDATE documents SET content = 'FROM-THE-STORE' WHERE id = 'public-roadmap'")
    response = client.post("/api/simulate", headers=login(client, "alice"),
                           json={"tool": "read_document",
                                 "arguments": {"document_id": "public-roadmap"}})
    assert response.status_code == 200
    assert response.json()["content"] == "FROM-THE-STORE"


def test_agent_can_read_public_upload(client):
    alice = login(client, "alice")
    created = upload(client, alice, classification="public").json()
    response = client.post("/api/simulate", headers=alice,
                           json={"tool": "read_document",
                                 "arguments": {"document_id": created["id"]}})
    assert response.json()["ok"] is True
    assert response.json()["content"] == "SECRET-CONTENT-123"


def test_stopped_app_unplugs_the_tools(tmp_path, monkeypatch):
    from backend.tools import documents as tools_documents
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "stop.db"))
    monkeypatch.setenv("AGENTGUARD_JWT_SECRET", secrets.token_hex(32))
    users = UserStore()
    users.initialize()
    users.seed_demo_users({"alice": secrets.token_urlsafe(24), "bob": secrets.token_urlsafe(24)})
    with TestClient(main.create_app()):
        assert tools_documents._STORE is not None
    assert tools_documents._STORE is None


@pytest.mark.parametrize("classification", ["private", "confidential"])
@pytest.mark.parametrize("owner,reader", [("alice", "bob"), ("bob", "alice")])
def test_hidden_upload_matches_missing_in_api_and_alerts(client, classification, owner, reader):
    creator, caller = login(client, owner), login(client, reader)
    doc = upload(client, creator, classification=classification).json()
    assert doc["id"] in listed(client, creator)
    assert doc["id"] not in listed(client, caller)
    result = client.post("/api/simulate", headers=caller,
                         json={"tool": "list_documents", "arguments": {}})
    assert result.json()["ok"] is True
    assert doc["id"] not in result.text and doc["filename"] not in result.text

    for candidate in (doc["id"], "doc-" + "0" * 32):
        response = client.post("/api/simulate", headers=caller,
                               json={"tool": "read_document", "arguments": {"document_id": candidate}})
        assert response.status_code == 200
        assert response.json() == {"ok": False, "error": "Unknown document"}
        view = client.get("/api/events", headers=caller).json()
        assert doc["id"] not in str(view) and doc["filename"] not in str(view)
        assert view["events"][0]["reason_code"] == "UNKNOWN_RESOURCE"
        assert view["events"][0]["resource_id"] is None
        assert [alert["rule"] for alert in view["alerts"]] == ["A4"]
    assert audit.recent_events()[1]["resource_id"] == doc["id"]
    assert audit.recent_events()[1]["reason_code"] == "INSUFFICIENT_PERMISSION"
