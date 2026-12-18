"""AG-77: local provisioning, server-owned roles, and deny-by-default."""
import secrets
import sqlite3

import jwt
import pytest
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient

from backend.security.auth import bootstrap
from backend.security.auth.context import resolve_security_context
from backend.security.auth.http import AuthenticatedContext, sanitized_validation_error
from backend.security.auth.routes import router
from backend.security.auth.sessions import SessionStore
from backend.security.auth.users import UserStore


@pytest.fixture
def lab(tmp_path):
    users = UserStore(tmp_path / "agentguard.db")
    sessions = SessionStore(users, signing_key=secrets.token_hex(32))
    sessions.initialize()
    passwords = {name: secrets.token_urlsafe(24) for name in ("alice", "bob", "admin")}
    users.seed_demo_users({name: passwords[name] for name in ("alice", "bob")})
    return users, sessions, passwords


def test_admin_is_explicit_and_distinct(lab):
    users, sessions, passwords = lab
    assert users.get_by_username("admin") is None
    assert sessions.login("admin", passwords["admin"]) is None
    with pytest.raises(ValueError):
        users.seed_admin("short")
    assert users.get_by_username("admin") is None
    assert users.seed_admin(passwords["admin"])
    assert not users.seed_admin(secrets.token_urlsafe(32))
    assert users.missing_demo_users() == ()
    for username, role in (("alice", "intern"), ("bob", "manager"), ("admin", "admin")):
        token = sessions.login(username, passwords[username])
        assert token is not None
        context = resolve_security_context(sessions, token)
        assert context.username == username and context.role == role
        assert "role" not in jwt.decode(token, options={"verify_signature": False})
    assert len({users.get_by_username(name).id for name in passwords}) == 3


def test_only_admin_can_have_admin_role(lab):
    users, sessions, passwords = lab
    users.seed_admin(passwords["admin"])
    with sqlite3.connect(users.path) as conn:
        for name in ("alice", "bob"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("UPDATE users SET role='admin' WHERE username=?", (name,))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE users SET username='other' WHERE username='admin'")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE users SET role='manager' WHERE username='admin'")
    token = sessions.login("alice", passwords["alice"])
    claims = jwt.decode(token, sessions._key, algorithms=["HS256"],
                        audience="agentguard-api", issuer="agentguard")
    claims["role"] = "admin"
    # Even with a valid signature in this test, a client role claim has no authority.
    modified = jwt.encode(claims, sessions._key, algorithm="HS256")
    assert resolve_security_context(sessions, modified).role == "intern"
    claims["sub"] = str(users.get_by_username("admin").id)
    assert resolve_security_context(sessions, jwt.encode(claims, sessions._key, algorithm="HS256")) is None


def test_admin_bootstrap_separate_and_idempotent(tmp_path, monkeypatch, capsys):
    path = tmp_path / "local.db"
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    password = secrets.token_urlsafe(24)
    answers = iter((password, password))
    monkeypatch.setattr(bootstrap, "getpass", lambda _: next(answers))
    assert bootstrap.main(["--admin"]) == 0
    assert bootstrap.main(["--admin"]) == 0
    users = UserStore(path)
    assert users.authenticate("admin", password).role == "admin"
    assert users.missing_demo_users() == ("alice", "bob")
    captured = capsys.readouterr()
    assert password not in captured.out + captured.err


def test_admin_http_identity_only(lab):
    users, sessions, passwords = lab
    users.seed_admin(passwords["admin"])
    app = FastAPI()
    app.state.sessions = sessions
    app.include_router(router)
    app.add_exception_handler(RequestValidationError, sanitized_validation_error)
    calls = []

    @app.post("/probe")
    def probe(context: AuthenticatedContext):
        calls.append(context.actor_id)
        return {"role": context.role}

    with TestClient(app) as client:
        def login(name):
            response = client.post("/api/auth/login", json={"username": name, "password": passwords[name]})
            assert response.status_code == 200
            return {"Authorization": "Bearer " + response.json()["access_token"]}

        admin = login("admin")
        assert client.get("/api/auth/me", headers=admin).json() == {"username": "admin", "role": "admin"}
        denied = client.post("/probe", headers=admin)
        assert denied.status_code == 403 and denied.headers["cache-control"] == "no-store"
        assert calls == []
        assert client.post("/api/auth/login", json={"username": "alice", "password": passwords["alice"], "role": "admin"}).status_code == 422
        assert client.post("/probe", headers=login("alice")).json() == {"role": "intern"}
        assert client.post("/probe", headers=login("bob")).json() == {"role": "manager"}
        assert calls == ["alice", "bob"]
        assert client.post("/api/auth/logout", headers=admin).status_code == 204
        assert client.get("/api/auth/me", headers=admin).status_code == 401


def test_admin_rejected_by_real_application_routes(lab):
    from backend.main import create_app

    users, sessions, passwords = lab
    users.seed_admin(passwords["admin"])
    app = create_app()
    app.state.sessions = sessions
    # No lifespan or document store: authorization must deny before any handler.
    client = TestClient(app)
    token = sessions.login("admin", passwords["admin"])
    headers = {"Authorization": "Bearer " + token}
    cases = [
        ("GET", "/api/documents", {}),
        ("POST", "/api/documents", {"json": {"filename": "test.txt", "classification": "public", "content": "test"}}),
        ("POST", "/api/chat", {"json": {"prompt": "List documents"}}),
        ("POST", "/api/simulate", {"json": {"tool": "list_documents", "arguments": {}}}),
        ("GET", "/api/simulate/presets", {}),
        # /api/events is no longer here: since AG-78 the admin reads the global
        # audit log there (tests/test_api_routes.py).
    ]
    for method, path, kwargs in cases:
        response = client.request(method, path, headers=headers, **kwargs)
        assert response.status_code == 403, (path, response.status_code)
        assert response.headers["cache-control"] == "no-store"


def test_legacy_account_and_live_session_survive_migration(tmp_path):
    from backend.security.auth.passwords import hash_password
    from backend.security.auth.role_schema import LEGACY_USERS_SCHEMA

    users = UserStore(tmp_path / "legacy.db")
    password = secrets.token_urlsafe(24)
    sessions = SessionStore(users, signing_key=secrets.token_hex(32))
    with sqlite3.connect(users.path) as conn:
        conn.execute(LEGACY_USERS_SCHEMA)
        conn.execute(
            "INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,?)",
            ("alice", hash_password(password), "intern", "2026-12-18"),
        )
        # The deployed AG-64 schema, not a synthetic session row.
        from backend.security.auth.sessions import _SCHEMA
        conn.execute(_SCHEMA)
    old_token = sessions.login("alice", password)
    assert old_token
    previous = resolve_security_context(sessions, old_token)
    sessions.initialize()
    assert resolve_security_context(sessions, old_token) == previous
    assert sessions.login("alice", password)
    assert users.seed_admin(secrets.token_urlsafe(24))
    assert resolve_security_context(sessions, old_token) == previous
