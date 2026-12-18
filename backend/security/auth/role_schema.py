"""AG-77 migration proposal for the server-owned users table.

No credentials are created here. Migration preserves user IDs, password hashes,
sessions and document ownership. Call only during trusted initialization, on
an idle connection before any other transaction has begun.
"""
import re
import sqlite3


class RoleSchemaError(RuntimeError):
    """Unknown/inconsistent database schema; require manual review."""


LEGACY_USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE
        CHECK (username = lower(username) COLLATE BINARY),
    password_hash TEXT NOT NULL CHECK (password_hash GLOB '$argon2id$*'),
    role TEXT NOT NULL CHECK (role IN ('intern', 'manager')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL
)
"""

ADMIN_USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE
        CHECK (username = lower(username) COLLATE BINARY),
    password_hash TEXT NOT NULL CHECK (password_hash GLOB '$argon2id$*'),
    role TEXT NOT NULL CHECK (role IN ('intern', 'manager', 'admin')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    CHECK ((username = 'admin' AND role = 'admin') OR
           (username <> 'admin' AND role <> 'admin'))
)
"""


def _normalized(schema: str) -> str:
    # SQLite drops IF NOT EXISTS from sqlite_master and may quote the table
    # name after ALTER TABLE. Normalize those known differences only.
    schema = re.sub(r'^\s*CREATE TABLE (?:IF NOT EXISTS )?"?users"?', 'CREATE TABLE users', schema)
    return re.sub(r'\s+', '', schema).rstrip(';')


def ensure_admin_user_schema(conn: sqlite3.Connection) -> None:
    """Create or migrate exactly the known schema; fail closed otherwise.

    SQLite requires foreign keys to be disabled outside the transaction for
    a table rebuild. All data copies, checks and renames are transactional;
    foreign keys are restored even if migration fails. Never drop children.
    """
    if conn.in_transaction or conn.execute('PRAGMA foreign_keys').fetchone()[0] != 1:
        raise RoleSchemaError('Role schema migration requires an idle FK-enabled connection')
    conn.execute('PRAGMA foreign_keys = OFF')
    try:
        if conn.execute('PRAGMA foreign_keys').fetchone()[0] != 0:
            raise RoleSchemaError('Cannot initialize role schema')
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
        if row is None:
            conn.execute(ADMIN_USERS_SCHEMA)
        elif _normalized(row[0]) == _normalized(ADMIN_USERS_SCHEMA):
            pass
        elif _normalized(row[0]) == _normalized(LEGACY_USERS_SCHEMA):
            _migrate_legacy(conn)
        else:
            raise RoleSchemaError('Unrecognized users schema; manual review required')
        if conn.execute('PRAGMA foreign_key_check').fetchone() is not None:
            raise RoleSchemaError('Foreign-key integrity check failed')
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.execute('PRAGMA foreign_keys = ON')


def _migrate_legacy(conn: sqlite3.Connection) -> None:
    # Do not silently discard extensions of the known legacy table.
    if conn.execute("SELECT 1 FROM sqlite_master WHERE tbl_name='users' AND "
                    "(type='trigger' OR (type='index' AND sql IS NOT NULL))").fetchone():
        raise RoleSchemaError('Unexpected users trigger/index; manual review required')
    sequence = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='users'").fetchone()
    # A pre-existing temporary name is an error, never overwritten.
    replacement = ADMIN_USERS_SCHEMA.replace('CREATE TABLE IF NOT EXISTS users',
                                             'CREATE TABLE users_ag77_new', 1)
    conn.execute(replacement)
    columns = 'id, username, password_hash, role, is_active, created_at'
    conn.execute(f'INSERT INTO users_ag77_new ({columns}) SELECT {columns} FROM users')
    conn.execute('DROP TABLE users')
    conn.execute('ALTER TABLE users_ag77_new RENAME TO users')
    if sequence is not None:
        current = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='users'").fetchone()
        high_water = max(sequence[0], current[0] if current is not None else 0)
        conn.execute("DELETE FROM sqlite_sequence WHERE name='users'")
        conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('users', ?)", (high_water,))
