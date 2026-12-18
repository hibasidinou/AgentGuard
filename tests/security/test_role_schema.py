"""Isolated AG-77 migration validation; only synthetic temporary databases."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from backend.security.auth.role_schema import (
    LEGACY_USERS_SCHEMA, RoleSchemaError, ensure_admin_user_schema,
)


class RoleSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = sqlite3.connect(Path(self.tmp.name) / 'test.sqlite')
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA foreign_keys = ON')

    def insert(self, username, role):
        # A placeholder satisfying the existing CHECK; never a real password/hash.
        return self.db.execute('INSERT INTO users (username,password_hash,role,created_at) VALUES (?,?,?,?)',
                               (username, '$argon2id$synthetic', role, '2026-12-18')).lastrowid

    def test_fresh_schema_reserves_admin_role_for_admin_username(self):
        ensure_admin_user_schema(self.db)
        alice = self.insert('alice', 'intern')
        self.insert('bob', 'manager')
        self.insert('admin', 'admin')
        for username, role in [('other', 'admin'), ('other', 'root')]:
            with self.assertRaises(sqlite3.IntegrityError):
                self.insert(username, role)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE users SET role='admin' WHERE id=?", (alice,))
        self.db.commit()
        ensure_admin_user_schema(self.db)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM users').fetchone()[0], 3)

    def test_migration_retains_ids_hashes_and_foreign_key_children(self):
        self.db.execute(LEGACY_USERS_SCHEMA)
        alice, bob = self.insert('alice', 'intern'), self.insert('bob', 'manager')
        unused = self.insert('unused', 'intern')
        self.db.execute('DELETE FROM users WHERE id=?', (unused,))
        self.db.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id))')
        self.db.execute('CREATE TABLE documents (id TEXT PRIMARY KEY, owner_id INTEGER REFERENCES users(id))')
        self.db.execute('INSERT INTO sessions VALUES (?,?)', ('session-test', alice))
        self.db.execute('INSERT INTO documents VALUES (?,?)', ('doc-test', bob))
        self.db.commit()
        before = self.db.execute('SELECT * FROM users ORDER BY id').fetchall()
        ensure_admin_user_schema(self.db)
        self.assertEqual(self.db.execute('SELECT * FROM users ORDER BY id').fetchall(), before)
        self.assertEqual(self.db.execute('SELECT user_id FROM sessions').fetchone()[0], alice)
        self.assertEqual(self.db.execute('SELECT owner_id FROM documents').fetchone()[0], bob)
        self.assertEqual(self.db.execute('PRAGMA foreign_key_check').fetchall(), [])
        self.assertEqual(self.db.execute('PRAGMA foreign_keys').fetchone()[0], 1)
        self.assertGreater(self.insert('admin', 'admin'), unused)
        self.db.commit()
        ensure_admin_user_schema(self.db)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0], 1)

    def test_existing_reserved_username_conflict_rolls_back(self):
        self.db.execute(LEGACY_USERS_SCHEMA)
        self.insert('admin', 'intern')
        self.db.commit()
        before = self.db.execute('SELECT * FROM users').fetchall()
        with self.assertRaises(sqlite3.IntegrityError):
            ensure_admin_user_schema(self.db)
        self.assertEqual(self.db.execute('SELECT * FROM users').fetchall(), before)
        self.assertEqual(self.db.execute('PRAGMA foreign_keys').fetchone()[0], 1)
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='users_ag77_new'").fetchone())

    def test_unknown_schema_fails_closed_without_mutating_it(self):
        self.db.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, role TEXT)')
        with self.assertRaises(RoleSchemaError):
            ensure_admin_user_schema(self.db)
        self.assertEqual([r[1] for r in self.db.execute('PRAGMA table_info(users)')], ['id','role'])
        self.assertEqual(self.db.execute('PRAGMA foreign_keys').fetchone()[0], 1)

    def test_existing_explicit_index_is_not_silently_discarded(self):
        self.db.execute(LEGACY_USERS_SCHEMA)
        self.db.execute('CREATE INDEX custom_users_role ON users(role)')
        with self.assertRaises(RoleSchemaError):
            ensure_admin_user_schema(self.db)
        self.assertIsNotNone(self.db.execute("SELECT name FROM sqlite_master WHERE name='custom_users_role'").fetchone())
        self.assertEqual(self.db.execute('PRAGMA foreign_keys').fetchone()[0], 1)
