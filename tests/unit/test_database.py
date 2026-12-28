"""Tests for the SQLite database / migration module."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel.core.database import init_database, get_connection, SCHEMA_VERSION


def test_init_database_creates_file_and_version_table(tmp_path):
    db_path = tmp_path / "test.db"
    init_database(db_path)
    assert db_path.exists()

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT version FROM schema_version ORDER BY version DESC LIMIT 1"
        ).fetchone()
        assert row is not None
        assert row["version"] == SCHEMA_VERSION


def test_init_database_is_idempotent(tmp_path):
    db_path = tmp_path / "test.db"
    init_database(db_path)
    init_database(db_path)  # should not raise


def test_get_connection_row_factory(tmp_path):
    db_path = tmp_path / "test.db"
    init_database(db_path)
    with get_connection(db_path) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute("INSERT INTO t (name) VALUES ('alice')")
        row = conn.execute("SELECT * FROM t").fetchone()
        assert row["name"] == "alice"
        assert row["id"] == 1


def test_wal_mode_enabled(tmp_path):
    db_path = tmp_path / "test.db"
    init_database(db_path)
    with get_connection(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert mode.lower() == "wal"


def test_foreign_keys_enabled(tmp_path):
    db_path = tmp_path / "test.db"
    init_database(db_path)
    with get_connection(db_path) as conn:
        fk = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk == 1

