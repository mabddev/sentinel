"""Tests for the log importer (evidence provenance + event storage)."""

from pathlib import Path

import pytest

from sentinel.core.database import init_database
from sentinel.core.parser_registry import ParserRegistry, sha256_file
from sentinel.core.logging import setup_logging
from sentinel.modules.logs.importer import LogImporter, import_log_file
from sentinel.modules.logs.preset import build_default_registry
from tests.fixtures import samples


def test_importer_stores_evidence_and_events(tmp_path):
    setup_logging(console=False, log_dir=tmp_path / "logs")
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    importer = LogImporter(registry, db_path)

    log_file = tmp_path / "auth.log"
    log_file.write_text(samples.JSONL_SAMPLE)

    evidence = importer.import_file(log_file)

    assert evidence.id is not None
    assert evidence.file_path == str(log_file)
    assert evidence.file_hash == sha256_file(log_file)
    assert evidence.file_size == log_file.stat().st_size
    assert evidence.parser_name == "json"
    assert evidence.record_count == 3
    assert evidence.status == "imported"

    # Verify events were stored.
    from sentinel.core.database import get_connection
    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        assert count == 3
        row = conn.execute("SELECT username FROM events WHERE source_ip = '192.0.2.10'").fetchone()
        assert row is not None
        assert row["username"] == "admin"


def test_importer_manual_parser_override(tmp_path):
    setup_logging(console=False, log_dir=tmp_path / "logs")
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    importer = LogImporter(registry, db_path)

    log_file = tmp_path / "events.csv"
    log_file.write_text(samples.CSV_SAMPLE)

    # Force text parser instead of CSV.
    evidence = importer.import_file(log_file, parser_name="text")
    assert evidence.parser_name == "text"
    assert evidence.record_count >= 1


def test_importer_unknown_parser_raises(tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    importer = LogImporter(registry, db_path)

    log_file = tmp_path / "auth.log"
    log_file.write_text(samples.JSONL_SAMPLE)

    with pytest.raises(ValueError, match="Unknown parser"):
        importer.import_file(log_file, parser_name="nonexistent_parser")


def test_importer_missing_file_raises(tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    importer = LogImporter(registry, db_path)

    with pytest.raises(FileNotFoundError):
        importer.import_file(tmp_path / "does_not_exist.log")


def test_import_log_file_convenience(tmp_path):
    setup_logging(console=False, log_dir=tmp_path / "logs")
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    log_file = tmp_path / "auth.log"
    log_file.write_text(samples.JSONL_SAMPLE)

    evidence = import_log_file(registry, db_path, log_file)
    assert evidence.id is not None
    assert evidence.record_count == 3


def test_malformed_file_degrades_gracefully(tmp_path):
    setup_logging(console=False, log_dir=tmp_path / "logs")
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    registry = build_default_registry()
    importer = LogImporter(registry, db_path)

    log_file = tmp_path / "bad.json"
    log_file.write_text(samples.MALFORMED_JSON)

    evidence = importer.import_file(log_file)
    # Should not crash; at least partial import.
    assert evidence.id is not None
    assert evidence.status in ("imported", "partial", "failed")


def test_database_migration_to_version_3(tmp_path):
    db_path = tmp_path / "sentinel.db"
    init_database(db_path)

    from sentinel.core.database import SCHEMA_VERSION, get_connection
    assert SCHEMA_VERSION >= 4
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT version FROM schema_version ORDER BY version DESC LIMIT 1").fetchone()
        assert row["version"] == SCHEMA_VERSION
        # Tables exist.
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        names = {t["name"] for t in tables}
        assert "evidence" in names
        assert "events" in names
        assert "findings" in names
        assert "pcap_captures" in names
        assert "conversations" in names
        assert "dns_queries" in names
        assert "tor_snapshots" in names
        assert "tor_relays" in names
        assert "ioc_datasets" in names
        assert "ioc_indicators" in names
        assert "ioc_matches" in names
