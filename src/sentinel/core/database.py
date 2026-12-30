"""SQLite initialization and migration helper for SENTINEL.

Creates and maintains a local SQLite database used for investigation state,
evidence metadata, and application settings.  The database lives in the
platform-appropriate application data directory, never inside the source tree.

Schema changes are handled via an explicit migration table.  Each migration is
a small, numbered function that runs inside a single transaction.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Dict, Optional

from sentinel.core.logging import get_logger

log = get_logger(__name__)

# The current schema version.  Increment this whenever the schema changes and
# add a corresponding migration function below.
SCHEMA_VERSION = 6

# Migration functions keyed by the version they bring the database *to*.
MigrationFn = Callable[[sqlite3.Connection], None]
_MIGRATIONS: Dict[int, MigrationFn] = {}


def register_migration(version: int) -> Callable[[MigrationFn], MigrationFn]:
    """Decorator to register a migration function for a target schema version."""

    def decorator(fn: MigrationFn) -> MigrationFn:
        _MIGRATIONS[version] = fn
        return fn

    return decorator


def get_data_dir() -> Path:
    """Return the application data directory.

    Falls back to ``~/.sentinel`` if Qt is unavailable.
    """
    try:  # pragma: no cover - depends on Qt availability
        from PySide6.QtCore import QStandardPaths

        base = QStandardPaths.writableLocation(
            QStandardPaths.AppLocalDataLocation
        )
        if base:
            return Path(base)
    except Exception:
        pass
    return Path.home() / ".sentinel"


def default_db_path() -> Path:
    """Return the default path for the SENTINEL SQLite database."""
    data_dir = get_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "sentinel.db"


@contextmanager
def get_connection(db_path: Path):
    """Yield a SQLite connection configured for safe, performant use.

    - WAL journal mode (better concurrent read performance).
    - Foreign keys enforced.
    - Busy timeout so concurrent workers don't immediately fail.
    - Row factory returns dict-like rows.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        yield conn
    finally:
        conn.close()


@register_migration(1)
def _migration_initial(conn: sqlite3.Connection) -> None:
    """Create the initial schema: schema version tracking table."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER PRIMARY KEY
        )
        """
    )
    conn.execute("INSERT INTO schema_version (version) VALUES (1)")


@register_migration(2)
def _migration_evidence_and_events(conn: sqlite3.Connection) -> None:
    """Create evidence, events, and findings tables for log import/storage."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY,
            file_path TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            file_size INTEGER,
            import_time TEXT NOT NULL,
            parser_name TEXT,
            parser_version TEXT,
            record_count INTEGER DEFAULT 0,
            status TEXT DEFAULT 'imported',
            diagnostics TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY,
            evidence_id INTEGER REFERENCES evidence(id),
            timestamp TEXT,
            platform TEXT,
            source TEXT,
            event_type TEXT,
            event_id TEXT,
            severity TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            username TEXT,
            hostname TEXT,
            message TEXT,
            raw_event TEXT,
            source_specific TEXT,
            parser_name TEXT,
            parser_version TEXT,
            record_offset INTEGER,
            line_number INTEGER
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_username ON events(username)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_evidence_id ON events(evidence_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_hostname ON events(hostname)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY,
            finding_id TEXT UNIQUE NOT NULL,
            category TEXT,
            severity TEXT,
            confidence TEXT,
            title TEXT,
            explanation TEXT,
            observed_data TEXT,
            interpretation TEXT,
            related_event_ids TEXT,
            related_evidence_ids TEXT,
            source_file TEXT,
            record_reference TEXT,
            detection_rule TEXT,
            rule_version TEXT,
            timestamp TEXT,
            status TEXT DEFAULT 'new',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category)")
    conn.execute(
        "UPDATE schema_version SET version = 2 WHERE version = 1"
    )


@register_migration(3)
def _migration_network_and_intelligence(conn: sqlite3.Connection) -> None:
    """Create PCAP capture, conversation, DNS, Tor snapshot, IOC, and match tables."""
    # --- PCAP captures ------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pcap_captures (
            id INTEGER PRIMARY KEY,
            file_path TEXT NOT NULL,
            file_hash TEXT NOT NULL,
            file_size INTEGER,
            import_time TEXT NOT NULL,
            capture_start TEXT,
            capture_end TEXT,
            packet_count INTEGER DEFAULT 0,
            protocol_summary TEXT,
            diagnostics TEXT,
            status TEXT DEFAULT 'imported'
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pcap_captures_hash ON pcap_captures(file_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pcap_captures_time ON pcap_captures(import_time)")

    # --- Conversations ------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY,
            capture_id INTEGER REFERENCES pcap_captures(id),
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER,
            dst_port INTEGER,
            protocol TEXT,
            packet_count INTEGER DEFAULT 0,
            byte_count INTEGER DEFAULT 0,
            first_seen TEXT,
            last_seen TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_conversations_capture ON conversations(capture_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_conversations_src_ip ON conversations(src_ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_conversations_dst_ip ON conversations(dst_ip)")

    # --- DNS queries --------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS dns_queries (
            id INTEGER PRIMARY KEY,
            capture_id INTEGER REFERENCES pcap_captures(id),
            query_name TEXT NOT NULL,
            query_type TEXT,
            response_code TEXT,
            timestamp TEXT,
            src_ip TEXT,
            dst_ip TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_queries_capture ON dns_queries(capture_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_dns_queries_name ON dns_queries(query_name)")

    # --- Tor relay snapshots ------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tor_snapshots (
            id INTEGER PRIMARY KEY,
            snapshot_date TEXT NOT NULL,
            source TEXT NOT NULL,
            import_time TEXT NOT NULL,
            record_count INTEGER DEFAULT 0,
            status TEXT DEFAULT 'imported'
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tor_snapshots_date ON tor_snapshots(snapshot_date)")

    # --- Tor relays ---------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tor_relays (
            id INTEGER PRIMARY KEY,
            snapshot_id INTEGER REFERENCES tor_snapshots(id),
            ip_address TEXT NOT NULL,
            nickname TEXT,
            flags TEXT,
            is_exit INTEGER DEFAULT 0
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tor_relays_snapshot ON tor_relays(snapshot_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tor_relays_ip ON tor_relays(ip_address)")

    # --- IOC datasets -------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_datasets (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            source TEXT NOT NULL,
            import_time TEXT NOT NULL,
            indicator_count INTEGER DEFAULT 0,
            status TEXT DEFAULT 'imported'
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_datasets_name ON ioc_datasets(name)")

    # --- IOC indicators ------------------------------------------------ #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_indicators (
            id INTEGER PRIMARY KEY,
            dataset_id INTEGER REFERENCES ioc_datasets(id),
            indicator_type TEXT NOT NULL,  -- ip | domain | url | hash
            value TEXT NOT NULL,
            confidence TEXT,
            first_seen TEXT,
            last_seen TEXT,
            source TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_indicators_dataset ON ioc_indicators(dataset_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_indicators_type_value ON ioc_indicators(indicator_type, value)")

    # --- IOC matches --------------------------------------------------- #
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_matches (
            id INTEGER PRIMARY KEY,
            indicator_id INTEGER REFERENCES ioc_indicators(id),
            matched_value TEXT NOT NULL,
            match_type TEXT NOT NULL,  -- event | conversation | dns | hash
            source_file TEXT,
            record_reference TEXT,
            timestamp TEXT
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_matches_indicator ON ioc_matches(indicator_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_matches_value ON ioc_matches(matched_value)")

    conn.execute(
        "UPDATE schema_version SET version = 3 WHERE version = 2"
    )


@register_migration(4)
def _migration_tor_matches_and_enrichment_cache(conn: sqlite3.Connection) -> None:
    """Persist Tor relay sightings and cache optional VirusTotal enrichment."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tor_matches (
            id INTEGER PRIMARY KEY,
            relay_id INTEGER REFERENCES tor_relays(id),
            snapshot_id INTEGER REFERENCES tor_snapshots(id),
            matched_value TEXT NOT NULL,
            match_type TEXT NOT NULL,  -- event | conversation | dns
            source_file TEXT,
            record_reference TEXT,
            timestamp TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tor_matches_value ON tor_matches(matched_value)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_tor_matches_snapshot ON tor_matches(snapshot_id)")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS vt_cache (
            indicator TEXT PRIMARY KEY,
            response_json TEXT NOT NULL,
            cached_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "UPDATE schema_version SET version = 4 WHERE version = 3"
    )


@register_migration(5)
def _migration_detection_rules(conn: sqlite3.Connection) -> None:
    """Create tables for the user's own rules, Sigma rules, and exceptions."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS detection_rules (
            rule_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            definition TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS detection_exceptions (
            id INTEGER PRIMARY KEY,
            rule_id TEXT NOT NULL DEFAULT '',
            field TEXT NOT NULL DEFAULT '',
            value TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("UPDATE schema_version SET version = 5 WHERE version = 4")


@register_migration(6)
def _migration_activity_and_notes(conn: sqlite3.Connection) -> None:
    """Add the activity record, and notes on findings."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            at TEXT NOT NULL,
            action TEXT NOT NULL,
            detail TEXT NOT NULL,
            hash TEXT NOT NULL
        )
        """
    )
    conn.execute("ALTER TABLE findings ADD COLUMN note TEXT NOT NULL DEFAULT ''")
    conn.execute("UPDATE schema_version SET version = 6 WHERE version = 5")


def init_database(db_path: Optional[Path] = None) -> Path:
    """Initialize the database and run pending migrations.

    Parameters
    ----------
    db_path:
        Path to the SQLite database.  Defaults to the app data directory.

    Returns
    -------
    Path
        The path to the initialized database.
    """
    if db_path is None:
        db_path = default_db_path()

    db_path.parent.mkdir(parents=True, exist_ok=True)

    with get_connection(db_path) as conn:
        # Ensure the version table exists.
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_version (
                version INTEGER PRIMARY KEY
            )
            """
        )
        row = conn.execute("SELECT version FROM schema_version ORDER BY version DESC LIMIT 1").fetchone()
        current_version = row["version"] if row else 0

        log.info("Database schema version: %s (path=%s)", current_version, db_path)

        # Apply pending migrations in order.
        for target_version in sorted(_MIGRATIONS.keys()):
            if target_version <= current_version:
                continue
            migration_fn = _MIGRATIONS[target_version]
            try:
                # Each migration runs inside an explicit transaction.
                conn.execute("BEGIN")
                migration_fn(conn)
                conn.execute("COMMIT")
                current_version = target_version
                log.info("Applied migration to schema version %s", target_version)
            except Exception:
                conn.execute("ROLLBACK")
                log.exception("Migration to version %s failed, rolled back", target_version)
                raise

    return db_path
