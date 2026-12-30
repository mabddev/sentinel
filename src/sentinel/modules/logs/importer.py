"""Log evidence importer for SENTINEL.

Orchestrates parsing a file through the parser registry, computes the file's
SHA-256 digest, and stores its details and events in SQLite in batches, so the
size of a file is not limited by memory.  Evidence files are never modified.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import ParserRegistry, sha256_file
from sentinel.models.evidence import EvidenceRecord
from sentinel.models.event import NormalizedEvent
from sentinel.modules.evidence import record
from sentinel.modules.logs.fast import read_rows, to_row

log = get_logger(__name__)

BATCH_SIZE = 2000
IMPORTING = "importing"


class LogImporter:
    """Imports log files into the SENTINEL database with full provenance."""

    def __init__(self, registry: ParserRegistry, db_path: Path):
        self._registry = registry
        self._db_path = db_path

    def import_file(
        self,
        file_path: Path,
        *,
        parser_name: Optional[str] = None,
        cancel=None,
    ) -> EvidenceRecord:
        """Import ``file_path`` into the database.

        Parameters
        ----------
        file_path:
            Path to the evidence file.  The file is read-only; SENTINEL never
            modifies it.
        parser_name:
            If provided, forces use of that parser (manual override).  If
            None, the format is auto-detected.
        cancel:
            Optional cancellation callable.

        Returns
        -------
        EvidenceRecord
            The persisted evidence record (with database-assigned id).
        """
        file_path = Path(file_path).resolve()
        if not file_path.is_file():
            raise FileNotFoundError(f"Evidence file not found: {file_path}")

        file_hash = sha256_file(file_path)
        file_size = file_path.stat().st_size
        import_time = datetime.now(timezone.utc).isoformat()

        parser = None
        if parser_name:
            parser = self._registry.get_parser(parser_name)
            if parser is None:
                raise ValueError(f"Unknown parser: {parser_name}")

        parser = parser or self._registry.detect(file_path)
        if parser is None:
            raise ValueError(f"SENTINEL cannot read this kind of file: {file_path.name}")

        result = parser.new_result()
        evidence = EvidenceRecord(
            file_path=str(file_path),
            file_hash=file_hash,
            file_size=file_size,
            import_time=import_time,
            parser_name=result.parser_name,
            parser_version=result.parser_version,
            record_count=0,
            status=IMPORTING,
            diagnostics=[],
        )
        with get_connection(self._db_path) as conn:
            evidence.id = insert_evidence(conn, evidence)
            try:
                for rows in read_rows(parser, file_path, result, cancel=cancel):
                    # Short transactions, so other parts of the app are not locked out.
                    for start in range(0, len(rows), BATCH_SIZE):
                        if cancel and cancel():
                            break
                        batch = rows[start:start + BATCH_SIZE]
                        conn.execute("BEGIN")
                        insert_rows(conn, evidence.id, batch, parser.name, parser.version)
                        conn.execute("COMMIT")
                        evidence.record_count += len(batch)
                if cancel and cancel():
                    raise ImportCancelled("Import cancelled; nothing was kept.")
                evidence.diagnostics = list(result.diagnostics)
                evidence.status = "partial" if result.diagnostics else "imported"
                conn.execute(
                    "UPDATE evidence SET record_count = ?, status = ?, diagnostics = ? WHERE id = ?",
                    (evidence.record_count, evidence.status, "\n".join(evidence.diagnostics), evidence.id),
                )
                record(conn, "File opened", f"{file_path} (SHA-256 {file_hash}, {evidence.record_count} events)")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                _forget(conn, evidence.id)
                raise
        log.info("Imported %s (%s records, parser=%s, hash=%s)",
                 file_path, evidence.record_count, evidence.parser_name, file_hash[:12])
        return evidence


class ImportCancelled(Exception):
    """The user stopped an import."""


def _forget(conn, evidence_id: int) -> None:
    conn.execute("DELETE FROM events WHERE evidence_id = ?", (evidence_id,))
    conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))


def discard_unfinished(db_path: Path) -> None:
    """Remove imports that were interrupted by a crash or shutdown."""
    with get_connection(db_path) as conn:
        for row in conn.execute("SELECT id FROM evidence WHERE status = ?", (IMPORTING,)).fetchall():
            _forget(conn, row["id"])


def insert_evidence(conn, evidence: EvidenceRecord) -> int:
    """Store a file's details and return its ID."""
    return conn.execute(
        """
        INSERT INTO evidence
            (file_path, file_hash, file_size, import_time, parser_name, parser_version, record_count, status, diagnostics)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            evidence.file_path, evidence.file_hash, evidence.file_size, evidence.import_time, evidence.parser_name,
            evidence.parser_version, evidence.record_count, evidence.status, "\n".join(evidence.diagnostics),
        ),
    ).lastrowid


def insert_events(conn, evidence_id: int, events: Iterable[NormalizedEvent]) -> None:
    """Store parsed events.  The caller manages the transaction."""
    for event in events:
        insert_rows(conn, evidence_id, [to_row(event)], event.parser_name, event.parser_version)


def insert_rows(conn, evidence_id: int, rows: list[tuple], name: str, version: str) -> None:
    """Store events in the form that the readers give.  The caller manages the transaction."""
    conn.execute("SAVEPOINT batch")
    try:
        _insert(conn, evidence_id, rows, name, version)
    except UnicodeEncodeError:  # half of a character pair, which JSON allows and the database does not
        conn.execute("ROLLBACK TO batch")
        clean = [tuple(v.encode("utf-8", "replace").decode("utf-8") if isinstance(v, str) else v for v in row) for row in rows]
        _insert(conn, evidence_id, clean, name, version)
    conn.execute("RELEASE batch")


def _insert(conn, evidence_id: int, rows: list[tuple], name: str, version: str) -> None:
    conn.executemany(
        """
        INSERT INTO events
            (evidence_id, timestamp, platform, source, event_type, event_id, severity, source_ip, destination_ip, username, hostname,
             message, raw_event, source_specific, record_offset, line_number, parser_name, parser_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ((evidence_id, *row[:15], *(("text", "1.0") if row[15] else (name, version))) for row in rows),
    )


def import_log_file(
    registry: ParserRegistry,
    db_path: Path,
    file_path: Path,
    *,
    parser_name: Optional[str] = None,
    cancel=None,
) -> EvidenceRecord:
    """Convenience function: import a single log file."""
    importer = LogImporter(registry, db_path)
    return importer.import_file(file_path, parser_name=parser_name, cancel=cancel)
