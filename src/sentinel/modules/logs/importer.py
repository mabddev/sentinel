"""Log evidence importer for SENTINEL.

Orchestrates parsing a file through the parser registry, computes the file's
SHA-256 digest, and persists evidence metadata + normalized events to SQLite
inside a single transaction.  Original evidence files are never modified.

Per spec sections 6.3 (evidence provenance) and 7.4 (log analysis features).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from sentinel.core.database import get_connection
from sentinel.core.logging import get_logger
from sentinel.core.parser_registry import ParserRegistry, sha256_file
from sentinel.models.evidence import EvidenceRecord
from sentinel.models.event import NormalizedEvent

log = get_logger(__name__)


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

        result = self._registry.parse_file(file_path, parser=parser, cancel=cancel)

        evidence = EvidenceRecord(
            file_path=str(file_path),
            file_hash=file_hash,
            file_size=file_size,
            import_time=import_time,
            parser_name=result.parser_name,
            parser_version=result.parser_version,
            record_count=result.record_count,
            status="imported" if not result.diagnostics else "partial",
            diagnostics=list(result.diagnostics),
        )

        self._persist(evidence, result.events)
        log.info(
            "Imported %s (%s records, parser=%s, hash=%s)",
            file_path, result.record_count, result.parser_name, file_hash[:12],
        )
        return evidence

    def _persist(self, evidence: EvidenceRecord, events: list[NormalizedEvent]) -> None:
        """Persist evidence and events in a single transaction."""
        with get_connection(self._db_path) as conn:
            conn.execute("BEGIN")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO evidence
                        (file_path, file_hash, file_size, import_time,
                         parser_name, parser_version, record_count, status, diagnostics)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        evidence.file_path,
                        evidence.file_hash,
                        evidence.file_size,
                        evidence.import_time,
                        evidence.parser_name,
                        evidence.parser_version,
                        evidence.record_count,
                        evidence.status,
                        "\n".join(evidence.diagnostics),
                    ),
                )
                evidence_id = cur.lastrowid

                for event in events:
                    import json
                    conn.execute(
                        """
                        INSERT INTO events
                            (evidence_id, timestamp, platform, source, event_type,
                             event_id, severity, source_ip, destination_ip,
                             username, hostname, message, raw_event,
                             source_specific, parser_name, parser_version,
                             record_offset, line_number)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            evidence_id,
                            event.timestamp,
                            event.platform,
                            event.source,
                            event.event_type,
                            event.event_id,
                            event.severity,
                            event.source_ip,
                            event.destination_ip,
                            event.username,
                            event.hostname,
                            event.message,
                            json.dumps(event.raw_event, default=str),
                            json.dumps(event.source_specific, default=str),
                            event.parser_name,
                            event.parser_version,
                            event.record_offset,
                            event.line_number,
                        ),
                    )
                conn.execute("COMMIT")
                evidence.id = evidence_id
            except Exception:
                conn.execute("ROLLBACK")
                raise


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
