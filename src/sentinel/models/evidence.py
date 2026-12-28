"""Evidence provenance data contract.

Every imported evidence file is recorded with its original path, cryptographic
digest, import time, parser version, and diagnostics.  Original evidence files
are never modified by SENTINEL.

See project specification section 6.3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class EvidenceRecord:
    """Metadata about an imported evidence file."""

    id: Optional[int] = None
    file_path: str = ""
    file_hash: str = ""  # SHA-256 of the original file
    file_size: Optional[int] = None
    import_time: str = ""  # ISO 8601
    parser_name: Optional[str] = None
    parser_version: Optional[str] = None
    record_count: int = 0
    status: str = "imported"  # imported | partial | failed
    diagnostics: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "file_path": self.file_path,
            "file_hash": self.file_hash,
            "file_size": self.file_size,
            "import_time": self.import_time,
            "parser_name": self.parser_name,
            "parser_version": self.parser_version,
            "record_count": self.record_count,
            "status": self.status,
            "diagnostics": self.diagnostics,
        }
