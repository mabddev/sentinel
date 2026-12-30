"""Default parser registry preset for SENTINEL.

Builds a :class:`~sentinel.core.parser_registry.ParserRegistry` with all
built-in parsers registered.  Optional parsers (e.g. EVTX) degrade
gracefully when their dependencies are unavailable.
"""

from __future__ import annotations

from sentinel.core.parser_registry import ParserRegistry
from sentinel.modules.logs.parsers.audit_parser import AuditParser
from sentinel.modules.logs.parsers.csv_parser import CsvParser
from sentinel.modules.logs.parsers.evtx_parser import EvtxParser, WindowsXmlParser
from sentinel.modules.logs.parsers.fields_parser import FieldsParser
from sentinel.modules.logs.parsers.journal import JournalFileParser
from sentinel.modules.logs.parsers.json_parser import JsonParser
from sentinel.modules.logs.parsers.login_records import LoginRecordParser
from sentinel.modules.logs.parsers.nmap_parser import NmapParser
from sentinel.modules.logs.parsers.snapshot_parser import SnapshotParser
from sentinel.modules.logs.parsers.syslog_parser import SyslogParser
from sentinel.modules.logs.parsers.text_parser import TextParser


def build_default_registry() -> ParserRegistry:
    """Return a parser registry with all built-in parsers registered."""
    registry = ParserRegistry()
    registry.register(SnapshotParser())
    registry.register(JsonParser())
    registry.register(CsvParser())
    registry.register(SyslogParser())
    registry.register(TextParser())
    registry.register(EvtxParser())
    registry.register(WindowsXmlParser())
    registry.register(NmapParser())
    registry.register(AuditParser())
    registry.register(LoginRecordParser())
    registry.register(JournalFileParser())
    registry.register(FieldsParser())
    return registry
