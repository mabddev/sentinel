"""Default parser registry preset for SENTINEL.

Builds a :class:`~sentinel.core.parser_registry.ParserRegistry` with all
built-in parsers registered.  Optional parsers (e.g. EVTX) degrade
gracefully when their dependencies are unavailable.
"""

from __future__ import annotations

from sentinel.core.parser_registry import ParserRegistry
from sentinel.modules.logs.parsers.csv_parser import CsvParser
from sentinel.modules.logs.parsers.evtx_parser import EvtxParser, WindowsXmlParser
from sentinel.modules.logs.parsers.json_parser import JsonParser
from sentinel.modules.logs.parsers.syslog_parser import SyslogParser
from sentinel.modules.logs.parsers.text_parser import TextParser


def build_default_registry() -> ParserRegistry:
    """Return a parser registry with all built-in parsers registered."""
    registry = ParserRegistry()
    registry.register(JsonParser())
    registry.register(CsvParser())
    registry.register(SyslogParser())
    registry.register(TextParser())
    registry.register(EvtxParser())
    registry.register(WindowsXmlParser())
    return registry
