"""Log parser modules package for SENTINEL.

Contains the parser registry, base parser, and individual format parsers.
Parsers are independently testable and degrade gracefully when optional
dependencies are unavailable.
"""

from sentinel.core.parser_registry import (
    BaseParser,
    ParseResult,
    ParserRegistry,
    detect_json,
    sha256_file,
)

__all__ = [
    "BaseParser",
    "ParseResult",
    "ParserRegistry",
    "detect_json",
    "sha256_file",
]
