"""Parser registry for SENTINEL log analysis.

Discovers and dispatches to log parsers based on file signature (magic bytes),
extension, metadata, and safe content inspection.  File extensions alone are
never trusted.

Unknown formats are reported as unsupported rather than silently misparsed.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Iterator, Optional

from sentinel.core.logging import get_logger
from sentinel.models.event import NormalizedEvent

log = get_logger(__name__)

MAX_DIAGNOSTICS = 200


class ParseResult:
    """Outcome of parsing a single file."""

    def __init__(
        self,
        events: Optional[list[NormalizedEvent]] = None,
        *,
        parser_name: str = "",
        parser_version: str = "",
        format_detected: str = "",
        diagnostics: Optional[list[str]] = None,
    ):
        self.events = events or []
        self.parser_name = parser_name
        self.parser_version = parser_version
        self.format_detected = format_detected
        self.diagnostics = diagnostics or []

    def note(self, message: str) -> None:
        """Record a problem, up to a limit: a damaged file can have millions."""
        if len(self.diagnostics) < MAX_DIAGNOSTICS:
            self.diagnostics.append(message)
        elif len(self.diagnostics) == MAX_DIAGNOSTICS:
            self.diagnostics.append("More problems were found and are not listed.")

    @property
    def record_count(self) -> int:
        return len(self.events)


class BaseParser:
    """Base class for all log parsers.

    Subclasses set class attributes and implement :meth:`detect` and
    :meth:`iter_events`.  Parsers must be independently testable and must never
    abort an entire import because of a single malformed record.
    """

    name: str = "base"
    version: str = "1.0"
    format_name: str = ""  # when it differs from ``name``
    supported_extensions: list[str] = []
    magic_bytes: list[bytes] = []  # file signatures for detection

    def detect(self, file_path: Path, peek: bytes) -> float:
        """Return a confidence score (0.0–1.0) that this parser handles ``file_path``.

        ``peek`` is the first few kilobytes of the file (safe content inspection).
        Return 0.0 if this parser clearly does not apply.
        """
        raise NotImplementedError

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        """Yield events one at a time, so a large file never has to fit in memory.

        Problems and the exact format are written to ``result``.  ``cancel`` is
        an optional callable returning True when reading should stop.
        """
        raise NotImplementedError

    def parse_line(self, line: str, file_path: Path, line_number: int) -> Optional[NormalizedEvent]:
        """Parse one line of a file that is still being written."""
        raise NotImplementedError

    def new_result(self) -> ParseResult:
        return ParseResult(
            parser_name=self.name, parser_version=self.version, format_detected=self.format_name or self.name
        )

    def parse(self, file_path: Path, cancel=None) -> ParseResult:
        """Parse a whole file into memory."""
        result = self.new_result()
        result.events = list(self.iter_events(file_path, result, cancel=cancel))
        return result


class LineParser(BaseParser):
    """Base for text logs with one event per line.

    Subclasses implement :meth:`detect` and :meth:`parse_line`.  A line that
    does not fit is kept as plain text, so nothing in the file is lost.
    """

    def iter_events(self, file_path: Path, result: ParseResult, cancel=None) -> Iterator[NormalizedEvent]:
        from sentinel.modules.logs.parsers import open_log
        from sentinel.modules.logs.parsers.text_parser import TextParser

        plain = TextParser()
        try:
            with open_log(file_path) as f:
                for number, line in enumerate(f, start=1):
                    if cancel and cancel():
                        return
                    event = self.parse_line(line, file_path, number)
                    if event is None and not line.startswith("#"):
                        event = plain.parse_line(line, file_path, number)
                    if event is not None:
                        yield event
        except (OSError, EOFError) as exc:
            result.note(f"Cannot read {file_path}: {exc}")


def share_of_lines(peek: bytes, pattern: re.Pattern) -> float:
    """Return how many of the first lines match ``pattern``, from 0 to 1."""
    lines = [line for line in peek.decode("utf-8", errors="replace").splitlines() if line.strip()][:20]
    return sum(bool(pattern.match(line.strip())) for line in lines) / len(lines) if lines else 0.0


class ParserRegistry:
    """Registry of log parsers with format detection."""

    def __init__(self):
        self._parsers: list[BaseParser] = []
        self._by_name: dict[str, BaseParser] = {}

    def register(self, parser: BaseParser) -> None:
        """Register a parser instance."""
        self._parsers.append(parser)
        self._by_name[parser.name] = parser
        log.debug("Registered parser %r (v%s)", parser.name, parser.version)

    def get_parser(self, name: str) -> Optional[BaseParser]:
        return self._by_name.get(name)

    def list_parsers(self) -> list[BaseParser]:
        return list(self._parsers)

    def detect(self, file_path: Path) -> Optional[BaseParser]:
        """Detect the best parser for ``file_path``.

        Detection order:
        1. File signature (magic bytes) from the file header.
        2. Safe content inspection (peek at the start of the file).
        3. File extension (never trusted alone; used as a tiebreaker).

        Returns the best-matching parser, or None if the format is unknown.
        """
        if not file_path.is_file():
            return None

        try:
            peek = _first_bytes(file_path)
        except (OSError, EOFError) as exc:
            log.warning("Cannot read %s for detection: %s", file_path, exc)
            return None

        best: Optional[tuple[BaseParser, float]] = None
        for parser in self._parsers:
            try:
                confidence = parser.detect(file_path, peek)
            except Exception:  # pragma: no cover - defensive
                log.exception("Parser %r detect() raised", parser.name)
                continue
            if confidence > 0.0 and (best is None or confidence > best[1]):
                best = (parser, confidence)

        if best is None:
            log.debug("No parser detected for %s", file_path)
            return None
        log.debug("Detected parser %r for %s (confidence=%.2f)", best[0].name, file_path, best[1])
        return best[0]

    def parse_file(self, file_path: Path, parser: Optional[BaseParser] = None, cancel=None) -> ParseResult:
        """Parse ``file_path`` using ``parser`` (or auto-detected)."""
        if parser is None:
            parser = self.detect(file_path)
        if parser is None:
            return ParseResult(
                parser_name="unknown",
                parser_version="0.0",
                format_detected="unsupported",
                diagnostics=[f"No parser available for {file_path}"],
            )
        return parser.parse(file_path, cancel=cancel)


def _first_bytes(file_path: Path) -> bytes:
    """Return the start of a file, unpacked and as UTF-8 where that applies."""
    from sentinel.modules.logs.parsers import open_bytes

    with open_bytes(file_path) as f:
        peek = f.read(4096)
    if peek.startswith((b"\xff\xfe", b"\xfe\xff")):
        return peek.decode("utf-16", "ignore").encode("utf-8")
    return peek.removeprefix(b"\xef\xbb\xbf")


def sha256_file(file_path: Path) -> str:
    """Return the SHA-256 hex digest of a file, streamed in chunks."""
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_json(peek: bytes) -> bool:
    """Quick heuristic: does ``peek`` look like a JSON document or JSONL?"""
    stripped = peek.lstrip()
    if not stripped:
        return False
    first = stripped[:1]
    if first in (b"{", b"["):
        try:
            json.loads(stripped[:2048])
            return True
        except (json.JSONDecodeError, ValueError):
            # Might be JSONL (one JSON object per line).
            for line in stripped.splitlines()[:5]:
                line = line.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                    return True
                except (json.JSONDecodeError, ValueError):
                    return False
    return False

