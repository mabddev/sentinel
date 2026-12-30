"""Reads log files with the Rust module ``sentinel_reader``, and with the Python readers where that is not possible.

The Rust module gives the same events, many times faster.  It hands back every
line it is not sure about, and the Python reader decides what that line means.
Without the module, as in the web app, everything works the same, only slower.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import shutil
import xml.etree.ElementTree as ET
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from sentinel.core.parser_registry import BaseParser, ParseResult
from sentinel.models.event import NormalizedEvent
from sentinel.modules.logs.parsers import csv_parser, evtx_parser, open_bytes, open_log
from sentinel.modules.logs.parsers.journal import journal_event
from sentinel.modules.logs.parsers.json_parser import MAX_DOCUMENT_BYTES, _loads
from sentinel.modules.logs.parsers.login_records import record_layout
from sentinel.modules.logs.parsers.text_parser import TextParser

try:
    import sentinel_reader as rust
except ImportError:
    rust = None
if rust is not None and rust.API != 1:  # left over from another version
    rust = None

CHUNK = 2 << 20  # characters
SLOW_BATCH = 2000
Rows = list[tuple]
Cancel = Optional[Callable[[], bool]]


def available() -> bool:
    return rust is not None and not os.environ.get("SENTINEL_PYTHON_READER")


def to_row(event: NormalizedEvent) -> tuple:
    """Return an event as the values for the database."""
    e = event
    return (
        e.timestamp, e.platform, e.source, e.event_type, e.event_id, e.severity, e.source_ip, e.destination_ip, e.username, e.hostname, e.message,
        json.dumps(e.raw_event, default=str), json.dumps(e.source_specific, default=str), e.record_offset, e.line_number, e.parser_name == "text",
    )


def read_rows(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel = None) -> Iterator[Rows]:
    """Yield the events of a file in batches of rows for the database."""
    reader = _READERS.get(parser.name) if available() else None
    return reader(parser, path, result, cancel) if reader else _slow(parser, path, result, cancel)


def _slow(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel, after: int = 0) -> Iterator[Rows]:
    """Read with Python, from the line after ``after``."""
    events = (to_row(e) for e in parser.iter_events(path, result, cancel=cancel) if not after or (e.line_number or 0) > after)
    while rows := list(islice(events, SLOW_BATCH)):
        yield rows


def _settle(answers: list, result: ParseResult, read: Callable[[int, str], Optional[NormalizedEvent]]) -> Rows:
    """Let Python read what Rust left over, and keep the order."""
    rows: Rows = []
    for answer in answers:
        if isinstance(answer, str):
            result.note(answer)
        elif len(answer) == 2:
            event = read(*answer)
            if event is not None:
                rows.append(to_row(event))
        else:
            rows.append(answer)
    return rows


def _pieces(f) -> Iterator[str]:
    """Yield a text in large pieces that end with a line."""
    while text := f.read(CHUNK):
        yield text if text.endswith("\n") else text + f.readline()


def _lines(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel, kind: str = "", left: Any = None) -> Iterator[Rows]:
    plain, done = TextParser(), 0

    def read(number: int, line: str) -> Optional[NormalizedEvent]:
        event = parser.parse_line(line, path, number)
        return plain.parse_line(line, path, number) if event is None and not line.startswith("#") else event

    try:
        with open_log(path) as f:
            for text in _pieces(f):
                if cancel and cancel():
                    return
                yield _settle(rust.read_lines(kind or parser.name, text, done + 1), result, left or read)
                done += text.count("\n") + (not text.endswith("\n"))
    except (OSError, EOFError):  # cut off or damaged: Python gets the last lines out, and says what is wrong
        yield from _slow(parser, path, result, cancel, after=done)


def _columns(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    key, done, columns = str(path), 0, []

    def read(number: int, text: str) -> Optional[NormalizedEvent]:
        names, _, line = text.partition("\n")
        parser._columns[key] = names.split("\t")
        return parser.parse_line(line, path, number) or (None if line.startswith("#") else TextParser().parse_line(line, path, number))

    try:
        with open_log(path) as f:
            for text in _pieces(f):
                if cancel and cancel():
                    return
                if not done and not text.startswith("#"):  # the names come later
                    yield from _slow(parser, path, result, cancel)
                    return
                answers, columns = rust.read_columns(text, done + 1, columns, path.name.split(".")[0])
                yield _settle(answers, result, read)
                done += text.count("\n") + (not text.endswith("\n"))
    except (OSError, EOFError):
        yield from _slow(parser, path, result, cancel, after=done)


def _json(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    def read(number: int, line: str) -> Optional[NormalizedEvent]:
        try:
            value = json.loads(line)
        except ValueError as exc:
            result.note(f"Line {number}: invalid JSON ({exc})")
            return None
        if isinstance(value, dict):
            return parser._obj_to_event(value, path, line_number=number)
        result.note(f"Line {number}: JSON value is not an object, skipped")
        return None

    try:
        with open_log(path) as f:
            first = f.readline()
            while first and not first.strip():
                first = f.readline()
            f.seek(0)
            if first.lstrip().startswith("["):
                yield from _json_list(parser, f, path, result, cancel)
                return
    except (OSError, EOFError):
        first = ""
    if _loads(first) is None:  # one object over several lines, or something damaged
        yield from _slow(parser, path, result, cancel)
        return
    result.format_detected = "jsonl"
    yield from _lines(parser, path, result, cancel, left=read)


def _json_list(parser: BaseParser, f, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    decoder, number = json.JSONDecoder(), 0
    buffer = f.read(CHUNK).lstrip()[1:]
    while not (cancel and cancel()):
        answers, buffer = rust.read_items("json", buffer, number)
        number += len(answers)
        if answers:
            yield _settle(answers, result, lambda n, text: parser._obj_to_event(json.loads(text), path, record_offset=n))
        # What stopped it is the end, something odd, or an item that goes on in the next piece
        buffer = buffer.lstrip().removeprefix(",").lstrip()
        if buffer.startswith("]"):
            return
        try:
            if not buffer:
                raise ValueError("the array is not closed")
            value, end = decoder.raw_decode(buffer)
        except ValueError as exc:
            more = f.read(max(CHUNK, len(buffer))) if len(buffer) <= MAX_DOCUMENT_BYTES else ""
            if not more:
                result.note(f"Item {number + 1}: invalid JSON ({exc}); stopped reading")
                return
            buffer += more
            continue
        buffer = buffer[end:]
        number += 1
        if isinstance(value, dict):
            yield [to_row(parser._obj_to_event(value, path, record_offset=number))]
        else:
            result.note(f"Item {number}: not a JSON object, skipped")


def _table(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    try:
        with open_log(path, newline="") as f:
            dialect = csv_parser._dialect(f.read(8192))
            f.seek(0)
            names = next(csv.reader((line.replace("\0", "") for line in f), dialect=dialect), [])
            short = {name.strip() for name in names}
            usual = dialect.quoting == csv.QUOTE_MINIMAL and dialect.escapechar is None and len(dialect.quotechar or "") == 1
            if usual and names and len(short) == len(names):
                f.seek(0)
                table = rust.Table(dialect.delimiter, dialect.quotechar, bool(dialect.doublequote), bool(dialect.skipinitialspace), names)

                def read(number: int, text: str) -> NormalizedEvent:
                    values = json.loads(text)
                    row = {**dict.fromkeys(names), **dict(zip(names, values))}
                    if len(values) > len(names):
                        row[None] = values[len(names):]
                    return parser._row_to_event(row, path, line_number=number)

                more = True
                while more and not (cancel and cancel()):
                    text = f.read(CHUNK)
                    more = bool(text)
                    answers, too_long = table.feed(text, not more)
                    yield _settle(answers, result, read)
                    if too_long:
                        result.note(f"Cannot read {path}: field larger than field limit (131072)")
                        return
                return
    except (OSError, EOFError, csv.Error) as exc:
        result.note(f"Cannot read {path}: {exc}")
        return
    yield from _slow(parser, path, result, cancel)


def _windows_log(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    def read(_number: int, text: str) -> Optional[NormalizedEvent]:
        try:
            return evtx_parser.element_to_event(ET.fromstring(text), path, parser)
        except ET.ParseError as exc:
            result.note(f"Damaged record skipped: {exc}")
            return None

    try:
        log = rust.open_windows_log(path)
    except ValueError as exc:
        result.note(f"Cannot read {path}: {exc}")
        return
    for answers in log:
        if cancel and cancel():
            return
        yield _settle(answers, result, read)


_EVENTS_START = re.compile(r"\s*(?:<\?xml version=[\"']1\.0[\"'](?: encoding=[\"'](utf-(?:8|16))[\"'])?(?: standalone=[\"']yes[\"'])?\s*\?>\s*)?<Events>", re.IGNORECASE)


def _windows_xml(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    with path.open("rb") as raw:
        wide = raw.read(2) in (b"\xff\xfe", b"\xfe\xff")
    try:
        with open_log(path) as f:
            buffer = f.read(CHUNK)
            start = _EVENTS_START.match(buffer)
            if start is None or (start[1] or "utf-8").lower() != ("utf-16" if wide else "utf-8"):
                f.close()
                yield from _slow(parser, path, result, cancel)
                return
            buffer = buffer[start.end():]
            while not (cancel and cancel()):
                answers, buffer = rust.read_items("windows.eventxml", buffer, 0)
                yield _settle(answers, result, lambda _n, text: evtx_parser.element_to_event(ET.fromstring(text), path, parser))
                more = f.read(max(CHUNK, len(buffer)))
                if not more:
                    if not re.fullmatch(r"\s*</Events>\s*", buffer):
                        result.note(f"Invalid XML in {path}: the file ends early or is damaged")
                    return
                buffer += more
    except ET.ParseError as exc:
        result.note(f"Invalid XML in {path}: {exc}")
    except OSError as exc:
        result.note(f"Cannot read {path}: {exc}")


def _nmap(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    number = 0
    try:
        with open_log(path) as f:
            buffer = f.read(CHUNK)
            while not (cancel and cancel()):
                answers, buffer = rust.read_items("nmap", buffer, 0)
                rows = []
                for answer in answers:
                    found = [answer] if len(answer) > 2 else [to_row(e) for e in parser._open_ports(ET.fromstring(answer[1]), path)]
                    for row in found:
                        number += 1
                        rows.append((*row[:13], number, *row[14:]))
                yield rows
                more = f.read(max(CHUNK, len(buffer)))
                if not more:
                    if not buffer.rstrip().endswith("</nmaprun>"):
                        result.note(f"Invalid XML in {path}: the file ends early or is damaged")
                    return
                buffer += more
    except ET.ParseError as exc:
        result.note(f"Invalid XML in {path}: {exc}")
    except (OSError, EOFError) as exc:
        result.note(f"Cannot read {path}: {exc}")


def _journal(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    try:
        entries = rust.open_journal(path)
    except ValueError as exc:
        if shutil.which("journalctl"):
            yield from _slow(parser, path, result, cancel)
        else:
            result.note(f"Cannot read {path}: {exc}")
        return
    for answers in entries:
        if cancel and cancel():
            return
        yield _settle(answers, result, lambda _n, text: journal_event(json.loads(text), path, parser))


def _logins(parser: BaseParser, path: Path, result: ParseResult, cancel: Cancel) -> Iterator[Rows]:
    dotted = "1.2.3.4" in str(ipaddress.ip_address("::ffff:1.2.3.4"))  # differs between versions of Python
    number, failed = 0, "btmp" in path.name
    try:
        with open_bytes(path) as f:
            data = f.read(4096)
            layout = record_layout(data)
            if layout is None:
                result.note("The login records have an unknown layout.")
                return
            while data and not (cancel and cancel()):
                whole = len(data) // layout.size * layout.size
                rows = rust.read_logins(data[:whole], layout.size, failed, dotted, number)
                number += len(rows)
                yield rows
                rest, more = data[whole:], f.read(layout.size * 20_000)
                if rest and not more:
                    result.note("The last login record is cut off.")
                data = rest + more if more else b""
    except (OSError, EOFError) as exc:
        result.note(f"Cannot read {path}: {exc}")


_READERS = {
    "syslog": _lines, "text": _lines, "linux.audit": _lines, "fields": _columns, "json": _json, "csv": _table,
    "windows.evtx": _windows_log, "windows.eventxml": _windows_xml, "nmap": _nmap, "linux.logins": _logins, "linux.journal": _journal,
}
