"""Reads Windows Event Log files without any compiled package.

Used where the faster ``evtx`` package is not available, such as in a web
browser.  Windows stores the layout of similar events once per 64 KB chunk as a
template, so each template is translated once and then only filled in.
"""

from __future__ import annotations

import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Union

_HEADER = 4096
_CHUNK = 65536
_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_NOT_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_u16 = struct.Struct("<H").unpack_from
_u32 = struct.Struct("<I").unpack_from
_u64 = struct.Struct("<Q").unpack_from

# A translated layout is a list of: text, a value number, or an attribute (its start, its own list).
Piece = object
Value = Union[str, list, None]


def _escape(text: str) -> str:
    text = _NOT_XML.sub("", text)
    if "&" in text or "<" in text or ">" in text or '"' in text:
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    return text


def _filetime(data: bytes) -> str:
    try:
        ticks = _u64(data)[0]  # of 100 nanoseconds
        return f"{_EPOCH + timedelta(microseconds=ticks // 10):%Y-%m-%dT%H:%M:%S.%f}{ticks % 10}Z"
    except OverflowError:
        return ""


def _systemtime(data: bytes) -> str:
    year, month, _weekday, day, hour, minute, second, ms = struct.unpack_from("<8H", data)
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{ms:03d}000Z"


def _guid(data: bytes) -> str:
    a, b, c = struct.unpack_from("<IHH", data)
    return f"{{{a:08x}-{b:04x}-{c:04x}-{data[8:10].hex()}-{data[10:16].hex()}}}"


def _sid(data: bytes) -> str:
    parts = struct.unpack_from(f"<{data[1]}I", data, 8)
    return "-".join(["S", str(data[0]), str(int.from_bytes(data[2:8], "big")), *map(str, parts)])


def _number(layout: str) -> Callable[[bytes], str]:
    unpack = struct.Struct(layout).unpack_from
    return lambda data: str(unpack(data)[0])


_FORMATS: dict[int, Callable[[bytes], str]] = {
    0x01: lambda d: _escape(d.decode("utf-16-le", "replace")),
    0x02: lambda d: _escape(d.decode("cp1252", "replace")),
    0x03: _number("<b"), 0x04: _number("<B"), 0x05: _number("<h"), 0x06: _number("<H"), 0x07: _number("<i"),
    0x08: _number("<I"), 0x09: _number("<q"), 0x0A: _number("<Q"), 0x0B: _number("<f"), 0x0C: _number("<d"),
    0x0D: lambda d: "true" if any(d) else "false",
    0x0E: lambda d: d.hex().upper(),
    0x0F: _guid,
    0x10: lambda d: f"0x{int.from_bytes(d, 'little'):x}",
    0x11: _filetime,
    0x12: _systemtime,
    0x13: _sid,
    0x14: lambda d: f"0x{int.from_bytes(d, 'little'):x}",
    0x15: lambda d: f"0x{int.from_bytes(d, 'little'):x}",
}
_SIZES = {0x03: 1, 0x04: 1, 0x05: 2, 0x06: 2, 0x07: 4, 0x08: 4, 0x09: 8, 0x0A: 8, 0x0B: 4, 0x0C: 8, 0x0D: 4, 0x0F: 16,
          0x11: 8, 0x12: 16, 0x14: 4, 0x15: 8}


class _Chunk:
    """One 64 KB block, with its own names and templates."""

    def __init__(self, data: bytes):
        self.data = data
        self._names: dict[int, str] = {}
        self._templates: dict[int, list[Piece]] = {}

    def records(self) -> Iterator[dict]:
        end, at = min(_u32(self.data, 48)[0], _CHUNK), 512
        while at + 28 <= end and self.data[at:at + 4] == b"**\0\0":
            size = _u32(self.data, at + 4)[0]
            if size < 28 or at + size > _CHUNK:
                raise RuntimeError(f"record at {at} has a wrong size")
            number = _u64(self.data, at + 8)[0]
            try:
                xml = self._fragment(at + 24, at + size - 4)
            except (IndexError, KeyError, ValueError, struct.error, RecursionError) as exc:
                yield {"event_record_id": number, "error": f"record {number}: {exc!r}"}
            else:
                yield {"event_record_id": number, "data": xml}
            at += size

    def _name(self, at: int) -> str:
        if at not in self._names:
            length = _u16(self.data, at + 6)[0]
            self._names[at] = self.data[at + 8:at + 8 + length * 2].decode("utf-16-le", "replace")
        return self._names[at]

    def _name_at(self, at: int) -> tuple[str, int]:
        """Read a reference to a name; return it and where reading goes on."""
        where = _u32(self.data, at)[0]
        name = self._name(where)
        return name, at + 4 + (10 + _u16(self.data, where + 6)[0] * 2 if where == at + 4 else 0)

    def _text(self, at: int) -> tuple[str, int]:
        end = at + 2 + _u16(self.data, at)[0] * 2
        return self.data[at + 2:end].decode("utf-16-le", "replace"), end

    def _fragment(self, at: int, end: int) -> str:
        pieces, _ = self._translate(at, end)
        return _fill(pieces, [])

    def _translate(self, at: int, end: int) -> tuple[list[Piece], int]:
        """Turn binary XML into text and places for values."""
        data, out = self.data, []
        target, attribute, opened = out, False, []

        def close_attribute() -> None:
            nonlocal target, attribute
            if attribute:
                target, attribute = out, False

        while at < end:
            token = data[at] & 0x0F
            if token == 0x00:
                at += 1
                break
            if token == 0x01:  # <name
                name, after = self._name_at(at + 7)
                at = after + (4 if data[at] & 0x40 else 0)
                opened.append(name)
                out.append(f"<{name}")
            elif token == 0x02:  # >
                close_attribute()
                out.append(">")
                at += 1
            elif token == 0x03:  # />
                close_attribute()
                out.append("/>")
                opened.pop()
                at += 1
            elif token == 0x04:  # </name>
                out.append(f"</{opened.pop()}>")
                at += 1
            elif token == 0x05:
                if data[at + 1] != 0x01:
                    raise ValueError(f"unexpected text type {data[at + 1]}")
                text, at = self._text(at + 2)
                target.append(_escape(text))
            elif token == 0x06:
                close_attribute()
                name, at = self._name_at(at + 1)
                target, attribute = [], True
                out.append((f' {name}="', target))
            elif token == 0x07:
                text, at = self._text(at + 1)
                target.append(_escape(text))
            elif token == 0x08:
                target.append(f"&#{_u16(data, at + 1)[0]};")
                at += 3
            elif token == 0x09:
                name, at = self._name_at(at + 1)
                target.append(f"&{name};")
            elif token == 0x0A:  # processing instructions carry nothing of interest
                _, at = self._name_at(at + 1)
            elif token == 0x0B:
                _, at = self._text(at + 1)
            elif token == 0x0C:
                text, at = self._instance(at)
                target.append(text)
            elif token in (0x0D, 0x0E):
                target.append(_u16(data, at + 1)[0])
                at += 4
            else:  # 0x0F, start of a fragment
                at += 4
        return _join(out), at

    def _instance(self, at: int) -> tuple[str, int]:
        """Fill in a template with the values that follow it."""
        data = self.data
        where = _u32(data, at + 6)[0]
        at += 10
        if where not in self._templates:
            size = _u32(data, where + 20)[0]
            self._templates[where] = self._translate(where + 24, where + 24 + size)[0]
        if where == at:
            at += 24 + _u32(data, where + 20)[0]
        count = _u32(data, at)[0]
        at += 4
        position = at + count * 4
        values: list[Value] = []
        for n in range(count):
            size, kind = _u16(data, at + n * 4)[0], data[at + n * 4 + 2]
            values.append(self._value(kind, position, size) if size else None)
            position += size
        return _fill(self._templates[where], values), position

    def _value(self, kind: int, at: int, size: int) -> Value:
        if kind == 0x00:
            return None
        if kind == 0x21:
            return self._fragment(at, at + size)
        raw = self.data[at:at + size]
        if kind & 0x80:
            kind &= 0x7F
            if kind in (0x01, 0x02):
                text = raw.decode("utf-16-le" if kind == 0x01 else "cp1252", "replace")
                return [_escape(part) for part in text.removesuffix("\0").split("\0")]
            step = _SIZES.get(kind, size)
            return [_FORMATS[kind](raw[i:i + step]) for i in range(0, size, step)]
        return _FORMATS[kind](raw) if kind in _FORMATS else raw.hex().upper()


def _join(pieces: list[Piece]) -> list[Piece]:
    """Merge neighbouring text, so that filling in a template is quick."""
    out: list[Piece] = []
    for piece in pieces:
        if isinstance(piece, tuple):
            inner = _join(piece[1])
            piece = f'{piece[0]}{"".join(inner)}"' if all(isinstance(p, str) for p in inner) else (piece[0], inner)
        if isinstance(piece, str) and out and isinstance(out[-1], str):
            out[-1] += piece
        else:
            out.append(piece)
    return out


def _repeat(before: str, items: list[str]) -> str:
    """Write a list of values as one element each, as Windows does."""
    opening = before[before.rfind("<"):] if before.endswith(">") else ""
    name = re.match(r"<([^\s>/]+)", opening)
    return (f"</{name[1]}>{opening}" if name else ",").join(items)


def _fill(pieces: list[Piece], values: list[Value]) -> str:
    out = []
    for piece in pieces:
        if isinstance(piece, str):
            out.append(piece)
        elif isinstance(piece, int):
            if piece < len(values) and values[piece] is not None:
                value = values[piece]
                out.append(_repeat(out[-1] if out else "", value) if isinstance(value, list) else value)
        elif text := _fill(piece[1], values):  # an attribute without a value is left out
            out.append(f'{piece[0]}{text}"')
    return "".join(out)


class PyEvtxParser:
    """Offers what SENTINEL uses of the ``evtx`` package's class of the same name."""

    def __init__(self, path: str):
        self._path = Path(path)
        with self._path.open("rb") as f:
            if f.read(8) != b"ElfFile\0":
                raise RuntimeError("not a Windows event log")

    def records(self) -> Iterator[dict]:
        """Yield the XML of each event, oldest first; damaged ones have an ``error`` instead."""
        with self._path.open("rb") as f:
            chunks, at = [], _HEADER
            while True:  # Windows overwrites the oldest block, so blocks can be out of order
                f.seek(at)
                head = f.read(16)
                if len(head) < 16:
                    break
                if head[:8] == b"ElfChnk\0":
                    chunks.append((_u64(head, 8)[0], at))
                at += _CHUNK
            if not chunks:
                yield {"error": "the file is cut off before the first event"}
            for _first, at in sorted(chunks):
                f.seek(at)
                data = f.read(_CHUNK)
                if len(data) < _CHUNK:
                    yield {"error": "the file ends in the middle of a block"}
                    continue
                try:
                    yield from _Chunk(data).records()
                except RuntimeError as exc:
                    yield {"error": str(exc)}
