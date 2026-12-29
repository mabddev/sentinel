"""The web app's engine, and the .evtx reader that works without a compiled package."""

from __future__ import annotations

import importlib.util
import json
import struct
from pathlib import Path

import pytest

from sentinel.modules.logs.parsers import evtx_parser, evtx_reader

SITE = Path(__file__).resolve().parents[2] / "site"
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


class _Layout:
    """Writes the binary XML of a template, as Windows does."""

    def __init__(self, start: int):
        self.start, self.data = start, bytearray(b"\x0f\x01\x01\x00")

    def _name(self, name: str) -> None:
        self.data += struct.pack("<IIHH", self.start + len(self.data) + 4, 0, 0, len(name)) + name.encode("utf-16-le") + b"\0\0"

    def _text(self, text: str) -> None:
        self.data += b"\x05\x01" + struct.pack("<H", len(text)) + text.encode("utf-16-le")

    def element(self, name: str, *children, **attributes) -> None:
        self.data += bytes([0x41 if attributes else 0x01]) + struct.pack("<HI", 0xFFFF, 0)
        self._name(name)
        if attributes:
            self.data += struct.pack("<I", 0)
        for key, value in attributes.items():
            self.data += b"\x06"
            self._name(key)
            self._place(value)
        self.data += b"\x02"
        for child in children:
            child() if callable(child) else self._place(child)
        self.data += b"\x04"

    def _place(self, value) -> None:
        if isinstance(value, int):
            self.data += b"\x0e" + struct.pack("<HB", value, 0)
        else:
            self._text(value)


def _event_log(path: Path, users: list[str]) -> None:
    """Write a log with one block; the first event brings the template that the others use."""
    records, template = bytearray(), 512 + 24 + 4 + 10
    layout = _Layout(template + 24)
    x = layout.element
    x("Event", lambda: x("System", lambda: x("Provider", Name="Test"), lambda: x("EventID", 0), lambda: x("TimeCreated", SystemTime=1),
                         lambda: x("EventRecordID", 2), lambda: x("Channel", "Security")),
      lambda: x("EventData", lambda: x("Data", 3, Name="TargetUserName"), lambda: x("Data", 4, Name="Empty"), lambda: x("Data", 5)), xmlns=NS)
    layout.data += b"\x00"
    for number, user in enumerate(users, 1):
        values = [
            (0x06, struct.pack("<H", 4625)), (0x11, struct.pack("<Q", 132539328000000000)), (0x0A, struct.pack("<Q", number)),
            (0x01, user.encode("utf-16-le")), (0x00, b""), (0x81, "one\0two\0".encode("utf-16-le")),
        ]
        body = b"\x0f\x01\x01\x00\x0c\x01" + struct.pack("<II", 1, template)
        if number == 1:
            body += struct.pack("<I", 0) + bytes(16) + struct.pack("<I", len(layout.data)) + layout.data
        body += struct.pack("<I", len(values)) + b"".join(struct.pack("<HBB", len(v), k, 0) for k, v in values)
        body += b"".join(v for _k, v in values) + b"\x00"
        size = 28 + len(body)
        records += b"**\0\0" + struct.pack("<IQQ", size, number, 0) + body + struct.pack("<I", size)
    head = bytearray(512)
    head[:8] = b"ElfChnk\0"
    head[8:16] = struct.pack("<Q", 1)
    head[48:52] = struct.pack("<I", 512 + len(records))
    path.write_bytes(b"ElfFile\0".ljust(4096, b"\0") + (bytes(head) + bytes(records)).ljust(65536, b"\0"))


def test_own_reader_understands_event_logs(tmp_path, monkeypatch):
    log = tmp_path / "a.evtx"
    _event_log(log, ["alice", "<b & c>"])
    monkeypatch.setattr(evtx_parser, "PyEvtxParser", evtx_reader.PyEvtxParser)
    parser = evtx_parser.EvtxParser()
    result = parser.new_result()
    first, second = parser.iter_events(log, result)
    assert (first.event_id, first.source, first.timestamp[:10]) == ("4625", "Security", "2021-01-01") and not result.diagnostics
    assert first.source_specific["TargetUserName"] == "alice" and second.source_specific["TargetUserName"] == "<b & c>"
    assert not first.source_specific["Empty"] and first.source_specific["Data4"] == "two"  # lists become several elements


def test_own_reader_reports_damage(tmp_path):
    log = tmp_path / "a.evtx"
    _event_log(log, ["alice", "bob"])
    data = bytearray(log.read_bytes())
    data[4096 + 512 + 28] = 0x04  # nonsense in the first event
    log.write_bytes(data + data[4096:-10])  # and a block that is cut off
    records = list(evtx_reader.PyEvtxParser(str(log)).records())
    assert ["error" in r for r in records] == [True, False, True]
    log.write_bytes(b"something else")
    with pytest.raises(RuntimeError):
        evtx_reader.PyEvtxParser(str(log))


@pytest.fixture
def engine(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("engine", SITE / "app" / "engine.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "WORK", tmp_path)
    return module.Engine(lambda n: None)


def test_web_engine_tells_the_story_of_the_demo(engine):
    opened = engine.demo()
    assert [f["kind"] for f in opened] == ["log", "log", "capture"] and engine.demo()[0]["repeated"]
    view = json.loads(json.dumps(engine.overview()))  # the page gets plain data only
    assert len(view["findings"]) > 10 and view["findings"][0]["severity"] == "critical"
    assert view["stories"][0]["steps"] and view["captures"][0]["names"]
    assert engine.events(opened[0]["id"], "SUPPORT2 sudo", 0)["total"] == 1
    engine.set_status(view["findings"][0]["id"], "dismissed")
    assert "dismissed" in engine.report("csv") and "<html" in engine.report("html").lower() and json.loads(engine.report("json"))


def test_web_app_uses_nothing_from_other_sites():
    page = (SITE / "app" / "index.html").read_text(encoding="utf-8")
    assert "default-src 'self'" in page and "connect-src 'self'" in page
    for name in ("app/index.html", "app/app.js", "app/worker.js", "app/app.css", "style.css", "home.css"):
        assert "http" not in (SITE / name).read_text(encoding="utf-8").replace("http-equiv", ""), name
