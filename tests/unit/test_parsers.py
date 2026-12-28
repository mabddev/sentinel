"""Tests for the parser registry and built-in parsers."""

import tempfile
from pathlib import Path

import pytest

from sentinel.core.parser_registry import ParserRegistry, sha256_file
from sentinel.modules.logs.parsers.csv_parser import CsvParser
from sentinel.modules.logs.parsers.evtx_parser import EvtxParser, WindowsXmlParser
from sentinel.modules.logs.parsers.json_parser import JsonParser
from sentinel.modules.logs.parsers.syslog_parser import SyslogParser
from sentinel.modules.logs.parsers.text_parser import TextParser
from tests.fixtures import samples


def test_registry_register_and_list():
    registry = ParserRegistry()
    registry.register(JsonParser())
    assert len(registry.list_parsers()) == 1
    assert registry.get_parser("json") is not None
    assert registry.get_parser("nonexistent") is None


def test_json_parser_detect_and_parse(tmp_path):
    parser = JsonParser()
    p = tmp_path / "auth.jsonl"
    p.write_text(samples.JSONL_SAMPLE)
    result = parser.parse(p)
    assert result.format_detected in ("json", "jsonl")
    assert result.record_count == 3
    assert result.events[0].username == "admin"
    assert result.events[0].source_ip == "192.0.2.10"
    assert result.events[0].platform == "linux"
    assert result.events[0].parser_name == "json"


def test_json_parser_array(tmp_path):
    parser = JsonParser()
    p = tmp_path / "events.json"
    p.write_text(samples.JSON_ARRAY_SAMPLE)
    result = parser.parse(p)
    assert result.record_count == 2
    assert result.events[0].platform == "windows"
    assert result.events[0].event_id == "4625"


def test_csv_parser(tmp_path):
    parser = CsvParser()
    p = tmp_path / "events.csv"
    p.write_text(samples.CSV_SAMPLE)
    result = parser.parse(p)
    assert result.record_count == 2
    assert result.events[0].username == "admin"
    assert result.events[1].severity == "warning"


def test_syslog_rfc3164(tmp_path):
    parser = SyslogParser()
    p = tmp_path / "auth.log"
    p.write_text(samples.SYSLOG_RFC3164)
    result = parser.parse(p)
    assert result.record_count == 2
    assert result.events[0].source == "sshd"
    assert result.events[0].hostname == "server01"
    assert result.events[0].message.startswith("Accepted publickey")


def test_syslog_rfc5424(tmp_path):
    parser = SyslogParser()
    p = tmp_path / "syslog"
    p.write_text(samples.SYSLOG_RFC5424)
    result = parser.parse(p)
    assert result.record_count == 2
    assert result.events[0].source == "sshd"


def test_text_parser(tmp_path):
    parser = TextParser()
    p = tmp_path / "app.log"
    p.write_text(samples.TEXT_SAMPLE)
    result = parser.parse(p)
    assert result.record_count == 3
    # IPs extracted heuristically.
    assert "192.0.2.10" in (result.events[0].source_ip or "")


def test_registry_auto_detect_json(tmp_path):
    registry = ParserRegistry()
    registry.register(JsonParser())
    registry.register(TextParser())
    p = tmp_path / "data.jsonl"
    p.write_text(samples.JSONL_SAMPLE)
    parser = registry.detect(p)
    assert parser is not None
    assert parser.name == "json"


def test_registry_unknown_format(tmp_path):
    registry = ParserRegistry()
    registry.register(JsonParser())
    p = tmp_path / "mystery.bin"
    p.write_bytes(b"\x00\x01\x02\x03")
    parser = registry.detect(p)
    assert parser is None


def test_registry_parse_unknown(tmp_path):
    registry = ParserRegistry()
    p = tmp_path / "mystery.bin"
    p.write_bytes(b"\x00\x01\x02\x03")
    result = registry.parse_file(p)
    assert result.record_count == 0
    assert result.format_detected == "unsupported"


def test_malformed_json_does_not_crash(tmp_path):
    parser = JsonParser()
    p = tmp_path / "bad.json"
    p.write_text(samples.MALFORMED_JSON)
    result = parser.parse(p)
    # Should not raise; at least the valid first line parsed.
    assert result.record_count >= 1


def test_sha256_file_deterministic(tmp_path):
    p = tmp_path / "data.bin"
    p.write_bytes(b"hello world" * 100)
    h1 = sha256_file(p)
    h2 = sha256_file(p)
    assert h1 == h2
    assert len(h1) == 64


def test_evtx_parser_missing_dependency(tmp_path):
    """EVTX parser must degrade gracefully when python-evtx is unavailable."""
    parser = EvtxParser()
    # Even if python-evtx isn't installed, detect/parse must not crash.
    p = tmp_path / "test.evtx"
    p.write_bytes(b"ElfFile" + b"\x00" * 100)
    result = parser.parse(p)
    # If dependency missing, result should have a diagnostic and 0 events.
    if not parser._evtx_available:
        assert result.record_count == 0
        assert len(result.diagnostics) >= 1


def test_windows_xml_detect(tmp_path):
    parser = WindowsXmlParser()
    p = tmp_path / "event.xml"
    p.write_bytes(b"<Events><Event><System/></Event></Events>")
    result = parser.detect(p, b"<Events><Event><System/></Event></Events>")
    assert result > 0.0

