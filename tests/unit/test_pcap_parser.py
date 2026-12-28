"""Tests for the PCAP parser."""

import tempfile
from pathlib import Path

import pytest

from sentinel.modules.network.pcap_parser import PcapParser
from tests.fixtures import network


def test_parser_detect_pcap(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_SINGLE_PACKET)
    confidence = parser.detect(p, network.PCAP_SINGLE_PACKET[:4])
    assert confidence == 1.0


def test_parser_detect_extension_hint(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(b"\x00\x00\x00\x00")
    confidence = parser.detect(p, b"\x00\x00\x00\x00")
    assert confidence == 0.5  # extension hint only


def test_parser_detect_not_pcap(tmp_path):
    parser = PcapParser()
    p = tmp_path / "notes.txt"
    p.write_bytes(network.NOT_A_PCAP)
    confidence = parser.detect(p, network.NOT_A_PCAP)
    assert confidence == 0.0


def test_parser_parse_single_packet(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_SINGLE_PACKET)
    result = parser.parse(p)

    assert result.format_detected == "pcap"
    assert result.packet_count == 1
    assert result.packets[0].src_ip == "192.0.2.10"
    assert result.packets[0].dst_ip == "192.0.2.1"
    assert result.packets[0].protocol == "tcp"
    assert result.packets[0].src_port == 3000
    assert result.packets[0].dst_port == 53
    assert result.capture_start is not None
    assert result.capture_end is not None


def test_parser_parse_two_packets(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_TWO_PACKETS)
    result = parser.parse(p)

    assert result.packet_count == 2
    assert len(result.unique_ips) == 2
    assert "192.0.2.10" in result.unique_ips
    assert "192.0.2.1" in result.unique_ips
    # One DNS query should be extracted.
    assert len(result.dns_queries) >= 1
    assert result.dns_queries[0]["query_name"] == "example.com"


def test_parser_conversations(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_TWO_PACKETS)
    result = parser.parse(p)

    assert len(result.conversations) == 1
    conv = list(result.conversations.values())[0]
    assert conv["packet_count"] == 2
    assert conv["src_ip"] == "192.0.2.1"
    assert conv["dst_ip"] == "192.0.2.10"


def test_parser_truncated_does_not_crash(tmp_path):
    parser = PcapParser()
    p = tmp_path / "truncated.pcap"
    p.write_bytes(network.PCAP_TRUNCATED)
    result = parser.parse(p)
    # Should not raise; may have 0 packets and a diagnostic.
    assert result.format_detected == "pcap"
    assert result.packet_count == 0


def test_parser_not_a_pcap(tmp_path):
    parser = PcapParser()
    p = tmp_path / "notes.txt"
    p.write_bytes(network.NOT_A_PCAP)
    result = parser.parse(p)
    assert result.format_detected == "unknown"
    assert result.packet_count == 0


def test_parser_missing_file(tmp_path):
    parser = PcapParser()
    p = tmp_path / "does_not_exist.pcap"
    result = parser.parse(p)
    assert result.packet_count == 0
    assert len(result.diagnostics) >= 1


def test_parser_cancel(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_TWO_PACKETS)
    result = parser.parse(p, cancel=lambda: True)
    # Cancelled immediately; may have 0 or some packets.
    assert result.format_detected == "pcap"


def test_parser_unique_ips_and_domains(tmp_path):
    parser = PcapParser()
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_TWO_PACKETS)
    result = parser.parse(p)

    assert "192.0.2.10" in result.unique_ips
    assert "192.0.2.1" in result.unique_ips
    assert "example.com" in result.unique_domains


def test_scapy_unavailable_degrades_gracefully(tmp_path):
    """Parser must work when scapy is not installed."""
    parser = PcapParser()
    assert parser._scapy_available is False  # not installed in this env
    p = tmp_path / "capture.pcap"
    p.write_bytes(network.PCAP_SINGLE_PACKET)
    result = parser.parse(p)
    assert result.packet_count == 1

