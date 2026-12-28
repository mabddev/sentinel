"""Tests for IP / domain extraction utilities."""

import pytest

from sentinel.modules.network.extraction import (
    normalize_ip,
    is_private_ip,
    extract_ips,
    extract_domains,
)


def test_normalize_ip_valid():
    assert normalize_ip("192.0.2.10") == "192.0.2.10"
    assert normalize_ip("  198.51.100.5  ") == "198.51.100.5"


def test_normalize_ip_invalid():
    assert normalize_ip("999.999.999.999") is None
    assert normalize_ip("not-an-ip") is None
    assert normalize_ip("") is None
    assert normalize_ip(None) is None


def test_is_private_ip():
    assert is_private_ip("192.168.1.1") is True
    assert is_private_ip("10.0.0.1") is True
    assert is_private_ip("172.16.0.1") is True
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("invalid") is False
    assert is_private_ip(None) is False


def test_extract_ips():
    ips = extract_ips(
        "Connection from 192.0.2.10 to 198.51.100.5 and 999.999.999.999 failed"
    )
    assert "192.0.2.10" in ips
    assert "198.51.100.5" in ips
    assert "999.999.999.999" not in ips  # invalid, excluded


def test_extract_ips_dedup():
    ips = extract_ips("192.0.2.10 192.0.2.10 192.0.2.10")
    assert ips == ["192.0.2.10"]


def test_extract_ips_empty():
    assert extract_ips("") == []
    assert extract_ips(None) == []
    assert extract_ips("no ips here at all") == []


def test_extract_domains():
    domains = extract_domains(
        "Visit example.com and sub.example.org for more info"
    )
    assert "example.com" in domains
    assert "sub.example.org" in domains


def test_extract_domains_dedup_case():
    domains = extract_domains("Example.COM example.com Example.Com")
    assert domains == ["example.com"]


def test_extract_domains_empty():
    assert extract_domains("") == []
    assert extract_domains(None) == []
