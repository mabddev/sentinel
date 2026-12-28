"""Tests for normalized event and finding models."""

import pytest

from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding
from sentinel.models.evidence import EvidenceRecord


def test_normalized_event_defaults():
    e = NormalizedEvent()
    assert e.timestamp is None
    assert e.platform is None
    assert e.raw_event == {}
    assert e.source_specific == {}


def test_normalized_event_to_dict():
    e = NormalizedEvent(
        timestamp="2026-12-28T10:30:00Z",
        platform="linux",
        source="ssh",
        username="admin",
        message="Accepted publickey",
    )
    d = e.to_dict()
    assert d["timestamp"] == "2026-12-28T10:30:00Z"
    assert d["platform"] == "linux"
    assert d["raw_event"] == {}
    assert "source_specific" in d


def test_finding_to_dict():
    f = Finding(
        finding_id="abc123",
        category="authentication_failure",
        severity="warning",
        confidence="high",
        title="Repeated SSH failures",
        explanation="Multiple failed logins observed",
        observed_data={"source_ip": "198.51.100.5"},
        status="new",
    )
    d = f.to_dict()
    assert d["finding_id"] == "abc123"
    assert d["severity"] == "warning"
    assert d["confidence"] == "high"
    assert d["status"] == "new"
    assert d["observed_data"]["source_ip"] == "198.51.100.5"


def test_evidence_record_defaults():
    e = EvidenceRecord(file_path="/var/log/auth.log", file_hash="abc")
    assert e.file_path == "/var/log/auth.log"
    assert e.file_hash == "abc"
    assert e.record_count == 0
    assert e.status == "imported"
    assert e.diagnostics == []
