"""Tests for correlation engine, investigation timeline, and report exporter."""

import json
import tempfile
from pathlib import Path

import pytest

from sentinel.modules.correlation.engine import (
    CorrelationEngine,
    CorrelatedCluster,
    CorrelationRule,
)
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.timeline import InvestigationTimeline
from sentinel.models.event import NormalizedEvent
from sentinel.models.finding import Finding


# ------------------------------------------------------------------ #
# CorrelationRule / CorrelatedCluster
# ------------------------------------------------------------------ #
def test_correlation_rule():
    rule = CorrelationRule(
        id="test-rule",
        name="Test Rule",
        description="A test rule",
        match_fields=["source_ip"],
        severity_boost="low",
    )
    assert rule.id == "test-rule"
    assert rule.match_fields == ["source_ip"]


def test_correlated_cluster():
    cluster = CorrelatedCluster(
        cluster_id="c1",
        title="Test cluster",
        description="A test",
        finding_ids=["f1", "f2"],
        severity="high",
        confidence="medium",
        rule_id="same-source-ip",
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-02T00:00:00Z",
    )
    assert cluster.cluster_id == "c1"
    assert cluster.severity == "high"


# ------------------------------------------------------------------ #
# CorrelationEngine
# ------------------------------------------------------------------ #
def test_correlate_same_source_ip():
    engine = CorrelationEngine()
    findings = [
        Finding(
            finding_id="f1",
            category="auth_fail",
            severity="warning",
            confidence="high",
            title="Failed login",
            explanation="Bad password",
            observed_data={"source_ip": "192.0.2.10"},
            source_ip="192.0.2.10",
        ),
        Finding(
            finding_id="f2",
            category="auth_fail",
            severity="warning",
            confidence="high",
            title="Failed login 2",
            explanation="Bad password 2",
            observed_data={"source_ip": "192.0.2.10"},
            source_ip="192.0.2.10",
        ),
        Finding(
            finding_id="f3",
            category="other",
            severity="info",
            confidence="low",
            title="Unrelated",
            explanation="No match",
            observed_data={"source_ip": "10.0.0.1"},
            source_ip="10.0.0.1",
        ),
    ]

    clusters = engine.correlate(findings)
    # Should find one cluster for the two findings with 192.0.2.10
    ip_clusters = [c for c in clusters if c.rule_id == "same-source-ip"]
    assert len(ip_clusters) >= 1
    cluster = ip_clusters[0]
    assert "f1" in cluster.finding_ids
    assert "f2" in cluster.finding_ids
    assert "f3" not in cluster.finding_ids


def test_correlate_no_findings():
    engine = CorrelationEngine()
    clusters = engine.correlate([])
    assert clusters == []


def test_correlate_single_finding():
    engine = CorrelationEngine()
    findings = [
        Finding(
            finding_id="f1",
            category="test",
            severity="info",
            confidence="low",
            title="Solo",
            explanation="Only one",
            observed_data={},
        )
    ]
    clusters = engine.correlate(findings)
    assert clusters == []  # Need 2+ to correlate


def test_correlate_deterministic():
    engine = CorrelationEngine()
    findings = [
        Finding(
            finding_id="f1",
            category="a",
            severity="warning",
            confidence="high",
            title="A",
            explanation="x",
            observed_data={"source_ip": "1.2.3.4"},
            source_ip="1.2.3.4",
        ),
        Finding(
            finding_id="f2",
            category="a",
            severity="warning",
            confidence="high",
            title="B",
            explanation="x",
            observed_data={"source_ip": "1.2.3.4"},
            source_ip="1.2.3.4",
        ),
    ]
    c1 = engine.correlate(findings)
    c2 = engine.correlate(findings)
    assert c1 == c2


def test_custom_rule():
    engine = CorrelationEngine()
    engine.add_rule(
        CorrelationRule(
            id="custom-rule",
            name="Custom",
            description="Custom test",
            match_fields=["username"],
            severity_boost="high",
        )
    )
    findings = [
        Finding(
            finding_id="f1",
            category="a",
            severity="info",
            confidence="low",
            title="A",
            explanation="x",
            observed_data={"username": "admin"},
            username="admin",
        ),
        Finding(
            finding_id="f2",
            category="a",
            severity="info",
            confidence="low",
            title="B",
            explanation="x",
            observed_data={"username": "admin"},
            username="admin",
        ),
    ]
    clusters = engine.correlate(findings)
    custom = [c for c in clusters if c.rule_id == "custom-rule"]
    assert len(custom) == 1


def test_severity_boost():
    engine = CorrelationEngine()
    findings = [
        Finding(
            finding_id="f1",
            category="a",
            severity="info",
            confidence="low",
            title="A",
            explanation="x",
            observed_data={"source_ip": "1.2.3.4"},
            source_ip="1.2.3.4",
        ),
        Finding(
            finding_id="f2",
            category="a",
            severity="info",
            confidence="low",
            title="B",
            explanation="x",
            observed_data={"source_ip": "1.2.3.4"},
            source_ip="1.2.3.4",
        ),
    ]
    clusters = engine.correlate(findings)
    ip_clusters = [c for c in clusters if c.rule_id == "same-source-ip"]
    assert ip_clusters[0].severity == "low"  # boosted from info


def test_severity_ranking_and_sorting():
    engine = CorrelationEngine()
    findings = [
        Finding(
            finding_id="f1",
            category="a",
            severity="low",
            confidence="low",
            title="Low",
            explanation="x",
            source_ip="10.0.0.1",
        ),
        Finding(
            finding_id="f2",
            category="a",
            severity="critical",
            confidence="high",
            title="Critical",
            explanation="x",
            source_ip="10.0.0.1",
        ),
        Finding(
            finding_id="f3",
            category="b",
            severity="info",
            confidence="low",
            title="Info 1",
            explanation="x",
            source_ip="10.0.0.2",
        ),
        Finding(
            finding_id="f4",
            category="b",
            severity="info",
            confidence="low",
            title="Info 2",
            explanation="x",
            source_ip="10.0.0.2",
        ),
    ]
    clusters = engine.correlate(findings)
    assert clusters[0].severity == "critical"
    assert clusters[-1].severity == "low"


# ------------------------------------------------------------------ #
# InvestigationTimeline
# ------------------------------------------------------------------ #
def test_timeline_add_event():
    timeline = InvestigationTimeline()
    event = NormalizedEvent(
        timestamp="2026-12-28T10:30:00Z",
        platform="linux",
        source="ssh",
        event_type="authentication",
        event_id="sshd",
        username="admin",
        message="Accepted publickey",
        parser_name="syslog",
    )
    timeline.add_event(event)
    entries = timeline.build()
    assert len(entries) == 1
    assert entries[0].type == "event"
    assert entries[0].timestamp == "2026-12-28T10:30:00Z"


def test_timeline_add_finding():
    timeline = InvestigationTimeline()
    finding = Finding(
        finding_id="f1",
        category="auth_fail",
        severity="warning",
        confidence="high",
        title="Failed login",
        explanation="Bad password",
    )
    timeline.add_finding(finding)
    entries = timeline.build()
    assert len(entries) == 1
    assert entries[0].type == "finding"
    assert entries[0].title == "Failed login"


def test_timeline_sort_descending():
    timeline = InvestigationTimeline()
    for ts in ["2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z", "2026-01-02T00:00:00Z"]:
        event = NormalizedEvent(
            timestamp=ts,
            event_type="test",
            message=f"event at {ts}",
            parser_name="test",
        )
        timeline.add_event(event)
    entries = timeline.build(sort_descending=True)
    assert entries[0].timestamp == "2026-01-03T00:00:00Z"
    assert entries[1].timestamp == "2026-01-02T00:00:00Z"
    assert entries[2].timestamp == "2026-01-01T00:00:00Z"


def test_timeline_filter_by_type():
    timeline = InvestigationTimeline()
    event = NormalizedEvent(timestamp="2026-01-01T00:00:00Z", parser_name="test")
    timeline.add_event(event)
    finding = Finding(
        finding_id="f1",
        category="a",
        severity="info",
        confidence="low",
        title="F",
        explanation="x",
    )
    timeline.add_finding(finding)
    events = timeline.filter_by_type("event")
    findings = timeline.filter_by_type("finding")
    assert len(events) == 1
    assert len(findings) == 1


# ------------------------------------------------------------------ #
# ReportExporter
# ------------------------------------------------------------------ #
def test_export_json(tmp_path):
    exporter = ReportExporter(output_dir=tmp_path)
    data = {"key": "value", "number": 42}
    path = exporter.export_json(data, "test-report")
    assert path.is_file()
    content = json.loads(path.read_text(encoding="utf-8"))
    assert content["report_name"] == "test-report"
    assert content["data"]["key"] == "value"
    assert "generated_at" in content


def test_export_html(tmp_path):
    exporter = ReportExporter(output_dir=tmp_path)
    data = {"key": "value", "note": "<script>alert(1)</script>"}
    path = exporter.export_html(data, "test-report")
    assert path.is_file()
    content = path.read_text(encoding="utf-8")
    assert "SENTINEL Report" in content
    assert "test-report" in content
    assert "<script>alert(1)</script>" not in content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in content


def test_export_pdf_falls_back_to_html(tmp_path):
    """PDF should fall back to HTML when wkhtmltopdf/reportlab unavailable."""
    exporter = ReportExporter(output_dir=tmp_path)
    data = {"key": "value"}
    path = exporter.export_pdf(data, "test-report")
    assert path.is_file()
    # Should be HTML fallback since neither PDF engine is installed.
    assert path.suffix == ".html"


def test_report_preserves_provenance():
    """Reports should include source references for findings."""
    exporter = ReportExporter(output_dir=Path(tempfile.mkdtemp()))
    data = {
        "findings": [
            {
                "finding_id": "f1",
                "title": "Test",
                "source_file": "/var/log/auth.log",
                "observed_data": {"ip": "1.2.3.4"},
                "interpretation": "This is an inference, not a fact",
            }
        ]
    }
    path = exporter.export_json(data, "provenance-test")
    content = json.loads(path.read_text(encoding="utf-8"))
    assert content["data"]["findings"][0]["source_file"] == "/var/log/auth.log"
    assert "interpretation" in content["data"]["findings"][0]

