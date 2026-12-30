"""Collects stored findings, and what a report says about them."""

from __future__ import annotations

import json
from typing import Any, Optional

from sentinel.models.finding import Finding
from sentinel.modules.correlation.engine import CorrelationEngine
from sentinel.modules.correlation.story import Story, build_stories
from sentinel.modules.detection.response import advice_for


def load_findings(conn, limit: int = 1000) -> list[Finding]:
    """Read the newest findings."""
    found = []
    for r in conn.execute("SELECT * FROM findings ORDER BY created_at DESC LIMIT ?", (limit,)):
        try:
            observed = json.loads(r["observed_data"] or "{}")
        except ValueError:
            observed = {}
        found.append(
            Finding(
                finding_id=r["finding_id"], category=r["category"] or "", severity=r["severity"] or "info",
                confidence=r["confidence"] or "low", title=r["title"] or "", explanation=r["explanation"] or "",
                observed_data=observed, interpretation=r["interpretation"], source_file=r["source_file"],
                record_reference=r["record_reference"], detection_rule=r["detection_rule"], rule_version=r["rule_version"],
                timestamp=r["timestamp"], status=r["status"] or "new", note=r["note"] or "", source_ip=observed.get("source_ip"),
                username=observed.get("username"), hostname=observed.get("hostname"),
            )
        )
    return found


def story_data(story: Story) -> dict[str, Any]:
    """Describe an attack story without its Python objects."""
    return {
        "title": story.title, "summary": story.summary, "severity": story.severity,
        "steps": [
            {"time": f"{s.time:%Y-%m-%d %H:%M:%S}", "stage": s.label, "severity": s.finding.severity, "title": s.finding.title,
             "explanation": s.finding.explanation, "finding_id": s.finding.finding_id}
            for s in story.steps
        ],
    }


def report_data(findings: list[Finding], evidence: Optional[list[dict]] = None, activity: Optional[list[dict]] = None) -> dict[str, Any]:
    """Return everything a report shows."""
    return {
        "findings": [{**f.to_dict(), "advice": advice_for(f.to_dict())} for f in findings],
        "correlations": [
            {"cluster_id": c.cluster_id, "title": c.title, "rule_id": c.rule_id, "severity": c.severity, "finding_ids": c.finding_ids}
            for c in CorrelationEngine().correlate(findings)
        ],
        "stories": [story_data(s) for s in build_stories(findings)],
        "evidence": evidence or [],
        "activity": activity or [],
    }
