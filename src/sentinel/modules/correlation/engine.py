"""Correlation engine for SENTINEL.

Connects findings across analysis modules (logs, network, hashes,
intelligence) to build a unified investigation view.  Correlations are
transparent and rule-based — never AI-generated hypotheses presented as
confirmed incidents.

Per project specification section 6.2 (Findings) and section 20
(Milestone 6).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from sentinel.core.logging import get_logger
from sentinel.models.finding import Finding

log = get_logger(__name__)


@dataclass
class CorrelationRule:
    """A transparent correlation rule."""

    id: str
    name: str
    description: str
    match_fields: list[str]  # e.g. ["source_ip", "username", "hostname"]
    severity_boost: str  # "none" | "low" | "medium" | "high"


@dataclass
class CorrelatedCluster:
    """A cluster of related findings."""

    cluster_id: str
    title: str
    description: str
    finding_ids: list[str]
    severity: str
    confidence: str
    rule_id: str
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None


class CorrelationEngine:
    """Correlates findings across modules using transparent rules."""

    def __init__(self):
        self._rules: list[CorrelationRule] = []
        self._register_default_rules()

    def _register_default_rules(self) -> None:
        self._rules.append(
            CorrelationRule(
                id="same-source-ip",
                name="Same Source IP",
                description="Group findings sharing the same source IP address",
                match_fields=["source_ip"],
                severity_boost="low",
            )
        )
        self._rules.append(
            CorrelationRule(
                id="same-username",
                name="Same Username",
                description="Group findings sharing the same username",
                match_fields=["username"],
                severity_boost="low",
            )
        )
        self._rules.append(
            CorrelationRule(
                id="same-hostname",
                name="Same Hostname",
                description="Group findings sharing the same hostname",
                match_fields=["hostname"],
                severity_boost="low",
            )
        )
        self._rules.append(
            CorrelationRule(
                id="ip-plus-username",
                name="IP + Username",
                description="Group findings sharing both source IP and username",
                match_fields=["source_ip", "username"],
                severity_boost="medium",
            )
        )

    def add_rule(self, rule: CorrelationRule) -> None:
        self._rules.append(rule)

    def correlate(self, findings: list[Finding]) -> list[CorrelatedCluster]:
        clusters: list[CorrelatedCluster] = []

        for rule in self._rules:
            groups: defaultdict[tuple, list[Finding]] = defaultdict(list)
            for finding in findings:
                key = tuple(
                    str(getattr(finding, f, "")) for f in rule.match_fields
                )
                if all(not v for v in key):
                    continue
                groups[key].append(finding)

            for key, group_findings in groups.items():
                if len(group_findings) < 2:
                    continue

                cluster_id = self._cluster_id(rule.id, key)
                finding_ids = sorted(f.finding_id for f in group_findings)

                timestamps = [f.timestamp for f in group_findings if f.timestamp]
                first_seen = min(timestamps) if timestamps else None
                last_seen = max(timestamps) if timestamps else None

                severity = self._boost_severity(
                    max(
                        (f.severity for f in group_findings if f.severity),
                        key=self._severity_rank,
                        default="info",
                    ),
                    rule.severity_boost,
                )

                title = f"{rule.name}: {', '.join(str(v) for v in key if v)}"
                description = (
                    f"{len(group_findings)} findings correlated via {rule.name} "
                    f"rule on fields: {', '.join(rule.match_fields)}"
                )

                clusters.append(
                    CorrelatedCluster(
                        cluster_id=cluster_id,
                        title=title,
                        description=description,
                        finding_ids=finding_ids,
                        severity=severity,
                        confidence="medium",
                        rule_id=rule.id,
                        first_seen=first_seen,
                        last_seen=last_seen,
                    )
                )

        clusters.sort(key=lambda c: (-self._severity_rank(c.severity), c.first_seen or ""))
        return clusters

    @staticmethod
    def _severity_rank(severity: str) -> int:
        ranks = {
            "info": 0,
            "low": 1,
            "warning": 2,
            "medium": 2,
            "error": 3,
            "high": 3,
            "critical": 4,
        }
        return ranks.get((severity or "").lower(), 0)

    @staticmethod
    def _cluster_id(rule_id: str, key: tuple) -> str:
        import hashlib

        key_str = "|".join(str(v) for v in key)
        digest = hashlib.sha256(f"{rule_id}:{key_str}".encode()).hexdigest()[:12]
        return f"cluster-{rule_id}-{digest}"

    @staticmethod
    def _boost_severity(current: str, boost: str) -> str:
        order = ["info", "low", "medium", "high", "critical"]
        normalized = {"warning": "medium", "error": "high"}.get(
            (current or "").lower(), (current or "").lower()
        )
        try:
            idx = order.index(normalized)
        except ValueError:
            idx = 0
        boost_map = {"none": 0, "low": 1, "medium": 2, "high": 3}
        boost_amount = boost_map.get(boost, 0)
        new_idx = min(len(order) - 1, idx + boost_amount)
        return order[new_idx]

