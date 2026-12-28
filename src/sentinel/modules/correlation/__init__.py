"""Correlation engine package for SENTINEL.

Connects findings across analysis modules to build a unified
investigation view.  All correlations are transparent and rule-based.
"""

from sentinel.modules.correlation.engine import (
    CorrelationEngine,
    CorrelatedCluster,
    CorrelationRule,
)
from sentinel.modules.correlation.reports import ReportExporter
from sentinel.modules.correlation.timeline import InvestigationTimeline

__all__ = [
    "CorrelationEngine",
    "CorrelatedCluster",
    "CorrelationRule",
    "ReportExporter",
    "InvestigationTimeline",
]
