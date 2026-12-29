"""Detection of suspicious activity in logs and packet captures.

Each rule is plain, readable logic mapped to a MITRE ATT&CK technique.  A
finding records what was observed separately from what it may mean.
"""

from sentinel.modules.detection.common import RULES, SENSITIVITY_LEVELS, Rule
from sentinel.modules.detection.intel_rules import INTEL_RULES
from sentinel.modules.detection.log_rules import detect_in_events
from sentinel.modules.detection.network_rules import detect_in_capture
from sentinel.modules.detection.service import DetectionService

ALL_RULES = {**RULES, **{rule.rule_id: rule for rule in INTEL_RULES}}

__all__ = [
    "ALL_RULES",
    "RULES",
    "SENSITIVITY_LEVELS",
    "Rule",
    "DetectionService",
    "detect_in_capture",
    "detect_in_events",
]
