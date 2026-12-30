"""Exports the techniques that were found as a layer for MITRE's ATT&CK Navigator."""

from __future__ import annotations

from typing import Any, Iterable

from sentinel.models.finding import Finding

_SCORE = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def navigator_layer(findings: Iterable[Finding], name: str = "SENTINEL findings") -> dict[str, Any]:
    """Return a layer that colors each technique by its most severe finding."""
    seen: dict[str, list[Finding]] = {}
    for f in findings:
        technique = str(f.observed_data.get("mitre_technique") or "")
        if technique and f.status != "dismissed":
            seen.setdefault(technique, []).append(f)
    return {
        "name": name, "domain": "enterprise-attack", "versions": {"layer": "4.5"},
        "description": "Techniques seen in the evidence. The color shows the most severe finding.",
        "techniques": [
            {"techniqueID": technique, "score": max(_SCORE.get(f.severity, 0) for f in found), "enabled": True, "showSubtechniques": True,
             "comment": f"{len(found)} finding(s): " + "; ".join(sorted({f.title for f in found})[:10])}
            for technique, found in sorted(seen.items())
        ],
        "gradient": {"colors": ["#dbeafe", "#fbbf24", "#e11d48"], "minValue": 1, "maxValue": 4},
    }
