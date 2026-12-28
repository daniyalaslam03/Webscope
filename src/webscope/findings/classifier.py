"""Findings classifier: normalizes raw tool output into unified Findings."""

from typing import Any, Dict, List, Optional
from webscope.findings.models import Finding, Severity, Confidence


class FindingClassifier:
    def classify(self, tool_name: str, raw_observation: Dict[str, Any], target: str) -> Optional[Finding]:
        if tool_name == "nuclei":
            return self._from_nuclei(raw_observation, target)
        # TODO: Add handlers for other tools
        return None

    def _from_nuclei(self, obs: Dict[str, Any], target: str) -> Optional[Finding]:
        info = obs.get("info") or {}
        severity = (obs.get("severity") or info.get("severity", "info")).lower()

        return Finding(
            id=f"nuclei:{obs.get('id', 'unknown')}",
            tool="nuclei",
            target=target,
            title=obs.get("name", "Unknown Nuclei Finding"),
            description=info.get("description", ""),
            severity=Severity(severity) if severity in [s.value for s in Severity] else Severity.INFO,
            confidence=Confidence.HIGH, # Nuclei is generally high confidence
            evidence=[{"matched": obs.get("matched")}],
            tags=info.get("tags", []),
        )
