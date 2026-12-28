"""Findings deduplicator: merges normalized findings."""

from typing import List, Dict
from webscope.findings.models import Finding


class FindingDeduplicator:
    def deduplicate(self, findings: List[Finding]) -> List[Finding]:
        # Simple deduplication by finding ID: keep the first instance.
        # Could be enhanced later to merge evidence from different tools.
        seen: Dict[str, Finding] = {}
        for f in findings:
            if f.id not in seen:
                seen[f.id] = f
            else:
                # Merge evidence
                seen[f.id].evidence.extend(f.evidence)
        return list(seen.values())
