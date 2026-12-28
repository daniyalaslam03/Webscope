"""Nuclei adapter: template-based technology / misconfiguration checks.

Safe, selected checks only (plan.md): a small allowlist of tags and
severities. Nuclei's ``-jsonl`` output is parsed into findings; a line
that is not valid JSON is preserved verbatim with an explicit
unsupported-format warning rather than silently discarded.
"""

import json
import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

DEFAULT_TAGS = ["tech", "exposures", "misconfiguration", "tech-detect"]
DEFAULT_SEVERITIES = ["info", "low", "medium"]


class NucleiAdapter(ToolAdapter):
    name = "nuclei"
    binary = "nuclei"
    profiles = ["full", "web"]
    default_timeout = 600
    version_args = ["-version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        tool_cfg = (config.get("tools") or {}).get(self.name) or {}
        tags = tool_cfg.get("tags", DEFAULT_TAGS)
        severities = tool_cfg.get("severities", DEFAULT_SEVERITIES)
        url = target if "://" in target else f"http://{target}"
        cmd = [self.binary, "-jsonl", "-duc",
               "-tags", ",".join(tags),
               "-s", ",".join(severities)]
        for extra in (tool_cfg.get("extra_args") or []):
            cmd.append(str(extra))
        cmd.append(url)
        return cmd

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        unsupported = 0
        for line in stdout_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                unsupported += 1
                findings.append({"unsupported_format": True, "raw": line})
                continue
            findings.append(
                {
                    "id": data.get("template-id"),
                    "name": data.get("name"),
                    "severity": data.get("severity"),
                    "type": data.get("type"),
                    "host": data.get("host") or data.get("input"),
                    "matched": data.get("matched") or data.get("matched-at"),
                    "info": data.get("info") or {},
                }
            )
        if unsupported:
            findings.append({"unsupported_format_count": unsupported})
        return [
            {
                "findings": findings,
                "total": sum(1 for f in findings if not f.get("unsupported_format")),
            }
        ]
