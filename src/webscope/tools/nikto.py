"""Nikto adapter: web server configuration assessment.

Nikto's line-oriented output uses ``+ [id] ...`` for findings and bare
``+ ...`` for informational lines. Findings carry a Nikto check id;
informational lines are preserved without an id.
"""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

ANSI = re.compile(r"\x1b\[[0-9;]*m")
FINDING = re.compile(r"^\+\s+\[(?P<id>\d+)\]\s+(?P<msg>.*)$")
INFO = re.compile(r"^\+\s+(?P<msg>.*)$")


class NiktoAdapter(ToolAdapter):
    name = "nikto"
    binary = "nikto"
    profiles = ["full", "web"]
    default_timeout = 600
    version_args = ["-DisplayBanner"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        url = target if "://" in target else f"http://{target}"
        cmd = [self.binary, "-h", url, "-nointeractive"]
        return cmd

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        text = ANSI.sub("", stdout_text)
        findings: List[Dict[str, str]] = []
        informational: List[str] = []
        for line in text.splitlines():
            line = line.rstrip()
            fm = FINDING.match(line)
            if fm:
                findings.append({"id": fm.group("id"), "message": fm.group("msg").strip()})
                continue
            im = INFO.match(line)
            if im:
                informational.append(im.group("msg").strip())
        return [{
            "findings": findings,
            "finding_count": len(findings),
            "informational": informational,
        }]
