"""gobuster adapter: directory/file brute force.

gobuster dir lines look like:
    /admin/  (Status: 301) [Size: 0] [--> /admin/]
Findings are preserved with their status and size. A wordlist path is
required; when none is configured the adapter still builds a safe
command (the tool will report the missing wordlist), and the parser
notes it as unsupported/preserved.
"""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"
# path (Status: 301) [Size: 0] [--> /path/]
FINDING = re.compile(r"^(?P<path>\S+)\s+\(Status:\s+(?P<status>\d+)\)(?:\s+\[Size:\s+(?P<size>\d+)\])?(?:\s+\[.*\])?")


class GobusterAdapter(ToolAdapter):
    name = "gobuster"
    binary = "gobuster"
    profiles = ["full", "web"]
    default_timeout = 600
    version_args = ["--version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        tool_cfg = (config.get("tools") or {}).get(self.name) or {}
        wordlist = tool_cfg.get("wordlist", DEFAULT_WORDLIST)
        url = target if "://" in target else f"http://{target}"
        return [self.binary, "dir", "-q", "-u", url, "-w", str(wordlist)]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        preserved: List[str] = []
        for line in stdout_text.splitlines():
            line = line.rstrip()
            if not line or line.lstrip().startswith("#"):
                continue
            m = FINDING.match(line)
            if m:
                entry: Dict[str, Any] = {"path": m.group("path"), "status": m.group("status")}
                if m.group("size") is not None:
                    entry["size"] = m.group("size")
                findings.append(entry)
            else:
                preserved.append(line[:160])
        return [{
            "findings": findings,
            "count": len(findings),
            "unsupported_format_lines": preserved,
        }]
