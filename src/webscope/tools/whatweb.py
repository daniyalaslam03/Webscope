"""WhatWeb adapter: web technology fingerprinting."""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

ANSI = re.compile(r"\x1b\[[0-9;]*m")
# whatweb lines look like: http://host/ [200 OK] Country[RESERVED], HTML5, ...
TECH_TOKEN = re.compile(r"\[([^\]]+)\]")


class WhatwebAdapter(ToolAdapter):
    name = "whatweb"
    binary = "whatweb"
    profiles = ["standard", "full", "web"]
    default_timeout = 300
    version_args = ["--version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        scan_cfg = config.get("scan") or {}
        cmd = [self.binary]
        url = target if "://" in target else f"http://{target}"
        if scan_cfg.get("user_agent"):
            cmd += ["-A", str(scan_cfg["user_agent"])]
        cmd += [url]
        return cmd

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        observations: List[Dict[str, Any]] = []
        for line in stdout_text.splitlines():
            clean = ANSI.sub("", line).strip()
            if not clean:
                continue
            entry: Dict[str, Any] = {"raw": clean}
            m = re.match(r"^(?P<url>\S+)\s+\[(?P<status>[^\]]+)\]\s*(?P<rest>.*)$", clean)
            if m:
                entry["url"] = m.group("url")
                entry["status"] = m.group("status")
                rest = m.group("rest")
                tokens = [t.split("[")[0].strip() for t in rest.split(",") if t.strip()]
                entry["technologies"] = [t for t in tokens if t and t != "Unknown"]
                entry["details"] = TECH_TOKEN.findall(rest)
            observations.append(entry)
        return observations
