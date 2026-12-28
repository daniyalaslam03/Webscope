"""ProjectDiscovery httpx adapter: HTTP probing and web metadata."""

import json
import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult


def _url_for(target: str) -> str:
    return target if "://" in target else f"http://{target}"


class HttpxAdapter(ToolAdapter):
    name = "httpx"
    binary = "httpx"
    profiles = ["standard", "full", "web"]
    default_timeout = 300
    version_args = ["-version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        scan_cfg = config.get("scan") or {}
        cmd = [self.binary, "-j", "-silent", "-nc"]
        if scan_cfg.get("user_agent"):
            cmd += ["-H", f"User-Agent: {scan_cfg['user_agent']}"]
        if scan_cfg.get("follow_redirects"):
            cmd += ["-fr"]
        cmd += [_url_for(target)]
        return cmd

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        probes: List[Dict[str, Any]] = []
        for line in stdout_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                probes.append({"raw": line})
                continue
            probes.append(
                {
                    "url": data.get("url") or data.get("input"),
                    "status_code": data.get("status_code"),
                    "web_server": data.get("web_server"),
                    "content_length": data.get("content_length"),
                    "content_type": data.get("content_type"),
                    "title": data.get("title"),
                    "tech": data.get("tech") or [],
                    "ip": data.get("ip"),
                }
            )
        return [
            {
                "probes": probes,
                "live": [p for p in probes if p.get("status_code")],
            }
        ]
