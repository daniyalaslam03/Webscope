"""Subfinder adapter: passive subdomain discovery."""

import ipaddress
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult


class SubfinderAdapter(ToolAdapter):
    name = "subfinder"
    binary = "subfinder"
    profiles = ["standard", "full", "passive"]
    default_timeout = 300
    version_args = ["-version"]

    def applies_to(self, validated_target: str, scope: ScanScope) -> bool:
        try:
            ipaddress.ip_address(validated_target)
            return False
        except ValueError:
            return True

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        return [self.binary, "-d", target, "-silent"]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        subs: List[str] = []
        seen = set()
        for line in stdout_text.splitlines():
            s = line.strip()
            if s and s not in seen:
                seen.add(s)
                subs.append(s)
        return [{"subdomains": subs, "count": len(subs)}]
