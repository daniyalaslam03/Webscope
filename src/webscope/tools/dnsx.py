"""dnsx adapter: DNS resolution and record checks.

Domain-oriented: when the target is a bare IP there are no DNS records
to resolve, so the adapter reports itself as not applicable.
"""

import ipaddress
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult


class DnsxAdapter(ToolAdapter):
    name = "dnsx"
    binary = "dnsx"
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
        return [self.binary, "-l", target, "-silent"]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        resolved: List[str] = []
        for line in stdout_text.splitlines():
            s = line.strip()
            if s:
                resolved.append(s)
        return [{"resolved": resolved, "count": len(resolved)}]
