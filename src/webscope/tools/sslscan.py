"""sslscan adapter: TLS/SSL protocol and cipher assessment."""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

PROTO_LINE = re.compile(r"^(?P<proto>SSLv\d(?:\.\d)?|TLSv\d(?:\.\d)?)\s+(?P<state>enabled|disabled|unsupported|not supported)")
PREFERRED = re.compile(r"^Preferred\s+(?P<proto>\S+)\s+(?P<bits>\d+) bits\s+(?P<cipher>\S+)")
ACCEPTED = re.compile(r"^Accepted\s+(?P<proto>\S+)\s+(?P<bits>\d+) bits\s+(?P<cipher>\S+)")


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


class SslscanAdapter(ToolAdapter):
    name = "sslscan"
    binary = "sslscan"
    profiles = ["full", "network"]
    default_timeout = 300
    version_args = ["--version"]

    def applies_to(self, validated_target: str, scope: ScanScope) -> bool:
        return True

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        tool_cfg = (config.get("tools") or {}).get(self.name) or {}
        host = target if ":" in target else f"{target}:443"
        cmd = [self.binary, "-t", str(tool_cfg.get("connect_timeout", 30)), host]
        return cmd

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        text = _strip_ansi(stdout_text)
        protocols: Dict[str, str] = {}
        preferred: List[Dict[str, Any]] = []
        accepted: List[Dict[str, Any]] = []
        weak: List[str] = []
        for line in text.splitlines():
            line = line.strip()
            m = PROTO_LINE.match(line)
            if m:
                proto = m.group("proto")
                state = m.group("state")
                protocols[proto] = state
                if state == "enabled" and proto in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"):
                    weak.append(f"{proto} enabled")
                continue
            pm = PREFERRED.match(line)
            if pm:
                preferred.append({"protocol": pm.group("proto"), "bits": pm.group("bits"),
                                  "cipher": pm.group("cipher")})
                continue
            am = ACCEPTED.match(line)
            if am:
                accepted.append({"protocol": am.group("proto"), "bits": am.group("bits"),
                                 "cipher": am.group("cipher")})
        return [{
            "protocols": protocols,
            "preferred": preferred,
            "accepted": accepted,
            "weak_enabled": weak,
        }]
