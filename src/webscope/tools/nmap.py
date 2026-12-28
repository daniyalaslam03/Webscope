"""Nmap adapter: network discovery and port/service enumeration.

Safe-checks-only (plan.md): TCP connect scan, no host discovery,
no service/version detection, top 100 ports, no scripts.
"""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

# A port-tuple looks like "22/open/tcp//ssh///" (state, proto, service, ...).
PORT_TUPLE = re.compile(r"\d+/(?:open|open\|\*|closed|filtered)/\S+")


class NmapAdapter(ToolAdapter):
    name = "nmap"
    binary = "nmap"
    profiles = ["standard", "full", "network"]
    default_timeout = 300
    version_args = ["--version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        tool_cfg = (config.get("tools") or {}).get(self.name) or {}
        extra = list(tool_cfg.get("extra_args", [])) if isinstance(tool_cfg, dict) else []
        return [
            self.binary,
            "-sT",
            "-Pn",
            "--top-ports",
            "100",
            "-oG",
            "-",
        ] + extra + [target]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        observations: List[Dict[str, Any]] = []
        hosts: List[Dict[str, Any]] = []
        open_ports: List[Dict[str, str]] = []
        for line in stdout_text.splitlines():
            if line.startswith("#"):
                continue
            if line.startswith("Host:"):
                parts = [p.strip() for p in line.split("\t")]
                host_id = parts[0].split(" ", 1)[1] if len(parts) > 0 else ""
                host_id = host_id.split(" (", 1)[0].strip()
                status = "unknown"
                ignored = None
                for chunk in parts[1:]:
                    if chunk.startswith("Status:"):
                        status = chunk.split(":", 1)[1].strip()
                    elif chunk.startswith("Ignored State:"):
                        ignored = chunk
                # Ports may be spread across several "Ports:" chunks; find
                # every "<port>/<state>/<proto>/..." tuple in the line.
                tuples = PORT_TUPLE.findall(line)
                parsed = [t.split("/") for t in tuples]
                host_entry = {
                    "host": host_id,
                    "status": status,
                    "open": [
                        {"port": p[0], "proto": p[2] if len(p) > 2 else "tcp",
                         "service": p[3] if len(p) > 3 else ""}
                        for p in parsed if p[1] == "open"
                    ],
                    "filtered": [
                        {"port": p[0], "proto": p[2] if len(p) > 2 else "tcp",
                         "service": p[3] if len(p) > 3 else ""}
                        for p in parsed if p[1] == "filtered"
                    ],
                    "ignored_state": ignored,
                }
                hosts.append(host_entry)
                for port in host_entry["open"]:
                    open_ports.append(port)
        observations.append({"hosts": hosts, "open_ports": open_ports})
        return observations
