"""Test adapter: proves the execution framework end to end.

Uses the current Python interpreter (always present) as the "tool",
so the acceptance criteria can be exercised without any Kali tools
installed: it runs, respects timeouts, emits raw output, and stores
metadata.
"""

import sys
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult


class EchoAdapter(ToolAdapter):
    name = "echo"
    binary = sys.executable
    profiles = ["test"]
    default_timeout = 30
    version_args = ["--version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        delay = float((config.get("echo") or {}).get("delay", 0))
        payload = f"webscope-echo {target}"
        code = (
            "import time,sys;"
            f"time.sleep({delay});"
            f"sys.stdout.write('{payload}\\n')"
        )
        return [self.binary, "-c", code]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        line = stdout_text.strip()
        if not line:
            return []
        return [{"observation": line, "kind": "echo"}]
