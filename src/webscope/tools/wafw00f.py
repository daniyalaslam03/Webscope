"""wafw00f adapter: WAF / CDN detection.

Output is dominated by a banner; the actionable lines are under
``Generic Detection results``. We extract detected products and the
no-WAF conclusion.
"""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

ANSI = re.compile(r"\x1b\[[0-9;]*m")
DETECTED = re.compile(r"^\[?\+?\]?\s*Detected WAF:\s*(?P<waf>.+)$")
NO_WAF = re.compile(r"(?i)No WAF detected")
DETECTED_ALT = re.compile(r"(?i)Detected (?P<waf>[^ ]+)")


class Wafw00fAdapter(ToolAdapter):
    name = "wafw00f"
    binary = "wafw00f"
    profiles = ["web"]
    default_timeout = 300
    version_args = ["--version"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        url = target if "://" in target else f"http://{target}"
        return [self.binary, url]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        text = ANSI.sub("", stdout_text)
        wafs: List[str] = []
        no_waf = False
        for line in text.splitlines():
            stripped = line.strip()
            m = DETECTED.match(stripped)
            if m:
                wafs.append(m.group("waf").strip())
                continue
            m2 = DETECTED_ALT.search(stripped)
            if m2 and "No WAF" not in stripped:
                wafs.append(m2.group("waf").strip())
            if NO_WAF.search(stripped):
                no_waf = True
        return [{
            "detected_wafs": wafs,
            "waf_present": bool(wafs),
            "no_waf": no_waf,
        }]
