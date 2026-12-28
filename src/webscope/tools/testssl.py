"""testssl.sh adapter: TLS configuration assessment.

testssl.sh is a long-running bash script; a run may complete only its
early sections before the per-tool timeout. The parser therefore
extracts whatever it can from the (possibly truncated) output --
protocol-offered lines, weak-cipher markers, and the final grade /
test-number lines when present -- and records an explicit
unsupported-format warning when a section is absent, so nothing is
fabricated.
"""

import re
from typing import Any, Dict, List

from webscope.core.scope import ScanScope
from webscope.tools.base import ToolAdapter, ToolResult

ANSI = re.compile(r"\x1b\[[0-9;]*m")
PROTOCOL = re.compile(r"^(?P<proto>SSL v?\d|TLS v?\d(?:\.\d)?)\s+(?P<state>offered|not offered|disabled|enabled)\s*(?:\((?P<flag>.*?)\))?")
GRADE = re.compile(r"Grade([^\s]*)")
WEAK = re.compile(r"(?i)\bweak\b")


class TestsslAdapter(ToolAdapter):
    name = "testssl"
    binary = "testssl"
    profiles = ["full", "network"]
    default_timeout = 600
    version_args = ["-v"]

    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        url = target if "://" in target else f"https://{target}"
        return [self.binary, url]

    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        text = ANSI.sub("", stdout_text)
        lines = text.splitlines()
        protocols: Dict[str, str] = {}
        weak_ciphers: List[str] = []
        grade = None
        test_numbers: List[str] = []
        for line in lines:
            m = PROTOCOL.match(line.strip())
            if m:
                protocols[m.group("proto")] = m.group("state")
                continue
            gm = re.search(r"Grade\s*(\S+)", line)
            if gm and grade is None:
                grade = gm.group(1)
            tn = re.search(r"Test number\s+(\S+)", line)
            if tn:
                test_numbers.append(tn.group(1))
            if WEAK.search(line) and ("cipher" in line.lower() or "Cipher" in line):
                weak_ciphers.append(line.strip()[:160])

        complete = grade is not None
        entry: Dict[str, Any] = {
            "protocols": protocols,
            "grade": grade,
            "weak_ciphers": weak_ciphers,
            "test_numbers": test_numbers,
            "complete": complete,
        }
        if not complete:
            # Explicit unsupported-format warning rather than a fabricated grade.
            entry["unsupported_format"] = True
            entry["warning"] = "testssl run did not reach the grade section (possibly truncated by timeout); partial TLS data preserved"
        return [entry]
