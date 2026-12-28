import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

@dataclass
class ToolStatus:
    name: str
    status: str  # "available" | "missing" | "unverified"
    path: Optional[str] = None
    version: Optional[str] = None
    message: str = ""

class DependencyChecker:
    def __init__(self, tools: Dict[str, dict], probe_timeout: int = 5):
        self.tools = tools
        self.probe_timeout = probe_timeout

    def _probe(self, path: str, version_args: List[str]) -> Tuple[bool, str]:
        if not version_args:
            return False, "no version probe configured; identity not verified"
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                [path] + version_args,
                capture_output=True,
                text=True,
                timeout=self.probe_timeout,
                creationflags=creation_flags,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            return False, f"version probe failed: {exc}"
        if proc.returncode != 0:
            detail = (proc.stderr.strip() or proc.stdout.strip() or "")[:120]
            return False, f"version probe rejected args (exit {proc.returncode}); {detail}"
        lines = (proc.stdout.strip() or proc.stderr.strip() or "").splitlines()
        # Prefer a line that actually mentions a version; tools that print
        # banner art otherwise leak the first art line into the table.
        version = ""
        for line in lines:
            text = line.strip()
            if not text:
                continue
            if "version" in text.lower() or text[0:1].isdigit():
                version = text[:80]
                break
        if not version:
            nonblank = [l.strip() for l in lines if l.strip()]
            version = nonblank[0][:80] if nonblank else ""
        return True, version

    def check_tool(self, tool_name: str) -> ToolStatus:
        tool_info = self.tools.get(tool_name, {})
        binary = tool_info.get("path", tool_name)
        version_args = tool_info.get("version_args", [])

        import shutil
        path = shutil.which(binary)
        if not path:
            return ToolStatus(tool_name, "missing", None, None, f"'{binary}' not found in PATH")

        ok, detail = self._probe(path, version_args)
        if ok:
            return ToolStatus(tool_name, "available", path, detail, "verified via version probe")
        return ToolStatus(tool_name, "unverified", path, None, detail + " (possibly an unrelated program with the same name)")

    def check_all(self) -> Dict[str, ToolStatus]:
        return {name: self.check_tool(name) for name in self.tools}
