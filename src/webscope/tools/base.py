"""Tool adapter base contract (plan.md section 9).

Every adapter provides: name/version detection, availability checks,
supported profiles, safe command construction (argument arrays only,
never shell strings), target and scope validation, execution timeout,
output location, a parser hook, error handling, and conversion into
observations.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from webscope.core.scope import ScanScope
from webscope.core.validator import validate_target


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ToolResult:
    tool: str
    target: str
    status: str  # "completed" | "failed" | "timeout" | "error" | "skipped" | "cancelled"
    exit_code: Optional[int]
    started_at: str
    finished_at: str
    duration_seconds: float
    command: List[str]
    stdout_path: Optional[str]
    stderr_path: Optional[str]
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.to_json(), encoding="utf-8")


class ToolAdapter(ABC):
    """Base contract for all tool adapters."""

    name: str = ""
    binary: str = ""
    profiles: List[str] = []
    default_timeout: int = 300
    version_args: List[str] = []

    # 1. Version detection
    def version_command(self) -> List[str]:
        if not self.binary:
            return []
        return [self.binary] + self.version_args

    # 2. Availability and installation check
    def check_available(self):
        from webscope.core.checker import DependencyChecker

        checker = DependencyChecker(
            {self.name: {"path": self.binary or self.name, "version_args": self.version_args}}
        )
        return checker.check_tool(self.name)

    # 4. Safe command construction (argument arrays only)
    @abstractmethod
    def build_command(self, target: str, scope: ScanScope, config: Dict[str, Any]) -> List[str]:
        ...

    # 5. Target and scope validation
    def validate_target(self, target: str, scope: ScanScope) -> str:
        validated = validate_target(target)
        for host in scope.exclude_hosts:
            if validated == host.strip():
                raise ValueError(f"target '{validated}' is excluded by scope")
        return validated

    # Tools whose purpose is a domain (e.g. subdomain enumeration) can
    # declare that an IP target is not applicable; run() then skips them
    # cleanly instead of producing empty output.
    def applies_to(self, validated_target: str, scope: ScanScope) -> bool:
        return True

    # 6. Execution timeout
    def timeout(self, config: Dict[str, Any]) -> int:
        scan = config.get("scan", {}) or {}
        return int(scan.get("timeout", self.default_timeout))

    # 7. Output format and location
    def output_location(self, storage_dir: Path) -> Path:
        return storage_dir / self.name

    # 8. Output parser (hooks in later phases override this)
    def parse(self, stdout_text: str, result: ToolResult) -> List[Dict[str, Any]]:
        return [{"raw": line} for line in stdout_text.splitlines() if line.strip()]

    # 9-10. Run pipeline: availability -> validate -> build -> execute -> parse -> store
    def run(
        self,
        target: str,
        scope: ScanScope,
        config: Dict[str, Any],
        executor: Any,
        storage_dir: Path,
    ) -> ToolResult:
        from webscope.core.storage import ScanStorage

        check = self.check_available()
        if check.status != "available":
            now = _now_iso()
            skipped = ToolResult(
                tool=self.name,
                target=target,
                status="skipped",
                exit_code=None,
                started_at=now,
                finished_at=now,
                duration_seconds=0.0,
                command=[],
                stdout_path=None,
                stderr_path=None,
                error=f"tool not available: {check.message}",
                metadata={"availability": check.status, "resolved_path": check.path},
            )
            # Keep metadata even when the tool was skipped.
            raw_dir = self.output_location(storage_dir)
            raw_dir.mkdir(parents=True, exist_ok=True)
            ScanStorage.save_result(self.name, raw_dir, skipped)
            return skipped

        validated = self.validate_target(target, scope)
        if not self.applies_to(validated, scope):
            now = _now_iso()
            na = ToolResult(
                tool=self.name,
                target=target,
                status="skipped",
                exit_code=None,
                started_at=now,
                finished_at=now,
                duration_seconds=0.0,
                command=[],
                stdout_path=None,
                stderr_path=None,
                error=f"{self.name} does not apply to this target type",
                metadata={"availability": check.status, "resolved_path": check.path},
            )
            raw_dir = self.output_location(storage_dir)
            raw_dir.mkdir(parents=True, exist_ok=True)
            ScanStorage.save_result(self.name, raw_dir, na)
            return na

        command = self.build_command(validated, scope, config)
        raw_dir = self.output_location(storage_dir)
        raw_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = raw_dir / "stdout.txt"
        stderr_path = raw_dir / "stderr.txt"

        result = executor.run(
            command, self.timeout(config), stdout_path, stderr_path, self.name, validated
        )
        result.metadata["availability"] = check.status
        result.metadata["resolved_path"] = check.path
        result.metadata["version"] = check.version

        # Never silently discard parser errors: record them in metadata.
        if result.status == "completed":
            try:
                stdout_text = stdout_path.read_text(encoding="utf-8", errors="replace")
                result.metadata["observations"] = self.parse(stdout_text, result)
            except Exception as exc:  # pragma: no cover - parser bugs surface here
                result.metadata["parser_error"] = f"{type(exc).__name__}: {exc}"

        ScanStorage.save_result(self.name, raw_dir, result)
        return result
