"""Scan storage under ~/.webscope/scans/<scan-id>/.

Layout:
    <scan-id>/
        manifest.json            scan metadata (target, profile, created, scope)
        results/<tool>/
            stdout.txt           raw tool stdout
            stderr.txt          raw tool stderr
            result.json          execution metadata (status, exit code, command, timing)
        log.txt                  scan-level log lines
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional


class ScanStorage:
    def __init__(self, scan_id: str, base_dir: Optional[Path] = None):
        if base_dir is None:
            from webscope.utils.logging import get_webscope_dir

            base_dir = get_webscope_dir() / "scans"
        self.scan_id = scan_id
        self.scan_dir = base_dir / scan_id
        self.results_dir = self.scan_dir / "results"

    @classmethod
    def create(cls, base_dir: Optional[Path] = None) -> "ScanStorage":
        scan_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        storage = cls(scan_id, base_dir)
        storage.scan_dir.mkdir(parents=True, exist_ok=True)
        storage.results_dir.mkdir(parents=True, exist_ok=True)
        return storage

    @property
    def id(self) -> str:
        return self.scan_id

    def save_manifest(self, manifest: Dict[str, Any]) -> None:
        self.scan_dir.mkdir(parents=True, exist_ok=True)
        (self.scan_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, default=str), encoding="utf-8"
        )

    def result_dir(self, tool: str) -> Path:
        path = self.results_dir / tool
        path.mkdir(parents=True, exist_ok=True)
        return path

    @staticmethod
    def save_result(tool: str, result_dir: Path, result: Any) -> None:
        del tool  # reserved for per-tool hooks; result_dir is already tool-scoped
        result_dir.mkdir(parents=True, exist_ok=True)
        (result_dir / "result.json").write_text(result.to_json(), encoding="utf-8")

    def append_log(self, line: str) -> None:
        self.scan_dir.mkdir(parents=True, exist_ok=True)
        with open(self.scan_dir / "log.txt", "a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now(timezone.utc).isoformat()} {line}\n")
