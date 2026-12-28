"""Scan scheduler: bounded concurrency and cancellation.

Runs a batch of tool adapters with at most `max_concurrency` in
parallel (controlled workers, per plan.md). One tool failing or timing
out never blocks or cancels the others. Cancellation only stops tools
that have not started yet; running tools are left to finish or time out.
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List

from webscope.tools.base import ToolAdapter, ToolResult


class Scheduler:
    def __init__(self, max_concurrency: int = 5):
        self.max_concurrency = max(1, int(max_concurrency))
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel_event.is_set()

    def run_tools(
        self,
        tools: List[ToolAdapter],
        target: str,
        scope,
        config: Dict,
        executor,
        storage_dir,
    ) -> Dict[str, ToolResult]:
        results: Dict[str, ToolResult] = {}

        with ThreadPoolExecutor(max_workers=self.max_concurrency) as pool:
            futures: Dict = {}
            for tool in tools:
                if self._cancel_event.is_set():
                    results[tool.name] = self._cancelled_result(tool, target)
                    continue
                futures[tool.name] = pool.submit(
                    self._run_one, tool, target, scope, config, executor, storage_dir
                )

            for name, future in futures.items():
                results[name] = future.result()
                if self._cancel_event.is_set():
                    # Stop anything still queued in the worker pool.
                    for other_name, other in futures.items():
                        other.cancel()

        return results

    def _run_one(self, tool: ToolAdapter, target, scope, config, executor, storage_dir) -> ToolResult:
        try:
            return tool.run(target, scope, config, executor, storage_dir)
        except Exception as exc:
            now = _now()
            return ToolResult(
                tool=tool.name,
                target=target,
                status="error",
                exit_code=None,
                started_at=now,
                finished_at=now,
                duration_seconds=0.0,
                command=[],
                stdout_path=None,
                stderr_path=None,
                error=f"adapter raised {type(exc).__name__}: {exc}",
            )

    @staticmethod
    def _cancelled_result(tool: ToolAdapter, target: str) -> ToolResult:
        now = _now()
        return ToolResult(
            tool=tool.name,
            target=target,
            status="cancelled",
            exit_code=None,
            started_at=now,
            finished_at=now,
            duration_seconds=0.0,
            command=[],
            stdout_path=None,
            stderr_path=None,
            error="cancelled before execution",
        )


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
