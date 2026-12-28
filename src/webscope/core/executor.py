"""Safe subprocess execution for tool adapters.

Processes are started as their own group/session so that a timeout can
terminate the whole tree (tool + its children), not just the direct
child. On Windows a new process group is requested and
CTRL_BREAK_EVENT is used to break it; on POSIX a new session is started
and SIGKILL is sent to the process group.

Argument arrays are used exclusively -- command strings are never
interpolated into a shell.
"""

import json
import os
import signal
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from webscope.tools.base import ToolResult

IS_WINDOWS = os.name == "nt"


class SubprocessExecutor:
    def run(
        self,
        command: List[str],
        timeout: int,
        stdout_path: Path,
        stderr_path: Path,
        tool: str,
        target: str,
    ) -> ToolResult:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)

        started_at = datetime.now(timezone.utc).isoformat()
        started_mono = time.monotonic()

        with open(stdout_path, "w", encoding="utf-8") as out, open(stderr_path, "w", encoding="utf-8") as err:
            timed_out = False
            spawn_error = None
            try:
                proc = self._start(command, out, err)
            except OSError as exc:
                spawn_error = str(exc)
                proc = None
            if proc is not None:
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    self._kill_group(proc)
                except OSError as exc:
                    spawn_error = str(exc)

        duration = round(time.monotonic() - started_mono, 2)
        finished_at = datetime.now(timezone.utc).isoformat()

        if spawn_error is not None:
            return ToolResult(
                tool=tool,
                target=target,
                status="error",
                exit_code=None,
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=duration,
                command=command,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                error=f"could not launch process: {spawn_error}",
            )

        if timed_out:
            return ToolResult(
                tool=tool,
                target=target,
                status="timeout",
                exit_code=proc.returncode,
                started_at=started_at,
                finished_at=finished_at,
                duration_seconds=duration,
                command=command,
                stdout_path=str(stdout_path),
                stderr_path=str(stderr_path),
                error=f"process timed out after {timeout}s; process group killed",
            )

        status = "completed" if proc.returncode == 0 else "failed"
        return ToolResult(
            tool=tool,
            target=target,
            status=status,
            exit_code=proc.returncode,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=duration,
            command=command,
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            error=None if status == "completed" else f"exit code {proc.returncode}",
        )

    def _start(self, command: List[str], out, err) -> subprocess.Popen:
        if IS_WINDOWS:
            return subprocess.Popen(
                command,
                stdout=out,
                stderr=err,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
        return subprocess.Popen(
            command, stdout=out, stderr=err, start_new_session=True
        )

    @staticmethod
    def _kill_group(proc: subprocess.Popen) -> None:
        # Break the whole group so grandchildren do not survive a timeout.
        try:
            if IS_WINDOWS:
                try:
                    os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
                except OSError:
                    proc.kill()
            else:
                os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            # Group already gone; fall back to killing the direct child.
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
