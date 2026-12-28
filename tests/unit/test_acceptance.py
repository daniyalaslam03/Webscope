"""Phase 2 acceptance criteria (plan.md section 16).

- A test adapter runs successfully.
- Timeouts and failures are handled.
- Child processes are cleaned up.
- Raw output and metadata are retained.
"""

import json
from pathlib import Path

import pytest

from webscope.core.executor import SubprocessExecutor
from webscope.core.scheduler import Scheduler
from webscope.core.scope import ScanScope
from webscope.core.storage import ScanStorage
from webscope.tools.base import ToolResult
from webscope.tools.echo import EchoAdapter


@pytest.fixture
def storage(tmp_path):
    return ScanStorage.create(base_dir=tmp_path)


@pytest.fixture
def executor():
    return SubprocessExecutor()


def test_adapter_runs_successfully(storage, executor):
    adapter = EchoAdapter()
    scope = ScanScope(target="example.com")
    config = {"scan": {"timeout": 30}, "echo": {"delay": 0}}

    result = adapter.run("example.com", scope, config, executor, storage.scan_dir / "results")

    assert result.status == "completed"
    assert result.exit_code == 0
    # Raw output is retained on disk
    raw = Path(result.stdout_path)
    assert raw.is_file()
    assert "webscope-echo example.com" in raw.read_text(encoding="utf-8")
    # Observations captured in metadata
    assert result.metadata.get("observations") == [{"observation": "webscope-echo example.com", "kind": "echo"}]
    # Result metadata written to disk
    result_json = storage.result_dir("echo") / "result.json"
    assert result_json.is_file()
    assert json.loads(result_json.read_text(encoding="utf-8"))["status"] == "completed"


def test_adapter_timeout_is_handled(storage, executor):
    adapter = EchoAdapter()
    scope = ScanScope(target="example.com")
    config = {"scan": {"timeout": 1}, "echo": {"delay": 30}}

    result = adapter.run("example.com", scope, config, executor, storage.scan_dir / "results")

    assert result.status == "timeout"
    assert "timed out" in result.error
    assert (storage.result_dir("echo") / "result.json").is_file()


def test_adapter_failure_is_handled(storage, executor):
    # Force a non-zero exit by making the echo code raise.
    adapter = EchoAdapter()
    adapter.build_command = lambda target, scope, config: [
        adapter.binary, "-c", "import sys; sys.exit(2)"
    ]
    scope = ScanScope(target="example.com")
    config = {"scan": {"timeout": 10}, "echo": {"delay": 0}}

    result = adapter.run("example.com", scope, config, executor, storage.scan_dir / "results")

    assert result.status == "failed"
    assert result.exit_code == 2


def test_cancelled_tool_is_not_executed(storage, executor):
    adapter = EchoAdapter()
    scope = ScanScope(target="example.com")
    config = {"scan": {"timeout": 30}}

    sched = Scheduler(max_concurrency=2)
    sched.cancel()  # request cancellation before anything runs

    results = sched.run_tools([adapter], "example.com", scope, config, executor, storage.scan_dir / "results")
    assert results["echo"].status == "cancelled"
    # A cancelled tool must not have produced a raw stdout file.
    assert not (storage.scan_dir / "results" / "echo" / "stdout.txt").is_file()


def test_one_failing_tool_does_not_block_others(storage, executor):
    good = EchoAdapter()
    bad = EchoAdapter()
    bad.name = "bad-echo"
    bad.build_command = lambda target, scope, config: [bad.binary, "-c", "import sys; sys.exit(1)"]

    scope = ScanScope(target="example.com")
    config = {"scan": {"timeout": 30}}
    sched = Scheduler(max_concurrency=2)

    results = sched.run_tools([good, bad], "example.com", scope, config, executor, storage.scan_dir / "results")
    assert results["echo"].status == "completed"
    assert results["bad-echo"].status == "failed"
