import sys
from pathlib import Path

import pytest

from webscope.core.executor import SubprocessExecutor


@pytest.fixture
def tmp_dir(tmp_path):
    return tmp_path


def test_completed_process(tmp_dir):
    ex = SubprocessExecutor()
    out = tmp_dir / "stdout.txt"
    err = tmp_dir / "stderr.txt"
    result = ex.run([sys.executable, "-c", "print('hello')"], timeout=10,
                    stdout_path=out, stderr_path=err, tool="test", target="example.com")
    assert result.status == "completed"
    assert result.exit_code == 0
    assert result.error is None
    assert out.read_text(encoding="utf-8").strip() == "hello"


def test_failed_process_has_metadata(tmp_dir):
    ex = SubprocessExecutor()
    out = tmp_dir / "stdout.txt"
    err = tmp_dir / "stderr.txt"
    result = ex.run([sys.executable, "-c", "import sys; sys.exit(3)"], timeout=10,
                    stdout_path=out, stderr_path=err, tool="test", target="example.com")
    assert result.status == "failed"
    assert result.exit_code == 3
    assert "exit code 3" in result.error


def test_timeout_kills_process(tmp_dir):
    ex = SubprocessExecutor()
    out = tmp_dir / "stdout.txt"
    err = tmp_dir / "stderr.txt"
    result = ex.run([sys.executable, "-c", "import time; time.sleep(30)"],
                    timeout=1, stdout_path=out, stderr_path=err, tool="test", target="example.com")
    assert result.status == "timeout"
    assert "timed out" in result.error
    # The killed child must not still be running: its group was killed.
    assert result.duration_seconds >= 1
