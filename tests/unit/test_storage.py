from pathlib import Path

from webscope.core.storage import ScanStorage


def test_storage_creates_layout(tmp_path):
    storage = ScanStorage.create(base_dir=tmp_path)
    assert storage.scan_dir.is_dir()
    assert storage.results_dir.is_dir()
    tool_dir = storage.result_dir("nmap")
    assert tool_dir.is_dir()
    assert (tmp_path / storage.id / "results" / "nmap").is_dir()


def test_save_result_writes_json(tmp_path):
    storage = ScanStorage.create(base_dir=tmp_path)
    from webscope.tools.base import ToolResult

    result = ToolResult(
        tool="echo", target="example.com", status="completed", exit_code=0,
        started_at="s", finished_at="f", duration_seconds=0.1,
        command=[sys_exec()], stdout_path="/o", stderr_path="/e",
    )
    d = storage.result_dir("echo")
    storage.save_result("echo", d, result)
    written = (d / "result.json").read_text(encoding="utf-8")
    assert '"exit_code": 0' in written


def test_manifest_and_log(tmp_path):
    storage = ScanStorage.create(base_dir=tmp_path)
    storage.save_manifest({"target": "example.com", "profile": "standard"})
    storage.append_log("scan started")
    assert (storage.scan_dir / "manifest.json").exists()
    assert "scan started" in (storage.scan_dir / "log.txt").read_text(encoding="utf-8")


def sys_exec():
    import sys
    return sys.executable
