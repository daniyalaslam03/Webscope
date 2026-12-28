from pathlib import Path
import shutil
import sys
from webscope.core.checker import DependencyChecker, ToolStatus


def test_missing_tool_reported():
    checker = DependencyChecker({"faketool": {"path": "webscope-fake-tool-not-installed"}})
    status = checker.check_tool("faketool")
    assert status.status == "missing"
    assert status.path is None
    assert "webscope-fake-tool-not-installed" in status.message


def test_shim_with_same_name_is_unverified():
    # A program named like a security tool but that rejects the version probe
    # (e.g. a Python entry point with the same name) must not count as installed.
    probe = {"path": "python", "version_args": ["--definitely-not-a-flag"]}
    checker = DependencyChecker(probe)
    status = checker.check_tool("python")
    # python resolves via PATH; probe fails -> unverified
    assert status.path is not None
    assert status.status == "unverified"
    assert status.version is None


def test_check_all_shapes():
    checker = DependencyChecker(
        {
            "nmap": {"path": "nmap", "version_args": ["--version"]},
            "faketool": {"path": "webscope-fake-tool-not-installed"},
        }
    )
    results = checker.check_all()
    assert set(results.keys()) == {"nmap", "faketool"}
    assert isinstance(results["nmap"], ToolStatus)
    assert results["faketool"].status == "missing"
