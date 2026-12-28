"""Phase 3 parser tests against representative tool output.

Samples are taken from the actual tools on the Kali VM; no tool needs
to be installed to run these tests.
"""

import json
from pathlib import Path

import pytest

from webscope.core.executor import SubprocessExecutor
from webscope.core.scope import ScanScope
from webscope.core.storage import ScanStorage
from webscope.tools.base import ToolAdapter, ToolResult
from webscope.tools.nmap import NmapAdapter
from webscope.tools.httpx import HttpxAdapter
from webscope.tools.subfinder import SubfinderAdapter
from webscope.tools.dnsx import DnsxAdapter
from webscope.tools.whatweb import WhatwebAdapter

SAMPLE_NMAP_G = """# Nmap 7.99 scan initiated Mon Dec 28 01:27:35 2026 as: /usr/lib/nmap/nmap --privileged -sT -Pn --top-ports 100 -oG - 127.0.0.1
Host: 127.0.0.1 (localhost)	Status: Up
Host: 127.0.0.1 (localhost)	Ports: 22/open/tcp//ssh///	25/open/tcp//smtp///	Ignored State: closed (98)
"""

SAMPLE_HTTPX_JSONL = "\n".join(
    [
        json.dumps({"input": "http://example.com", "url": "http://example.com/", "status_code": 200,
                    "web_server": "nginx", "content_type": "text/html", "title": "Example",
                    "ip": "93.184.215.16", "tech": ["nginx", "http"]}),
        json.dumps({"input": "http://down.example", "url": "http://down.example/", "status_code": None}),
    ]
)

SAMPLE_SUBFINDER = "www.example.com\napi.example.com\nblog.example.com\n"

SAMPLE_DNSX = "example.com\n127.0.0.1\n"

SAMPLE_WHATWEB = "\x1b[1mhttp://127.0.0.1:8000/\x1b[0m [200 OK] \x1b[1mCountry\x1b[0m[RESERVED], \x1b[1mHTML5\x1b[0m, \x1b[1mHTTPServer\x1b[0m[SimpleHTTP/0.6 Python/3.14.7], \x1b[1mIP\x1b[0m[127.0.0.1], \x1b[1mPython\x1b[0m[3.14.7], \x1b[1mTitle\x1b[0m[Directory listing for /]\n"


def test_nmap_parser_extracts_hosts_and_ports():
    obs = NmapAdapter().parse(SAMPLE_NMAP_G, None)
    assert len(obs) == 1
    host = obs[0]["hosts"][0]
    assert host["host"] == "127.0.0.1"
    assert host["status"] == "Up"
    assert [p["port"] for p in obs[0]["open_ports"]] == ["22", "25"]


def test_nmap_parser_empty_output():
    obs = NmapAdapter().parse("", None)
    assert obs == [{"hosts": [], "open_ports": []}]


def test_httpx_parser_jsonl():
    obs = HttpxAdapter().parse(SAMPLE_HTTPX_JSONL, None)
    assert len(obs) == 1
    assert obs[0]["live"] == [{"url": "http://example.com/", "status_code": 200,
                               "web_server": "nginx", "content_length": None,
                               "content_type": "text/html", "title": "Example",
                               "tech": ["nginx", "http"], "ip": "93.184.215.16"}]


def test_httpx_parser_tolerates_non_json_lines():
    obs = HttpxAdapter().parse("not-json-garbage\n", None)
    assert obs[0]["probes"] == [{"raw": "not-json-garbage"}]
    assert obs[0]["live"] == []


def test_subfinder_parser_dedupes():
    obs = SubfinderAdapter().parse("a.com\nb.com\na.com\n", None)
    assert obs[0]["subdomains"] == ["a.com", "b.com"]
    assert obs[0]["count"] == 2


def test_dnsx_parser_counts():
    obs = DnsxAdapter().parse("x.com\n1.2.3.4\n", None)
    assert obs[0] == {"resolved": ["x.com", "1.2.3.4"], "count": 2}


def test_whatweb_parser_strips_ansi_and_tokens():
    obs = WhatwebAdapter().parse(SAMPLE_WHATWEB, None)
    entry = obs[0]
    assert entry["url"] == "http://127.0.0.1:8000/"
    assert entry["status"] == "200 OK"
    assert "HTML5" in entry["technologies"]
    assert "Python" in entry["technologies"]


def test_whatweb_applies_to_ip():
    # IP target is fine for whatweb (we just probe the URL form).
    adapter = WhatwebAdapter()
    assert adapter.applies_to("127.0.0.1", ScanScope(target="127.0.0.1")) is True


def test_subfinder_skips_for_ip_target():
    adapter = SubfinderAdapter()
    assert adapter.applies_to("127.0.0.1", ScanScope(target="127.0.0.1")) is False
    assert adapter.applies_to("example.com", ScanScope(target="example.com")) is True


def test_dnsx_skips_for_ip_target():
    adapter = DnsxAdapter()
    assert adapter.applies_to("127.0.0.1", ScanScope(target="127.0.0.1")) is False
    assert adapter.applies_to("example.com", ScanScope(target="example.com")) is True


class _FakeCheckerResult:
    status = "available"
    path = "/usr/bin/fake"
    version = "1.2.3"
    message = "ok"


class _FakeExecutor:
    def __init__(self, outputs):
        self.outputs = outputs
        self.last_command = None

    def run(self, command, timeout, stdout_path, stderr_path, tool, target):
        from datetime import datetime, timezone

        self.last_command = command
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        stdout_path.write_text(self.outputs.get(tool, ""), encoding="utf-8")
        stderr_path.write_text("", encoding="utf-8")
        now = datetime.now(timezone.utc).isoformat()
        return ToolResult(
            tool=tool, target=target, status="completed", exit_code=0,
            started_at=now, finished_at=now, duration_seconds=0.01,
            command=command, stdout_path=str(stdout_path), stderr_path=str(stderr_path),
        )


def test_full_pipeline_via_fake_executor(tmp_path, monkeypatch):
    monkeypatch.setattr(SubfinderAdapter, "check_available", lambda self: _FakeCheckerResult())
    monkeypatch.setattr(DnsxAdapter, "check_available", lambda self: _FakeCheckerResult())
    monkeypatch.setattr(NmapAdapter, "check_available", lambda self: _FakeCheckerResult())
    monkeypatch.setattr(HttpxAdapter, "check_available", lambda self: _FakeCheckerResult())
    monkeypatch.setattr(WhatwebAdapter, "check_available", lambda self: _FakeCheckerResult())

    from webscope.scan.engine import build_registry, run_scan

    class _Cfg:
        def get_profile(self, name):
            return {
                "tools": ["subfinder", "dnsx", "nmap", "httpx", "whatweb"],
                "description": "test",
            }
        config = {
            "tools": {
                "subfinder": {"enabled": True}, "dnsx": {"enabled": True},
                "nmap": {"enabled": True}, "httpx": {"enabled": True}, "whatweb": {"enabled": True},
            },
            "scan": {"timeout": 5, "max_concurrency": 2, "user_agent": "test"},
        }
        def get(self, key, default=None):
            return self.config.get(key, default)

    fake_executor = _FakeExecutor({
        "subfinder": "www.example.com\n",
        "dnsx": "example.com\n",
        "nmap": SAMPLE_NMAP_G,
        "httpx": json.dumps({"url": "http://example.com/", "status_code": 200, "web_server": "nginx"}),
        "whatweb": "http://example.com [200 OK] nginx\n",
    })
    # Patch the executor at the module level where the engine imports it.
    import webscope.scan.engine as engine_mod
    monkeypatch.setattr(engine_mod, "SubprocessExecutor", lambda: fake_executor)

    outcome = run_scan("example.com", "standard", _Cfg(), tmp_path / "scans")
    s = outcome["summary"]
    assert s["tools"]["subfinder"]["status"] == "completed"
    assert s["subdomains"] == ["www.example.com"]
    assert s["open_ports"] and s["open_ports"][0]["port"] == "22"
    assert any(p.get("web_server") == "nginx" for p in s["live_http"])
    assert "nginx" in s["technologies"]
    assert s["tools_missing_adapter"] == []
    # Raw output was persisted on disk.
    raw = Path(s["tools"]["nmap"]["raw_output"])
    assert raw.is_file()
    assert json.loads((Path(s["tools"]["nmap"]["raw_output"]).parent / "result.json").read_text())["status"] == "completed"
