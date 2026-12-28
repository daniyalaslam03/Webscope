"""Scan engine: orchestrates a standard profile run end to end.

Wiring (plan.md section 10):
    profile tools -> registry.select -> scheduler.run_tools
    -> per-tool raw output + metadata on disk -> summary.

One tool failing or timing out never aborts the scan; its status is
carried into the summary instead.
"""

from pathlib import Path
from typing import Any, Dict, List

from webscope.core.config import ConfigManager
from webscope.core.executor import SubprocessExecutor
from webscope.core.scheduler import Scheduler
from webscope.core.scope import ScanScope
from webscope.core.storage import ScanStorage
from webscope.scan.summary import build_summary
from webscope.tools.base import ToolResult
from webscope.tools.registry import ToolRegistry


def build_registry() -> ToolRegistry:
    """Register every adapter that is actually wired (plan.md rule: only
    create an adapter after its integration is selected and scheduled)."""
    from webscope.tools.nmap import NmapAdapter
    from webscope.tools.httpx import HttpxAdapter
    from webscope.tools.subfinder import SubfinderAdapter
    from webscope.tools.dnsx import DnsxAdapter
    from webscope.tools.whatweb import WhatwebAdapter
    from webscope.tools.nuclei import NucleiAdapter
    from webscope.tools.sslscan import SslscanAdapter
    from webscope.tools.testssl import TestsslAdapter
    from webscope.tools.nikto import NiktoAdapter
    from webscope.tools.wafw00f import Wafw00fAdapter
    from webscope.tools.gobuster import GobusterAdapter

    reg = ToolRegistry()
    for adapter in (
        NmapAdapter(), HttpxAdapter(), SubfinderAdapter(), DnsxAdapter(), WhatwebAdapter(),
        NucleiAdapter(), SslscanAdapter(), TestsslAdapter(), NiktoAdapter(), Wafw00fAdapter(), GobusterAdapter(),
    ):
        reg.register(adapter)
    return reg


def profile_tool_names(profile: Dict[str, Any]) -> List[str]:
    return [str(t) for t in (profile.get("tools") or [])]


def run_scan(
    target: str,
    profile_name: str,
    config_mgr: ConfigManager,
    base_dir: Path,
    registry: ToolRegistry | None = None,
) -> Dict[str, Any]:
    """Run a profile scan and return a summary dict (also stored on disk)."""
    registry = registry or build_registry()
    profile = config_mgr.get_profile(profile_name)
    if profile is None:
        raise ValueError(f"unknown profile '{profile_name}'")

    tool_names = profile_tool_names(profile)
    config = config_mgr.config
    config_tools = config.get("tools") or {}
    scan_cfg = config.get("scan") or {}

    scope = ScanScope(
        target=target,
        allowed_subdomains=bool(scan_cfg.get("allowed_subdomains", True)),
        timeout=int(scan_cfg.get("timeout", 300)),
    )

    adapters = registry.for_profile(tool_names, config_tools)
    missing = [n for n in tool_names if n not in {a.name for a in adapters}
               and config_tools.get(n, {}).get("enabled", True) is True]

    storage = ScanStorage.create(base_dir=base_dir)
    storage.save_manifest(
        {
            "scan_id": storage.id,
            "target": target,
            "profile": profile_name,
            "tools_requested": tool_names,
            "tools_enabled": [a.name for a in adapters],
            "tools_missing_adapter": missing,
            "scope": scope.model_dump(),
        }
    )

    scheduler = Scheduler(max_concurrency=int(scan_cfg.get("max_concurrency", 5)))
    executor = SubprocessExecutor()
    results = scheduler.run_tools(
        adapters, target, scope, config, executor, storage.results_dir
    )

    # Normalize findings
    from webscope.findings.classifier import FindingClassifier
    from webscope.findings.deduplicator import FindingDeduplicator

    classifier = FindingClassifier()
    deduplicator = FindingDeduplicator()
    all_findings = []
    for tool_name, res in results.items():
        if res.status == "completed":
            for obs in res.metadata.get("observations", []):
                finding = classifier.classify(tool_name, obs, target)
                if finding:
                    all_findings.append(finding)

    normalized_findings = deduplicator.deduplicate(all_findings)

    summary = build_summary(
        target=target,
        profile_name=profile_name,
        results=results,
        missing_adapters=missing,
        normalized_findings=normalized_findings,
    )

    # Generate reports
    from webscope.scan.report import ReportGenerator

    gen = ReportGenerator(storage.scan_dir / "reports")
    gen.generate(summary)

    return {"scan_id": storage.id, "storage": storage, "summary": summary, "results": results, "findings": [f.model_dump() for f in normalized_findings]}
