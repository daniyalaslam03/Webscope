"""Build a real scan summary from tool results.

Only reports what the tools actually produced; nothing is fabricated.
"""

from typing import Any, Dict, List, Optional

from webscope.tools.base import ToolResult


def build_summary(
    target: str,
    profile_name: str,
    results: Dict[str, ToolResult],
    missing_adapters: List[str],
    normalized_findings: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    per_tool: Dict[str, Dict[str, Any]] = {}
    for name, res in results.items():
        entry = {
            "status": res.status,
            "exit_code": res.exit_code,
            "duration_seconds": res.duration_seconds,
            "error": res.error,
            "raw_output": res.stdout_path,
        }
        obs = res.metadata.get("observations")
        if obs:
            entry["observations"] = obs
        per_tool[name] = entry

    # Aggregate a few derived facts that the tools themselves emitted.
    hosts: List[Dict[str, Any]] = []
    open_ports: List[Dict[str, str]] = []
    subdomains: List[str] = []
    live_probes: List[Dict[str, Any]] = []
    technologies: List[str] = []
    nuclei_findings: List[Dict[str, Any]] = []
    nikto_findings: List[Dict[str, Any]] = []
    wafs: List[str] = []
    tls_grades: List[Dict[str, Any]] = []
    tls_weak: List[str] = []
    for res in results.values():
        for obs in res.metadata.get("observations", []) or []:
            if res.tool == "nmap":
                hosts.extend(obs.get("hosts", []))
                open_ports.extend(obs.get("open_ports", []))
            elif res.tool == "subfinder":
                subdomains.extend(obs.get("subdomains", []))
            elif res.tool == "httpx":
                live_probes.extend(obs.get("live", []))
            elif res.tool == "whatweb":
                technologies.extend(obs.get("technologies", []) or [])
            elif res.tool == "nuclei":
                nuclei_findings.extend(obs.get("findings", []))
            elif res.tool == "nikto":
                nikto_findings.extend(obs.get("findings", []))
            elif res.tool == "wafw00f":
                wafs.extend(obs.get("detected_wafs", []))
            elif res.tool == "testssl":
                tls_grades.append({"grade": obs.get("grade"), "weak": obs.get("weak_ciphers", []),
                                   "unsupported_format": obs.get("unsupported_format", False)})
            elif res.tool == "sslscan":
                tls_weak.extend(obs.get("weak_enabled", []))

    summary: Dict[str, Any] = {
        "target": target,
        "profile": profile_name,
        "tools": per_tool,
        "hosts": hosts,
        "open_ports": open_ports,
        "subdomains": sorted(set(subdomains)),
        "live_http": live_probes,
        "technologies": sorted(set(technologies)),
        "nuclei_findings": [f for f in nuclei_findings if not f.get("unsupported_format")],
        "nikto_findings": nikto_findings,
        "wafs": sorted(set(wafs)),
        "tls_grades": tls_grades,
        "tls_weak_protocols": tls_weak,
        "normalized_findings": [f.model_dump() if hasattr(f, "model_dump") else f for f in (normalized_findings or [])],
        "tools_missing_adapter": missing_adapters,
    }
    summary["overall"] = _overall(results, missing_adapters)
    return summary


def _overall(results: Dict[str, ToolResult], missing_adapters: List[str]) -> str:
    if not results:
        return "no tools scheduled"
    statuses = [r.status for r in results.values()]
    counts: Dict[str, int] = {}
    for s in statuses:
        counts[s] = counts.get(s, 0) + 1
    parts = [f"{k}={v}" for k, v in sorted(counts.items())]
    base = ", ".join(parts)
    if missing_adapters:
        base += f"; no adapter: {', '.join(missing_adapters)}"
    return base
