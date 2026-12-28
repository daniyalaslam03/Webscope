import typer
from rich.console import Console
from rich.table import Table
from typing import Optional
from webscope import __version__
from webscope.core.config import ConfigManager
from webscope.core.validator import validate_target
from webscope.core.checker import DependencyChecker
from webscope.utils.logging import setup_logging, get_webscope_dir

app = typer.Typer(
    name="webscope",
    help="Modular web security reconnaissance and vulnerability assessment CLI",
    add_completion=False,
)
console = Console()

@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    target: Optional[str] = typer.Argument(None, help="Target domain or IP address"),
    full: bool = typer.Option(False, "--full", help="Run all configured safe checks"),
    profile: Optional[str] = typer.Option(None, "--profile", help="Scan profile (standard, full, passive, web, network)"),
    aggressive: bool = typer.Option(False, "--aggressive", help="Run additional explicitly authorized active checks"),
    tools_check: bool = typer.Option(False, "--tools", help="Show installed and missing tools"),
    check_env: bool = typer.Option(False, "--check", help="Check installation and dependencies"),
    version: bool = typer.Option(False, "--version", help="Display version information"),
    debug: bool = typer.Option(False, "--debug", help="Enable debug logging"),
):
    setup_logging(debug=debug)
    config_mgr = ConfigManager()

    if version:
        console.print(f"WebScope v{__version__}")
        raise typer.Exit()

    if tools_check or check_env:
        checker = DependencyChecker(config_mgr.get("tools", {}))
        results = checker.check_all()

        table = Table(title="WebScope Tool Dependencies")
        table.add_column("Tool", style="cyan")
        table.add_column("Status", style="bold")
        table.add_column("Version", style="green")
        table.add_column("Path / Message")

        status_styles = {"available": "[green]AVAILABLE[/green]", "missing": "[red]MISSING[/red]", "unverified": "[yellow]UNVERIFIED[/yellow]"}
        for tool_name in sorted(results):
            t = results[tool_name]
            table.add_row(tool_name, status_styles.get(t.status, t.status), t.version or "-", t.message or t.path or "")

        console.print(table)
        raise typer.Exit()

    if target is None:
        if ctx.invoked_subcommand is None:
            console.print("[bold red]Error:[/bold red] Missing target argument. Run [cyan]webscope --help[/cyan] for usage.")
            raise typer.Exit(1)
        return

    # Validate target
    try:
        validated_target = validate_target(target)
    except ValueError as e:
        console.print(f"[bold red]Scope Error:[/bold red] {e}")
        raise typer.Exit(1)

    chosen_profile = "full" if full else (profile or "standard")

    console.print(f"\n [bold blue]WebScope v{__version__}[/bold blue]\n")
    console.print(f" Target:  [cyan]{validated_target}[/cyan]")
    console.print(f" Profile: [green]{chosen_profile}[/green]")
    console.print(f" Scope:   [yellow]Validated (Safe checks only)[/yellow]")
    if aggressive:
        console.print("[bold red]WARNING: Aggressive mode requested.[/bold red] This runs intrusive checks and active enumeration.")
        confirmed = typer.confirm("Do you have explicit authorization to perform aggressive checks against this target?")
        if not confirmed:
            console.print("[yellow]Scan aborted by user.[/yellow]")
            raise typer.Exit(0)
        chosen_profile = "aggressive" if "aggressive" in config_mgr.profiles.get("profiles", {}) else chosen_profile
    console.print("\n[dim]Starting scan...[/dim]\n")

    from webscope.scan.engine import run_scan
    from webscope.utils.logging import get_webscope_dir

    try:
        outcome = run_scan(validated_target, chosen_profile, config_mgr, get_webscope_dir() / "scans")
    except Exception as exc:
        console.print(f"[bold red]Scan error:[/bold red] {exc}")
        raise typer.Exit(1)

    _render_summary(outcome["summary"])
    console.print(f"\n[dim]Scan {outcome['scan_id']} stored under [cyan]{outcome['storage'].scan_dir}[/cyan][/dim]")
    console.print(f"[dim]Run [cyan]webscope report {outcome['scan_id']}[/cyan] to view it again.[/dim]")


def _render_summary(summary):
    tools = summary.get("tools", {})
    status_style = {
        "completed": "[green]OK[/green]",
        "skipped": "[yellow]SKIPPED[/yellow]",
        "failed": "[red]FAILED[/red]",
        "timeout": "[red]TIMEOUT[/red]",
        "error": "[red]ERROR[/red]",
        "cancelled": "[yellow]CANCELLED[/yellow]",
    }

    table = Table(title=f"Scan Summary: {summary['target']} ({summary['profile']})")
    table.add_column("Tool", style="cyan")
    table.add_column("Status")
    table.add_column("Detail")
    for name, entry in tools.items():
        detail = entry.get("error") or _tool_detail(name, entry.get("observations"))
        table.add_row(name, status_style.get(entry["status"], entry["status"]), str(detail))
    console.print(table)

    if summary.get("open_ports"):
        ports = ", ".join(f"{p['port']}/{p.get('proto','tcp')}" for p in summary["open_ports"])
        console.print(f" [bold]Open ports:[/bold] {ports}")
    if summary.get("subdomains"):
        console.print(f" [bold]Subdomains found:[/bold] {len(summary['subdomains'])}")
    if summary.get("technologies"):
        console.print(f" [bold]Technologies:[/bold] {', '.join(summary['technologies'][:20])}")


def _tool_detail(name, observations):
    if not observations:
        return "-"
    last = observations[-1]
    if name == "nmap":
        open_n = len(last.get("open_ports", []))
        return f"{open_n} open port(s)"
    if name == "subfinder":
        return f"{last.get('count', 0)} subdomain(s)"
    if name == "httpx":
        live = last.get("live", [])
        return f"{len(live)} live host(s)"
    if name == "whatweb":
        tech = last.get("technologies", [])
        if not tech:
            tech = last.get("details", [])
        return ", ".join(tech[:5]) or "-"
    return f"{len(observations)} observation(s)"

@app.command("report")
def report_cmd(
    action: str = typer.Argument("latest", help="Report action (e.g. latest, list)"),
):
    """Retrieve or display scan reports."""
    ws_dir = get_webscope_dir()
    scans_dir = ws_dir / "scans"
    if not scans_dir.exists():
        console.print("[yellow]No scans found.[/yellow]")
        raise typer.Exit(0)

    dirs = [d for d in scans_dir.iterdir() if d.is_dir()]
    if not dirs:
        console.print("[yellow]No scans found.[/yellow]")
        raise typer.Exit(0)

    dirs.sort(key=lambda x: x.stat().st_mtime, reverse=True)
    target_dir = dirs[0] if action == "latest" else (scans_dir / action)
    if not target_dir.exists():
        console.print(f"[bold red]Error:[/bold red] Scan '{action}' not found.")
        raise typer.Exit(1)

    reports_dir = target_dir / "reports"
    html_report = reports_dir / "report.html"
    json_report = reports_dir / "report.json"
    md_report = reports_dir / "report.md"

    console.print(f"\n [bold blue]WebScope Report[/bold blue] (Scan: [cyan]{target_dir.name}[/cyan])\n")
    if html_report.exists():
        console.print(f" HTML:     [cyan]{html_report}[/cyan]")
    if json_report.exists():
        console.print(f" JSON:     [cyan]{json_report}[/cyan]")
    if md_report.exists():
        console.print(f" Markdown: [cyan]{md_report}[/cyan]")
    if not html_report.exists() and not json_report.exists() and not md_report.exists():
        console.print("[yellow]No report files generated in this scan directory.[/yellow]")

@app.command("history")
def history_cmd():
    """List previous scans."""
    ws_dir = get_webscope_dir()
    scans_dir = ws_dir / "scans"
    if not scans_dir.exists():
        console.print("[dim]No previous scans recorded yet.[/dim]")
        return

    dirs = [d for d in scans_dir.iterdir() if d.is_dir()]
    if not dirs:
        console.print("[dim]No previous scans recorded yet.[/dim]")
        return

    dirs.sort(key=lambda x: x.stat().st_mtime, reverse=True)
    table = Table(title="WebScope Scan History")
    table.add_column("Scan ID", style="cyan")
    table.add_column("Path", style="green")
    for d in dirs:
        table.add_row(d.name, str(d))
    console.print(table)

@app.command("resume")
def resume_cmd(
    scan_id: str = typer.Argument(..., help="Scan ID to resume"),
):
    """Resume a safely resumable scan."""
    console.print(f"Attempting to resume scan: [cyan]{scan_id}[/cyan]")
