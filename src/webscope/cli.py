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
        console.print(f" Mode:    [bold red]Aggressive checks requested (Authorization required)[/bold red]")

    console.print("\n[dim]Execution framework ready (Phase 2). Live tool adapters land in Phase 3.[/dim]\n")

@app.command("report")
def report_cmd(
    action: str = typer.Argument("latest", help="Report action (e.g. latest, list)"),
):
    """Retrieve or display scan reports."""
    ws_dir = get_webscope_dir()
    console.print(f"Reports storage directory: [cyan]{ws_dir / 'scans'}[/cyan]")

@app.command("history")
def history_cmd():
    """List previous scans."""
    ws_dir = get_webscope_dir()
    console.print(f"Scan history directory: [cyan]{ws_dir / 'scans'}[/cyan]")
    console.print("[dim]No previous scans recorded yet.[/dim]")

@app.command("resume")
def resume_cmd(
    scan_id: str = typer.Argument(..., help="Scan ID to resume"),
):
    """Resume a safely resumable scan."""
    console.print(f"Attempting to resume scan: [cyan]{scan_id}[/cyan]")
