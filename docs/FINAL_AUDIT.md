# Phase 0 — Repository Audit and Baseline

## Repository Structure
- `pyproject.toml`: Package configuration, dependencies (`typer`, `rich`, `pydantic`, `PyYAML`, `jinja2`), entrypoint `webscope = "webscope.main:app"`.
- `config/default.yaml`, `config/profiles.yaml`: Scan profiles (`standard`, `full`, `passive`, `web`, `network`) and tool settings.
- `src/webscope/`:
  - `main.py`, `cli.py`: Typer CLI entrypoint and command handlers (`--full`, `--profile`, `--aggressive`, `--check`, `--tools`, `--version`, `report`, `history`, `resume`).
  - `core/`: `controller.py`, `scope.py`, `scheduler.py`, `executor.py`, `validator.py`, `checker.py`, `config.py`, `storage.py`.
  - `tools/`: `base.py`, `registry.py`, `echo.py`, plus 11 tool adapters (`nmap`, `httpx`, `subfinder`, `dnsx`, `whatweb`, `nuclei`, `sslscan`, `testssl`, `nikto`, `wafw00f`, `gobuster`).
  - `findings/`: `models.py`, `classifier.py`, `deduplicator.py`.
  - `scan/`: `engine.py`, `summary.py`, `report.py`.
- `tests/unit/`: Comprehensive unit test suite (`test_validator.py`, `test_config.py`, `test_checker.py`, `test_executor.py`, `test_registry.py`, `test_storage.py`, `test_parsers.py`, `test_parsers_v2.py`, `test_findings.py`, `test_acceptance.py`).

## Existing Working Components
- Complete CLI command structure and target validation.
- Robust process-group timeout cleanup and argument-array subprocess execution.
- 11 fully functional tool adapters with grounded output parsers.
- Unified finding classification and deduplication engine.
- Jinja2 multi-format reporting (HTML, JSON, Markdown).
- 42/42 passing unit and integration tests.

## Confirmed Defects & Known Issues
1. **Aggressive Flag**: `--aggressive` is accepted by the CLI but requires explicit integration/prompting into the scan engine workflow.
2. **Profile Tool Separation**: `--full` currently includes standard safe checks; aggressive/intrusive tools must be strictly partitioned behind `--aggressive`.
3. **Report & History Placeholders**: `report` and `history` commands are basic placeholders and need fully functional implementations retrieving actual stored scans.
4. **Documentation**: Detailed documentation files under `docs/` need creation (`INSTALLATION.md`, `USAGE.md`, `SECURITY.md`, `TOOLS.md`).

## Recommended Minimal Fixes
1. Fully wire `--aggressive` authorization confirmation and prompt in CLI/engine.
2. Enhance `report` and `history` commands to display actual scan records from `~/.webscope/scans/`.
3. Create comprehensive documentation under `docs/`.
4. Run full test suite and prepare Kali VM release verification instructions.

## Current Git State
- Branch: `main`
- Commit: `440e3d5ad78b05c910457447210d85fae16eff02` ("final")
- Working tree: Clean
- Commits created: None
- Pushed: None
