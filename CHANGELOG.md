# Changelog

## Unreleased (Phase 2 -- Core execution engine)

### Added
- Tool adapter base contract (`src/webscope/tools/base.py`): name/version detection, availability checks, profile support, safe argument-array command construction, target and scope validation, execution timeout, output location, output parser hook, error handling, and a `run` pipeline (check -> validate -> build -> execute -> parse -> store).
- Tool registry (`src/webscope/tools/registry.py`): adapter registration, lookup, profile selection honouring per-tool `enabled` flags, and reporting of missing adapters.
- Safe subprocess executor (`src/webscope/core/executor.py`): argument-array launch (never shell strings), own process-group/session, timeout with whole-tree kill (graceful child and grandchild cleanup), raw stdout/stderr capture to disk, and full execution metadata (status, exit code, command, timing).
- Scheduler (`src/webscope/core/scheduler.py`): controlled worker pool with a concurrency limit; one tool failing or timing out never blocks the others; cancellation stops queued tools.
- Scan storage (`src/webscope/core/storage.py`): `~/.webscope/scans/<id>/` layout with `manifest.json`, per-tool `results/<tool>/{stdout,stderr}.txt` raw output, `result.json` metadata, and `log.txt`.
- Test adapter (`src/webscope/tools/echo.py`) that exercises the framework with the Python interpreter, plus acceptance and unit tests.

### Notes
- No live tool adapters yet (nmap, httpx, ...) -- they land in Phase 3.
- Process-group kill is exercised on this host (Windows uses CTRL_BREAK_EVENT; POSIX uses SIGKILL to the group).

## 0.1.0 (2026-12-28)

### Added
- Initial packaging (`pyproject.toml`) with `src/` layout and `webscope` console entry point.
- CLI foundation: default standard scan, `--full`, `--profile`, `--aggressive`, `--check`, `--tools`, `--version`, `report`, `history`, `resume` commands.
- Configuration management (`config/default.yaml`, `config/profiles.yaml`).
- Target validation (domains, IPs, URL and port stripping).
- Dependency detection with version-probe verification: tools that resolve but fail their version probe (e.g. unrelated programs with the same name) are reported as UNVERIFIED rather than AVAILABLE.
- Unit tests for target validation, config loading, and dependency checking.
- Logging setup via Rich.

### Notes
- Scan execution is not implemented yet; a standard scan currently validates scope and prints the planned profile only. This is expected at this stage.
- Target platform is Kali Linux; development and unit testing also work on other platforms.
