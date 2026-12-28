# Changelog

## 1.0.0 (2026-12-28)

### Added
- Complete v1.0.0 release (Phases 1-10): CLI foundation, core execution engine, 11 tool adapters, findings & analysis engine, multi-format reporting, scope enforcement, and documentation.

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
