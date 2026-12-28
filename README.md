# WebScope

Modular web security reconnaissance and vulnerability assessment CLI. WebScope orchestrates established external security tools (Nmap, httpx, Subfinder, dnsx, Nuclei, ...), enforces authorized scope, normalizes findings, and generates professional HTML, JSON, and Markdown reports.

**Status:** Phase 2 complete (core execution engine). See [plan.md](plan.md) for the full development blueprint.

## Requirements

- Python 3.9+ (3.14 tested in development)
- Kali Linux is the intended runtime platform; other platforms work for the CLI foundation
- Security tools (optional, checked at runtime): nmap, httpx, subfinder, dnsx, nuclei, nikto, testssl.sh, gobuster, feroxbuster, whatweb, wafw00f, sslscan

## Installation

```bash
pip install -e .
```

## Usage

```bash
webscope example.com            # standard scan
webscope --full example.com     # all configured safe checks
webscope --profile passive example.com
webscope --check                # show installed / missing / unverified tools
webscope --version
```

Run `webscope --check` first: missing tools produce clear status output rather than crashes.

## Execution framework (Phase 2)

The core engine that later tool adapters build on:

- `webscope/tools/base.py` -- adapter contract: safe argument-array command construction, availability + version checks, target/scope validation, timeout, output location, parser hook, and a `run` pipeline (check -> validate -> build -> execute -> parse -> store).
- `webscope/tools/registry.py` -- adapter registration, lookup, and profile selection honouring per-tool `enabled` flags.
- `webscope/core/executor.py` -- safe subprocess launch (argument arrays only, never shell strings), own process group/session, timeout with whole-tree kill, raw stdout/stderr capture, and execution metadata.
- `webscope/core/scheduler.py` -- controlled worker pool with a concurrency limit; one tool failing never blocks the others; cancellation stops queued tools.
- `webscope/core/storage.py` -- `~/.webscope/scans/<id>/` layout: `manifest.json`, per-tool raw output, `result.json` metadata, `log.txt`.

No live tool adapters are wired yet -- they land in Phase 3.

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests/
```

See [CHANGELOG.md](CHANGELOG.md) for release history and [docs/](docs/) (in progress) for detailed guides.
