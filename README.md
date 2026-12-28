# WebScope

Modular web security reconnaissance and vulnerability assessment CLI. WebScope orchestrates established external security tools (Nmap, httpx, Subfinder, dnsx, Nuclei, ...), enforces authorized scope, normalizes findings, and generates professional HTML, JSON, and Markdown reports.

**Status:** Phase 1 complete (working CLI foundation). See [plan.md](plan.md) for the full development blueprint.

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

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests/
```

See [CHANGELOG.md](CHANGELOG.md) for release history and [docs/](docs/) (in progress) for detailed guides.
