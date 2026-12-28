# WebScope

Modular web security reconnaissance and vulnerability assessment CLI. WebScope orchestrates established external security tools (Nmap, httpx, Subfinder, dnsx, Nuclei, Nikto, testssl.sh, whatweb, wafw00f, sslscan, gobuster), enforces authorized scope, normalizes findings, and generates professional HTML, JSON, and Markdown reports.

**Status:** Phase 10 complete (v1.0.0 release ready). See [plan.md](plan.md) for the full development blueprint.

## Requirements

- Python 3.9+ (3.14 tested in development)
- Kali Linux (primary target platform)
- Security tools: nmap, httpx, subfinder, dnsx, nuclei, nikto, testssl.sh, gobuster, whatweb, wafw00f, sslscan

## Installation

```bash
pip install -e .
```

## Usage

```bash
webscope example.com            # standard scan
webscope --full example.com     # all configured safe checks
webscope --profile passive example.com
webscope --profile web example.com
webscope --profile network example.com
webscope --aggressive example.com # active checks with authorization
webscope --check                # show installed / missing / unverified tools
webscope report latest          # display latest report
webscope history                # list scan history
webscope --version
```

## Documentation & Architecture

See [plan.md](plan.md) for complete design specifications, tool contracts, finding classification rules, and reporting standards.

## Development & Testing

```bash
python -m pytest tests/
```
