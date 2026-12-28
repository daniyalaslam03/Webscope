# Security & Scope Policy

## Scope Enforcement
WebScope validates all targets against authorized scope definitions before scanning.

## Scan Modes
- **Standard**: Conservative reconnaissance, safe checks only.
- **Full**: Expanded safe enumeration (includes TLS analysis, web fingerprinting).
- **Aggressive**: Intrusive checks (directory brute-force, active vulnerability probing). *Requires explicit authorization confirmation.*

## Storage
All raw evidence, logs, and reports are stored locally under `~/.webscope/scans/`.
