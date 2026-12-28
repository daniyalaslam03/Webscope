# WebScope --- Master Development Blueprint

**Project:** WebScope\
**Version target:** 1.0.0\
**Platform:** Kali Linux only\
**Language:** Python\
**Interface:** CLI\
**Development approach:** Phased, approval-based

------------------------------------------------------------------------

## 1. Mission

Build a practical, modular, multi-tool web security reconnaissance and
vulnerability assessment CLI.

WebScope must:

-   Accept domains and IP addresses.
-   Validate and enforce authorized scope.
-   Perform safe reconnaissance and security assessments.
-   Integrate established external security tools.
-   Collect raw evidence.
-   Normalize and correlate findings.
-   Classify severity and confidence separately.
-   Generate professional HTML, JSON and Markdown reports.
-   Provide remediation recommendations.
-   Maintain local scan history.

The priority is a working, dependable scanner. Do not build unnecessary
infrastructure.

## 2. Product principles

1.  Kali Linux is the only supported platform initially.
2.  CLI-first, with no web dashboard.
3.  Python is the main implementation language.
4.  Use established security tools instead of reinventing them.
5.  Keep the architecture modular but simple.
6.  Local-first operation.
7.  No cloud dependencies.
8.  No database initially.
9.  Preserve raw scanner evidence.
10. Never fabricate or overstate findings.
11. Strict authorized-scope enforcement.
12. Every feature must be tested.

## 3. Command-line experience

Implement the following commands:

  ------------------------------------------------------------------------------
  Command                                    Purpose
  ------------------------------------------ -----------------------------------
  `webscope example.com`                     Standard scan

  `webscope --full example.com`              All configured safe checks

  `webscope --profile passive example.com`   Passive reconnaissance

  `webscope --profile web example.com`       Web-focused assessment

  `webscope --profile network example.com`   Network and service assessment

  `webscope --aggressive example.com`        Additional explicitly authorized
                                             active checks

  `webscope --nmap "-p-" example.com`        Validated Nmap-specific arguments

  `webscope --tools`                         Show installed and missing tools

  `webscope --check`                         Check installation and dependencies

  `webscope report latest`                   Retrieve or display the latest
                                             report

  `webscope history`                         List previous scans

  `webscope resume <scan-id>`                Resume a safely resumable scan

  `webscope version`                         Display version information
  ------------------------------------------------------------------------------

Additional useful commands may include:

``` bash
webscope scan example.com
webscope scan example.com --output ./reports
webscope scan example.com --format html
webscope tools install-guide
```

The default command must be an alias for a standard scan. Users should
not have to type `scan` every time.

`--full` means every configured check permitted by the safe scanning
policy. It does not mean unrestricted or dangerous scanning. Aggressive
checks require a separate explicit opt-in and authorization.

## 4. Proposed tool arsenal

Evaluate and integrate these candidates:

  Tool                     Primary purpose
  ------------------------ ----------------------------------------------------------
  Nmap                     Network discovery, ports and service enumeration
  ProjectDiscovery httpx   HTTP probing and web metadata
  Subfinder                Passive subdomain discovery
  dnsx                     DNS resolution and record checks
  WhatWeb                  Web technology fingerprinting
  Nuclei                   Template-based vulnerability and misconfiguration checks
  Nikto                    Web server configuration assessment
  testssl.sh               TLS configuration assessment
  Gobuster                 Authorized directory and content discovery
  Feroxbuster              Authorized recursive content discovery
  Wafw00f                  Web application firewall fingerprinting
  SSLScan                  Additional TLS verification

These are candidates, not a requirement to install every tool regardless
of value. Before integration, verify:

-   Current maintenance and compatibility.
-   Installation method on Kali.
-   License and redistribution implications.
-   Output formats and parser feasibility.
-   Runtime and resource requirements.
-   Whether the tool duplicates another tool's function.

Aim for at least 10 useful integrations where technically feasible. Do
not add redundant tools merely to reach a number.

### Tool categories

-   Network discovery: Nmap.
-   HTTP reconnaissance: httpx.
-   Subdomain discovery: Subfinder and dnsx.
-   Fingerprinting: WhatWeb and Wafw00f.
-   Vulnerability checks: Nuclei.
-   Web configuration: Nikto.
-   TLS security: testssl.sh and SSLScan.
-   Content discovery: Gobuster and Feroxbuster.

Do not run every tool against every target. The scan controller must
select checks based on target type, profile, scope and discovered
services.

## 5. Scanning profiles

### Standard profile

-   Passive reconnaissance.
-   DNS checks.
-   HTTP probing.
-   Conservative network discovery.
-   Technology identification.
-   TLS configuration inspection.
-   Security header analysis.
-   Carefully selected low-impact vulnerability and misconfiguration
    checks.

### Full profile

-   All enabled standard checks.
-   Additional safe templates.
-   More complete service enumeration within configured limits.
-   Expanded evidence collection.

Full mode must remain within the safe scanning policy. It must not
silently enable aggressive checks.

### Aggressive profile

Only run after explicit user opt-in and authorization.

Potential checks include:

-   Authorized directory and file discovery.
-   Expanded port scanning.
-   More intensive service enumeration.
-   Additional active vulnerability checks.
-   Higher request volumes only within explicitly configured limits.

Aggressive mode must still respect scope, exclusions, rate limits and
safety restrictions.

### Prohibited behavior

Do not implement or automatically perform:

-   Exploitation.
-   Destructive testing.
-   Denial-of-service testing.
-   Password attacks.
-   Persistence operations.
-   Unauthorized data extraction.
-   Actions that bypass scope restrictions.

## 6. Authorization and scope control

Every scan must have a defined scope.

Support:

-   Target domain or IP.
-   Explicitly allowed subdomains.
-   Allowed IP ranges.
-   Excluded hosts and paths.
-   Permitted scan categories.
-   Request-rate limits.
-   Timeouts.
-   Maximum concurrency.
-   Authorization confirmation.

Requirements:

1.  Do not automatically scan discovered subdomains outside the approved
    scope.
2.  Resolve hostnames carefully and validate resolved addresses against
    scope.
3.  Re-check scope before executing each tool against each asset.
4.  Prevent redirects from escaping the approved scope.
5.  Do not allow tool-specific arguments to bypass scope controls.
6.  Keep an audit record of the scope and authorization confirmation
    used for each scan.
7.  Stop or skip checks when scope cannot be established safely.

## 7. Internal architecture

Use a small number of components with clear responsibilities:

-   CLI interface.
-   Scan controller.
-   Scope manager.
-   Configuration manager.
-   Tool registry.
-   Tool adapters.
-   Execution engine.
-   Result parsers.
-   Finding models.
-   Classification and deduplication.
-   Report generator.
-   Logging and local storage.

### Proposed technology stack

  Component                    Technology
  ---------------------------- -------------------------------
  Programming language         Python
  CLI                          Typer
  Terminal interface           Rich
  Validation and data models   Pydantic
  Configuration                YAML
  Process execution            Python subprocess
  Concurrency                  asyncio or controlled workers
  Testing                      pytest
  Packaging                    pyproject.toml
  Report generation            Jinja2 with HTML/CSS
  Initial storage              Local JSON files

Do not introduce FastAPI, React, PostgreSQL, cloud services, a web
dashboard or an agent framework in v1. Add infrastructure only if a
demonstrated requirement justifies it and the user approves it.

## 8. Repository structure

Use this as the intended structure. First inspect the existing
repository and adapt it. Do not blindly create duplicate files or empty
modules.

``` text
WebScope/
├── README.md
├── LICENSE
├── pyproject.toml
├── .gitignore
├── plan.md
├── CHANGELOG.md
├── config/
│   ├── default.yaml
│   ├── profiles.yaml
│   └── tool_settings.yaml
├── src/
│   └── webscope/
│       ├── __init__.py
│       ├── main.py
│       ├── cli.py
│       ├── core/
│       │   ├── controller.py
│       │   ├── scope.py
│       │   ├── scheduler.py
│       │   ├── executor.py
│       │   └── config.py
│       ├── tools/
│       │   ├── base.py
│       │   ├── registry.py
│       │   └── adapters for selected tools
│       ├── parsers/
│       │   └── base.py
│       ├── findings/
│       │   ├── models.py
│       │   ├── classifier.py
│       │   ├── deduplicator.py
│       │   └── validator.py
│       ├── reporting/
│       │   ├── generator.py
│       │   ├── html.py
│       │   ├── json.py
│       │   ├── markdown.py
│       │   └── templates/
│       └── utils/
│           ├── logging.py
│           ├── paths.py
│           └── version.py
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fixtures/
│   └── conftest.py
├── docs/
│   ├── INSTALLATION.md
│   ├── USAGE.md
│   ├── SECURITY.md
│   ├── ARCHITECTURE.md
│   └── TOOLS.md
└── reports/
    └── .gitkeep
```

Only create an adapter after its integration is selected and scheduled.
Keep the actual implementation proportional to the feature.

## 9. Tool adapter contract

Every integrated tool adapter must provide:

1.  Tool name and version detection.
2.  Availability and installation checks.
3.  Supported scan profiles.
4.  Safe command construction.
5.  Target and scope validation.
6.  Execution timeout.
7.  Output format and output location.
8.  Output parser.
9.  Error handling.
10. Conversion into normalized observations or findings.

### Execution lifecycle

``` text
Check tool availability
        |
Validate target and scope
        |
Build safe argument list
        |
Execute tool without shell interpolation
        |
Capture stdout, stderr and exit status
        |
Save raw output
        |
Parse structured results
        |
Normalize observations
        |
Store results and execution metadata
```

Engineering requirements:

-   Use argument arrays, not shell command strings.
-   Never interpolate untrusted input into a shell command.
-   Validate tool-specific arguments against an explicit allowlist.
-   Apply subprocess timeouts and process-group cleanup.
-   Avoid blocking unrelated checks when one tool fails.
-   Capture tool versions and execution metadata.
-   Preserve raw outputs for verification.
-   Never silently discard parser errors.
-   Do not assume that a zero exit code means the scan was complete or
    successful.

Missing tools must produce actionable warnings rather than crashing the
entire application.

## 10. Findings and vulnerability system

All tool output must be converted into a consistent finding model.

Required fields:

  Field         Purpose
  ------------- --------------------------------------------
  ID            Unique finding identifier
  Title         Short issue name
  Severity      Critical, High, Medium, Low, Informational
  Confidence    Confirmed, High, Medium, Low
  Status        Confirmed, Potential, Needs review
  Asset         Affected domain, host, port or URL
  Category      TLS, DNS, HTTP, network or application
  Description   Explanation of the observation
  Evidence      Actual observed output
  Impact        Potential security consequences
  Remediation   Suggested corrective action
  References    Relevant CVE, CWE or documentation
  Source        Scanner that identified the issue
  Timestamp     Time of observation

### Classification rules

Severity and confidence are separate concepts.

Examples:

-   A scanner reports a potentially outdated version: potential finding.
-   A version is identified, but vulnerability applicability is unknown:
    needs review.
-   A safe verification confirms a specific security misconfiguration:
    confirmed finding.

A CVE match based only on a banner must not automatically become a
confirmed vulnerability.

### Deduplication and correlation

-   Correlate observations about the same asset and issue.
-   Preserve each contributing scanner's evidence.
-   Avoid duplicate findings.
-   Do not merge unrelated issues merely because they share a port or
    service.
-   Record uncertainty when correlation is ambiguous.

### Verification

Check that:

-   The target was reachable.
-   Evidence belongs to the correct asset.
-   The finding is within scope.
-   The result is current.
-   The scanner output supports the claim.
-   The observation is not a duplicate.

Do not use exploitation to prove findings.

## 11. Reporting system

Generate three formats:

-   `report.html` --- primary human-readable report.
-   `report.json` --- structured machine-readable output.
-   `report.md` --- portable, editable report.

Every report must include:

1.  Executive summary.
2.  Target and authorized scope.
3.  Assessment date and duration.
4.  Tools used and versions.
5.  Scan coverage and limitations.
6.  Severity summary.
7.  Findings grouped by severity.
8.  Detailed evidence.
9.  Business and security impact.
10. Recommended remediation.
11. References.
12. Assessment methodology.
13. Appendix with raw evidence references.

### Finding presentation

Each finding should clearly state:

-   What was observed.
-   Where it was observed.
-   Why it may matter.
-   Evidence supporting the observation.
-   Confidence and verification status.
-   Recommended remediation.
-   How to verify the fix.

Escape untrusted scanner output when rendering HTML. Do not allow
target-controlled content to inject scripts or markup into reports.

### Email-ready remediation summary

Generate a separate copyable summary containing:

-   Professional subject line.
-   Short introduction.
-   Affected assets.
-   Prioritized findings.
-   Evidence references.
-   Recommended fixes.
-   Offer of retesting.

Do not automatically email third parties.

## 12. Local storage and scan history

Use `~/.webscope/` for configuration, scan records and logs.

Example:

``` text
~/.webscope/
├── config/
├── scans/
│   ├── scan-2026-001/
│   │   ├── metadata.json
│   │   ├── scope.json
│   │   ├── findings.json
│   │   ├── results/
│   │   │   ├── nmap/
│   │   │   ├── httpx/
│   │   │   └── nuclei/
│   │   └── reports/
│   │       ├── report.html
│   │       ├── report.json
│   │       └── report.md
│   └── scan-2026-002/
└── logs/
```

Support:

-   Scan history.
-   Previous scan retrieval.
-   Comparison between scans.
-   Report export.
-   Safe resumption where possible.
-   Retention and cleanup controls.

Keep raw output separate from normalized findings. Store sensitive scan
data locally by default and use restrictive file permissions.

## 13. Performance and reliability

-   Run independent checks concurrently.
-   Define per-tool timeouts.
-   Use configurable concurrency limits.
-   Avoid duplicate scans against the same asset.
-   Respect rate limits.
-   Support cancellation.
-   Clean up child processes on cancellation.
-   Continue when an individual scanner fails.
-   Provide clear progress updates.
-   Keep resource usage reasonable on a Kali VM.
-   Respect tool dependencies and discovered services.
-   Do not trade scope enforcement or evidence quality for speed.

## 14. Terminal experience

The intended interface should be clear and concise:

``` text
$ webscope example.com

 WebScope v0.1.0

 Target: example.com
 Profile: Standard
 Scope: Validated

 [1/6] DNS reconnaissance       COMPLETE
 [2/6] HTTP reconnaissance     COMPLETE
 [3/6] Network discovery       COMPLETE
 [4/6] Technology detection    COMPLETE
 [5/6] TLS assessment          COMPLETE
 [6/6] Vulnerability checks    COMPLETE

 Scan completed

 Findings:
 Critical       0
 High           1
 Medium         3
 Low            2
 Informational  5

 Reports:
 HTML     ~/.webscope/scans/.../report.html
 JSON     ~/.webscope/scans/.../report.json
 Markdown ~/.webscope/scans/.../report.md

 Additional authorized active checks are available.
 Review authorization and use --aggressive to run them.
```

This is an illustrative interface only. Do not hardcode sample findings
or claim scan results that were not produced.

## 15. Testing strategy

Use pytest and test at three levels.

### Unit tests

-   Target validation.
-   Scope validation.
-   Command construction.
-   Finding normalization.
-   Severity and confidence classification.
-   Deduplication.
-   Report generation.
-   Configuration parsing.

### Integration tests

-   Individual tool adapters.
-   Tool availability checks.
-   Parsing representative real tool outputs.
-   Timeout handling.
-   Missing dependencies.
-   Failed processes.
-   Cancellation.
-   Concurrent execution.

### End-to-end tests

Use a controlled lab target such as OWASP Juice Shop.

Verify:

-   A standard scan completes.
-   Findings are generated correctly.
-   Raw evidence is preserved.
-   Reports are readable and safe to render.
-   Repeated scans do not create unnecessary duplicates.
-   Out-of-scope assets are rejected.
-   Aggressive checks require explicit authorization.
-   One failed scanner does not destroy the assessment.

Automated tests must not depend on public websites being available. Use
fixtures and controlled local services wherever possible.

## 16. Development phases and acceptance criteria

### Phase 0 --- Repository audit and technical design

Tasks: - Inspect the entire repository and Git state. - Inspect the
actual Kali environment. - Identify Python and dependency
compatibility. - Inventory installed candidate tools. - Verify candidate
tool maintenance, licensing and output formats. - Identify overlaps and
recommend the initial integration order. - Finalize architecture and
dependencies. - Identify risks and unresolved decisions.

Deliverable: repository audit and approved technical design.

Acceptance: - No implementation changes without approval. - Findings are
based on actual inspection. - Proposed design is compatible with the
real environment.

### Phase 1 --- Working CLI foundation

Tasks: - Packaging and installation. - CLI commands. - Configuration
loading. - Logging. - Target validation. - Dependency detection. -
Version output.

Deliverable: installable CLI foundation.

Acceptance: - Installs in the intended Kali environment. - Help and
version commands work. - Invalid targets are rejected. - Missing
dependencies are reported clearly.

### Phase 2 --- Core execution engine

Tasks: - Tool adapter base contract. - Tool registry. - Safe subprocess
execution. - Timeouts and cancellation. - Scheduling and concurrency
limits. - Raw output storage. - Execution metadata and errors.

Deliverable: reliable execution framework.

Acceptance: - A test adapter runs successfully. - Timeouts and failures
are handled. - Child processes are cleaned up. - Raw output and metadata
are retained.

### Phase 3 --- First functional scanner

Tasks: - Integrate Nmap. - Integrate httpx. - Integrate Subfinder and
dnsx where appropriate. - Integrate initial technology detection. -
Implement standard scan orchestration. - Produce a real scan summary.

Deliverable: first complete working standard scan.

Acceptance: - Runs against an authorized lab target. - Produces actual
tool output. - Handles missing tools. - Enforces scope. - Does not
fabricate findings.

### Phase 4 --- Expanded scanning arsenal

Tasks: - Integrate selected Nuclei checks. - Integrate TLS assessment. -
Integrate selected web server checks. - Add remaining useful tool
adapters. - Implement profile-specific execution. - Validate output
parsers.

Deliverable: expanded multi-tool assessment.

Acceptance: - Each integrated adapter has tests. - Tool output is parsed
or preserved with an explicit unsupported-format warning. - Redundant
tools are justified or excluded.

### Phase 5 --- Findings and analysis engine

Tasks: - Normalized finding model. - Severity classification. -
Confidence classification. - Verification status. - Evidence
association. - Correlation and deduplication.

Deliverable: unified findings engine.

Acceptance: - Representative scanner outputs become normalized
records. - Severity and confidence are not conflated. - Unsupported
claims are not marked confirmed. - Source evidence remains traceable.

### Phase 6 --- Reporting engine

Tasks: - HTML report. - JSON report. - Markdown report. - Executive
summary. - Remediation recommendations. - Email-ready summary. - Safe
HTML escaping.

Deliverable: professional reports.

Acceptance: - All three formats are generated. - Reports contain
accurate scope and scan limitations. - Evidence links or references
resolve. - Untrusted output cannot inject executable HTML or scripts.

### Phase 7 --- Aggressive checks and scope enforcement

Tasks: - Explicit authorization flow. - Additional active checks. - Rate
and concurrency controls. - Exclusions. - Redirect and discovered-asset
scope enforcement. - Audit records.

Deliverable: controlled advanced scanning.

Acceptance: - Aggressive checks never run by default. - Out-of-scope
assets are blocked. - Limits are enforced. - Authorization is recorded.

### Phase 8 --- History and scan comparison

Tasks: - Scan history. - Report retrieval. - Scan comparison. -
Retention and cleanup. - Safe resumption where supported.

Deliverable: persistent local assessment records.

Acceptance: - Previous scans can be retrieved. - Comparisons distinguish
new, resolved and changed observations. - Cleanup does not delete
unrelated files. - Resumption does not repeat unsafe or out-of-scope
actions.

### Phase 9 --- Integration and quality assurance

Tasks: - Full unit test suite. - Integration tests. - End-to-end lab
tests. - Clean Kali installation test. - Performance and resource
checks. - Error and cancellation checks. - Security review.

Deliverable: release candidate.

Acceptance: - Critical tests pass. - Remaining failures are
documented. - No feature is represented as verified without evidence. -
Clean installation and documented workflows are validated.

### Phase 10 --- Documentation and release

Tasks: - README. - Installation guide. - Usage guide. - Architecture
documentation. - Tool documentation. - Security policy. - Changelog. -
Packaging and release instructions.

Deliverable: WebScope v1.0.0 release candidate and complete
documentation.

Acceptance: - Documentation matches the actual implementation. -
Installation instructions work on a clean supported Kali environment. -
Commands and examples have been tested. - Release limitations are
disclosed.

## 17. Claude Code operating rules

These rules apply throughout the project:

1.  Read the entire `plan.md` before implementation.
2.  Inspect the repository before making assumptions.
3.  Do not delete existing files without identifying their purpose and
    explaining the reason.
4.  Do not implement multiple phases at once.
5.  Complete, test and report one phase at a time.
6.  Stop and wait for explicit user approval before starting the next
    phase.
7.  Never claim a feature works unless it has actually been tested.
8.  Distinguish implemented, tested, partially tested and unverified
    functionality.
9.  Update documentation and progress logs after each phase.
10. Prefer simple working implementations over unnecessary abstractions.
11. Do not introduce unapproved infrastructure.
12. Keep the project compatible with Kali Linux.
13. Never weaken scope restrictions for performance.
14. Do not commit or push to GitHub without user approval.
15. Do not silently change the product requirements or command behavior.

### Mandatory phase completion report

At the end of each phase, report:

1.  **Completed:** What was implemented.
2.  **Changed files:** Every added, modified or removed file.
3.  **Tests:** Exact commands and tests performed.
4.  **Results:** Passed and failed tests.
5.  **Environment:** Kali compatibility and environment details.
6.  **Issues:** Remaining problems and blockers.
7.  **Not verified:** Features that have not been proven.
8.  **Next phase:** Proposed work and dependencies.

Then stop. Wait for explicit approval.

## 18. WebScope v1.0 release checklist

-   [ ] Clean Kali installation succeeds.
-   [ ] CLI commands work as documented.
-   [ ] Standard scanning works against authorized targets.
-   [ ] Full safe scanning works.
-   [ ] At least 10 useful tool integrations are available where
    feasible.
-   [ ] Missing dependencies are detected gracefully.
-   [ ] Scanner output is parsed correctly.
-   [ ] Raw evidence is preserved.
-   [ ] Findings have defensible evidence and meaningful
    classifications.
-   [ ] Duplicate findings are handled.
-   [ ] Aggressive checks require explicit authorization.
-   [ ] Out-of-scope assets are excluded.
-   [ ] HTML reports work.
-   [ ] JSON reports work.
-   [ ] Markdown reports work.
-   [ ] Remediation recommendations are included.
-   [ ] Scan history works.
-   [ ] Cancellation and timeout handling work.
-   [ ] Unit, integration and end-to-end tests pass.
-   [ ] Documentation matches actual functionality.

------------------------------------------------------------------------

## Final development priority

**Working scanner → reliable findings → professional reports →
additional functionality.**

Do not reverse this order.

The first milestone is a real, tested scan by the end of Phase 3---not a
large collection of empty modules or infrastructure.
