# SENTINEL --- Project Specification, AI Coding Rules & Development Guidelines

**Document type:** Project charter and coding-agent instruction file\
**Project status:** Initial specification\
**Target:** Cross-platform desktop application for Windows and Linux\
**Primary design goals:** Offline-first, modular, resource-efficient,
safe-by-default, extensible

------------------------------------------------------------------------

## 1. Project mission

Build **SENTINEL**, an offline-first desktop cybersecurity analysis,
investigation, tool-orchestration, and configuration platform.

SENTINEL should provide one consistent graphical workspace for:

1.  Analyzing Windows and Linux logs.
2.  Inspecting packet-capture files.
3.  Identifying and auditing hashes supplied by an authorized user.
4.  Comparing indicators against locally stored threat-intelligence
    datasets.
5.  Identifying IP addresses that match known Tor exit-relay snapshots.
6.  Integrating optional online services such as VirusTotal.
7.  Providing optional AI-assisted explanations and investigation
    summaries.
8.  Launching existing installed command-line tools through controlled
    adapters.
9.  Generating, validating, previewing, exporting, and---only after
    explicit confirmation---applying system configuration files.

SENTINEL is an orchestration and analysis application. It must not
rebuild, fork, or silently replace external tools when an installed
executable can be invoked through a documented adapter.

## 2. Non-negotiable product principles

-   **Offline-first:** Core parsing, analysis, searching, correlation,
    and report generation must work without internet access.
-   **Cross-platform:** The application must run on supported Windows
    and Linux systems. It must also analyze evidence collected from
    either platform, regardless of the platform on which SENTINEL is
    running.
-   **Low-resource:** The application must remain usable on older
    computers with limited RAM, older dual-core CPUs, integrated
    graphics, and mechanical hard drives.
-   **Modular:** Features must be separated into modules with documented
    interfaces.
-   **Safe-by-default:** Potentially disruptive actions must be disabled
    until the user explicitly reviews and confirms them.
-   **Evidence-based:** Findings must retain source references and
    distinguish observed facts from interpretations or AI-generated
    hypotheses.
-   **Privacy-conscious:** Never upload evidence, logs, packet captures,
    hashes, or configuration files to an external service without an
    explicit user action and clear disclosure.
-   **No hidden activity:** Do not silently run scans, change firewall
    rules, collect system data, or transmit information.
-   **Maintainable:** Prefer simple, readable, testable code over clever
    abstractions or premature optimization.

## 3. Target platforms and resource constraints

### 3.1 Operating systems

Initial targets:

-   Linux: Arch Linux, Debian/Ubuntu-based distributions, Fedora, and
    other mainstream distributions where dependencies are available.
-   Windows: Windows 10 and Windows 11, with older versions supported
    only where dependencies and security support permit.

Do not assume that a Linux distribution uses a particular package
manager or log layout. Detect available tools and capabilities at
runtime.

### 3.2 Low-end hardware requirements

Treat the following as an important design target:

-   4 GB RAM should be a practical minimum for basic log and
    configuration tasks.
-   6 GB RAM should support normal use of the core application and
    moderate investigations.
-   8 GB RAM or more is preferable for larger datasets and multiple
    concurrent tasks.
-   Older dual-core CPUs and integrated GPUs must remain supported.
-   No GPU is required for core features.
-   AI features must be optional and must not be required for
    application startup.
-   Large datasets must be processed incrementally instead of being
    loaded entirely into memory.

These are engineering targets, not guarantees for every workload.
Clearly document workload limits and provide graceful degradation.

### 3.3 Performance rules

-   Keep the GUI event thread free. Never perform parsing, database
    scans, subprocess waits, network requests, or large file operations
    on the GUI thread.
-   Use background workers and bounded concurrency.
-   Use streaming or chunked reads for large files.
-   Paginate tables and virtualize long result lists where practical.
-   Avoid loading complete PCAPs, EVTX files, or large logs into RAM.
-   Avoid expensive animations, blur effects, continuous background
    polling, and unnecessary graphical effects.
-   Prefer lightweight widgets and simple layouts.
-   Do not require a web browser engine for the main desktop UI.
-   Avoid starting every optional service at application launch.
-   Provide task cancellation and visible progress for long-running
    jobs.
-   Limit worker count based on available resources and user settings.
-   Use SQLite indexes carefully; avoid excessive indexes that slow
    imports.
-   Use bounded caches with configurable size limits.
-   Allow the user to choose a low-resource mode that reduces
    concurrency, caching, and background work.
-   Measure startup time, idle RAM, import throughput, and
    responsiveness on a low-end test machine.

## 4. Recommended technology choices

Use these as defaults, but document and justify any proposed change
before introducing a major dependency.

  -----------------------------------------------------------------------
  Area                    Preferred technology    Notes
  ----------------------- ----------------------- -----------------------
  Main language           Python 3                Broad ecosystem and
                                                  readable implementation

  Desktop GUI             PySide6 / Qt            Native desktop
                                                  application; no
                                                  browser-based shell

  Database                SQLite                  Local, serverless
                                                  storage

  Database layer          SQLAlchemy, if useful   Keep database access
                                                  isolated

  Data validation         Pydantic or dataclasses Avoid unnecessary
                                                  runtime overhead

  Packet parsing          Scapy and/or TShark     Do not require both for
                          adapters                every task

  EVTX parsing            python-evtx or another  Validate compatibility
                          maintained parser       and licensing

  Process management      QProcess or subprocess  Never build shell
                          with argument arrays    commands from untrusted
                                                  strings

  Tests                   pytest                  Include fixtures from
                                                  both operating systems

  Packaging               Platform-specific       Do not assume Linux
                          packaging               packaging works on
                                                  Windows
  -----------------------------------------------------------------------

Keep the dependency set small. Before adding a library, explain why the
standard library or an existing dependency is insufficient.

## 5. High-level architecture

Use a layered architecture:

``` text
SENTINEL
├── Application shell
│   ├── Main window
│   ├── Navigation
│   ├── Settings
│   └── Theme and accessibility
│
├── Core services
│   ├── Job manager
│   ├── Event bus
│   ├── Plugin registry
│   ├── Configuration service
│   ├── Permission and confirmation service
│   └── Audit trail
│
├── Analysis modules
│   ├── Hash intelligence
│   ├── Log analyzer
│   ├── Network forensics
│   ├── Tor relay matching
│   ├── Threat intelligence
│   └── Correlation engine
│
├── Configuration builder
│   ├── Firewall generators
│   ├── SSH configuration
│   ├── System security profiles
│   ├── IDS/IPS configuration
│   └── Web-server configuration
│
├── Tool adapters
│   ├── Hashcat adapter
│   ├── Hydra adapter
│   ├── Nmap adapter
│   ├── TShark adapter
│   └── Other optional tools
│
├── Integrations
│   ├── VirusTotal
│   └── AI providers
│
└── Storage
    ├── SQLite database
    ├── Evidence metadata
    ├── Local intelligence snapshots
    ├── User settings
    └── Reports
```

Keep the application core independent of individual analysis modules. A
missing optional tool or parser must not prevent the rest of SENTINEL
from starting.

## 6. Core data contracts

Define shared data models before implementing multiple modules. Do not
let each module invent incompatible representations.

### 6.1 Normalized event

Every supported log parser should produce a normalized event with fields
similar to:

``` json
{
  "timestamp": "2026-12-28T10:30:00Z",
  "platform": "windows",
  "source": "security",
  "event_type": "authentication",
  "event_id": "4625",
  "severity": "warning",
  "source_ip": "192.0.2.10",
  "destination_ip": null,
  "username": "example",
  "hostname": "WORKSTATION-01",
  "message": "Example event description",
  "raw_event": {},
  "source_file": "Security.evtx",
  "parser_name": "windows.evtx",
  "parser_version": "1.0"
}
```

The example is illustrative. Do not fabricate missing values. Use null
or an explicit unknown state.

### 6.2 Finding

A finding should contain:

-   Stable identifier.
-   Finding category.
-   Severity and confidence as separate fields.
-   Short title and explanation.
-   Related event, evidence, and indicator identifiers.
-   Source file and record reference.
-   Detection rule and rule version, if applicable.
-   Timestamp or time range.
-   Status such as new, reviewed, dismissed, or confirmed.
-   A clear distinction between observed data and inferred
    interpretation.

### 6.3 Evidence provenance

Every result must be traceable to its source. Preserve the original
input file, cryptographic file digest where appropriate, import time,
parser version, and record offsets or identifiers when available. Do not
modify original evidence files.

## 7. Log Analyzer requirements

The Log Analyzer must support Windows and Linux logs even when the
application runs on the opposite operating system.

### 7.1 Windows sources and formats

Plan parsers or import paths for:

-   Windows Event Log `.evtx`.
-   Exported event XML.
-   Windows Security events.
-   System and Application event channels.
-   PowerShell logs.
-   Sysmon events.
-   Windows Defender events.
-   Windows Firewall logs.
-   IIS W3C logs.
-   CSV, JSON, and plain-text exports.

Support useful event categories including authentication, account
changes, privilege changes, process execution, service changes, policy
changes, and firewall activity.

### 7.2 Linux sources and formats

Plan parsers or import paths for:

-   systemd journal exports and journal files where supported.
-   RFC 3164 and RFC 5424 syslog.
-   `auth.log` and `secure`.
-   `syslog` and `messages`.
-   SSH daemon logs.
-   auditd logs.
-   kernel messages.
-   Nginx and Apache logs.
-   Package-manager logs where useful.
-   CSV, JSON, plain-text, and compressed `.gz` files.

Do not assume that all Linux systems use systemd, rsyslog, the same file
paths, or the same log rotation policy.

### 7.3 Parser architecture

-   Use a parser registry based on file signature, extension, metadata,
    and safe content inspection.
-   Do not trust file extensions alone.
-   Provide a manual parser selection option when automatic detection is
    uncertain.
-   Unknown formats should be identified as unsupported or partially
    understood, not silently misparsed.
-   Parsers must be independently testable.
-   Preserve raw records and parser diagnostics.
-   Handle malformed records without aborting an entire import.
-   Support timezone selection and clearly display ambiguous timestamps.
-   Keep source-specific fields in addition to normalized fields.

### 7.4 Log analysis features

-   Search, filter, sort, and group events.
-   Extract IP addresses, hostnames, usernames, domains, and timestamps.
-   Identify repeated or unusual event patterns using transparent rules.
-   Correlate events from multiple files.
-   Build a timeline.
-   Export selected events and findings.
-   Let users inspect the original record behind every finding.

## 8. Network forensics

Support offline import and analysis of PCAP and PCAPNG files.

Features:

-   File metadata and capture time information.
-   Protocol and conversation summaries.
-   DNS query extraction.
-   Source and destination IP extraction.
-   Connection timelines.
-   Filtering and searching.
-   Correlation with imported logs and local indicators.
-   Optional TShark and Zeek adapters.

Do not load a whole large capture into memory. Use streaming, indexing,
or external-tool output where appropriate. Make it clear when capture
timestamps or packet visibility are incomplete.

## 9. Hash intelligence

Features:

-   Identify likely hash formats and show multiple candidates when
    ambiguous.
-   Explain that hash identification is probabilistic; length and
    character set alone may not uniquely identify an algorithm.
-   Support local, authorized password-audit workflows using
    user-provided hashes and wordlists.
-   Provide an adapter to an installed Hashcat executable where
    appropriate.
-   Show tool availability, version, status, and parsed results.
-   Never claim a hash has been identified or recovered without
    evidence.
-   Do not collect, extract, or test credentials from systems without
    authorization.
-   Do not store recovered secrets in reports by default. Redact or mask
    sensitive results unless the user deliberately chooses otherwise.

## 10. Tor relay and threat-intelligence matching

### 10.1 Tor relay matching

-   Maintain locally imported, timestamped Tor relay/exit-relay
    snapshots.
-   Match IP addresses extracted from logs and PCAPs against the
    selected snapshot.
-   Record the snapshot date and source.
-   Distinguish an exact match from a historical or stale match.
-   Explain that a match indicates an IP was listed as an exit relay in
    that dataset; it does not prove malicious activity or identify a
    person.
-   Offline analysis must use the most recently imported local snapshot
    and disclose its age.

### 10.2 Threat intelligence

-   Support local IOC lists and user-imported datasets.
-   Support IP addresses, domains, URLs where appropriate, and file
    hashes.
-   Normalize values before comparison.
-   Preserve source, confidence, first-seen, last-seen, and dataset
    timestamps when available.
-   Do not label an indicator malicious solely because it appears in one
    feed.
-   Provide optional VirusTotal enrichment.
-   Never upload a complete PCAP, log, or file automatically.
-   Before external lookups, disclose what data will be sent and obtain
    user confirmation.
-   Respect service API terms, quotas, and rate limits.
-   Cache permitted results with retrieval timestamps.

## 11. External CLI tool orchestration

SENTINEL should call existing installed tools; it should not rebuild or
silently bundle them.

Each adapter must implement a documented common interface:

-   Check executable availability.
-   Determine version and supported capabilities.
-   Validate configuration.
-   Construct an argument list without shell interpolation.
-   Start and monitor a process asynchronously.
-   Capture stdout and stderr separately.
-   Provide progress, exit code, cancellation, and error information.
-   Parse supported output formats into common findings.
-   Preserve raw output for review.
-   Enforce configured timeouts and resource limits.

### Safety requirements

-   Do not run commands assembled by concatenating untrusted user input.
-   Show the target, scope, and action before launching tools that
    interact with other systems.
-   Require explicit authorization and a defined scope for active
    testing.
-   Restrict credential-testing integrations to authorized, controlled
    environments.
-   Do not provide stealth, evasion, persistence, or unauthorized access
    workflows.
-   Do not silently disable host protections.
-   Tool execution must be visible, auditable, cancellable where
    possible, and off the GUI thread.
-   Missing tools must produce a helpful installation/configuration
    explanation, not an application crash.

## 12. Configuration Builder

The Configuration Builder generates configuration files from GUI
controls such as checkboxes, dropdowns, validated text fields, and
numeric inputs.

### 12.1 Initial generators

-   Linux firewall: UFW, nftables, firewalld.
-   Windows Defender Firewall.
-   OpenSSH client/server configuration for supported platforms.
-   Linux and Windows security-policy templates where supported.
-   Suricata and Snort configuration/rules.
-   Nginx and Apache configuration.
-   Generic JSON, YAML, TOML, and INI templates.

### 12.2 Required workflow

1.  Select the target platform and configuration type.
2.  Select a profile or start from an empty template.
3.  Adjust values through validated GUI controls.
4.  Generate a preview.
5.  Validate syntax and internal consistency.
6.  Show a human-readable diff against an existing configuration if one
    is supplied.
7.  Export the generated file.
8.  Optionally apply it only after a separate explicit confirmation.

### 12.3 Safety and recovery

-   Back up existing files before replacement.
-   Never overwrite a configuration silently.
-   Provide dry-run or validation-only mode where available.
-   Provide rollback instructions and recovery support.
-   Warn about rules that may interrupt remote access.
-   Do not apply settings automatically at startup.
-   Require appropriate administrator privileges only at the point where
    they are needed.
-   Keep generated files separate from live system files until the user
    confirms application.
-   Record what was generated and applied in the audit trail.

## 13. AI integration

AI is optional and must never be required for core application
functionality.

Define a provider interface so different providers can be added without
changing analysis modules.

Initial providers:

-   OpenAI-compatible API provider.
-   Other compatible hosted providers through explicit adapters.
-   Local Ollama provider.

AI may:

-   Explain selected findings.
-   Summarize an investigation.
-   Suggest questions for further manual review.
-   Explain configuration options.
-   Draft a report from selected evidence.
-   Identify possible relationships for a human to verify.

AI must not:

-   Invent evidence or event details.
-   silently upload files or secrets.
-   Automatically apply configuration changes.
-   Automatically execute commands based on generated suggestions.
-   Present a hypothesis as a confirmed incident.

Show which evidence was supplied to the provider. Require consent before
sending data externally. Offer redaction and local-only modes. Store the
provider, model, time, and selected evidence references for AI-generated
analysis.

## 14. User interface and experience

The interface should feel like a practical desktop application, not a
web dashboard wrapped in a desktop window.

Suggested main navigation:

-   Dashboard
-   Investigations
-   Log Analyzer
-   Network Forensics
-   Hash Intelligence
-   Threat Intelligence
-   Configuration Builder
-   Tool Center
-   AI Assistant
-   Settings

### UI rules

-   Use a consistent sidebar and a clear content area.
-   Keep common actions easy to find.
-   Prefer tables, filters, tabs, and concise detail panels over
    oversized cards.
-   Avoid unnecessary visual effects, animated backgrounds, blur, and
    excessive gradients.
-   Support keyboard navigation and sensible shortcuts.
-   Use readable text and scalable layouts.
-   Provide clear empty states, progress states, and error messages.
-   Keep long-running work responsive and cancellable.
-   Make destructive or system-changing actions visually distinct and
    require confirmation.
-   Do not make color the only way to communicate severity or status.
-   Respect system scaling and smaller display resolutions.
-   Do not assume a large monitor.

### Low-resource UI rules

-   Avoid continuously updating charts when they are not visible.
-   Do not refresh every panel on a fixed short interval.
-   Load large tables incrementally.
-   Do not render thousands of individual widgets for event rows.
-   Prefer Qt model/view patterns for large tables.
-   Make expensive visualizations user-triggered.
-   Allow users to disable charts and reduce UI effects.
-   Avoid embedding a full browser engine unless a clearly justified
    feature requires it.

## 15. Storage and privacy

Use SQLite for local metadata and investigation state.

-   Keep raw evidence in its original location unless the user
    explicitly chooses to copy it into an evidence store.
-   Store file paths, hashes, import metadata, and references in the
    database.
-   Use database migrations for schema changes.
-   Use transactions for imports and updates.
-   Handle database corruption and interrupted imports gracefully.
-   Provide export and backup options.
-   Do not store API keys in source code or plain-text project
    configuration.
-   Use the operating system's secure credential storage when available;
    otherwise explain the limitations and provide a safer alternative.
-   Provide a clear option to delete local cached intelligence and
    investigation data.
-   Never send telemetry by default.

## 16. Plugin and extension system

Modules should be independently discoverable and testable.

A plugin manifest should define:

-   Plugin identifier and version.
-   Display name and description.
-   Supported platforms.
-   Required and optional dependencies.
-   Required permissions/capabilities.
-   Input and output data types.
-   Entry point.
-   Compatibility version.

Do not load arbitrary plugins with elevated privileges. Clearly identify
third-party code, validate manifests, and require user approval before
enabling plugins with system access or network capabilities.

## 17. Testing strategy

Every feature must include tests before being considered complete.

### Required test categories

-   Unit tests for parsers, normalizers, validators, and adapters.
-   Fixture-based Windows and Linux log tests.
-   Tests for malformed, truncated, empty, and very large files.
-   Tests for timezone and encoding edge cases.
-   Cross-platform tests on Windows and Linux.
-   UI responsiveness tests for long-running jobs.
-   Database migration and interrupted-import tests.
-   Configuration generator tests.
-   Tests proving that missing optional dependencies do not break
    startup.
-   Tests for cancellation, timeouts, and process failures.
-   Privacy tests ensuring no network transmission occurs in offline
    mode.

Use sanitized sample data. Do not include real credentials, private
logs, or personal information in the repository.

## 18. Packaging and dependency management

-   Provide installation instructions for Windows and Linux.
-   Keep optional tools separate from mandatory Python dependencies.
-   Detect optional executables and show their versions.
-   Explain how to install missing dependencies using the user's
    platform/package manager.
-   Do not assume that the application can install system packages
    without consent.
-   Keep user settings, databases, and investigations outside the
    replaceable application installation directory.
-   Support application upgrades without destroying user data.
-   Document licenses and redistribution requirements for every bundled
    component.
-   Prefer calling system-installed tools over bundling duplicate
    copies.

## 19. Suggested repository layout

``` text
sentinel/
├── README.md
├── CONTRIBUTING.md
├── LICENSE
├── pyproject.toml
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DATA_MODEL.md
│   ├── SECURITY.md
│   ├── PERFORMANCE.md
│   └── DEVELOPMENT_ROADMAP.md
├── src/
│   └── sentinel/
│       ├── app.py
│       ├── core/
│       ├── gui/
│       ├── database/
│       ├── models/
│       ├── modules/
│       │   ├── logs/
│       │   ├── network/
│       │   ├── hashes/
│       │   ├── intelligence/
│       │   └── correlation/
│       ├── configuration_builder/
│       ├── adapters/
│       ├── integrations/
│       └── plugins/
├── tests/
│   ├── fixtures/
│   │   ├── windows/
│   │   └── linux/
│   ├── unit/
│   ├── integration/
│   └── ui/
└── packaging/
    ├── linux/
    └── windows/
```

Keep generated databases, caches, wordlists, imported evidence, and user
configuration out of the source tree and version control.

## 20. Development roadmap

Build in small, verifiable milestones.

### Milestone 1 --- Foundation

-   Create project skeleton.
-   Launch a minimal PySide6 window.
-   Add navigation and settings.
-   Add SQLite initialization and migrations.
-   Add background job manager.
-   Add structured logging.
-   Add low-resource settings.
-   Verify that the application starts without optional tools installed.

### Milestone 2 --- Evidence and log foundation

-   Define normalized event and finding models.
-   Implement parser registry.
-   Implement JSON, CSV, and plain-text imports.
-   Add initial Linux log parsers.
-   Add EVTX and Windows event XML parsing.
-   Add event search and source-record inspection.
-   Test Windows evidence on Linux and Linux evidence on Windows.

### Milestone 3 --- Network and intelligence

-   Add PCAP metadata and analysis.
-   Add IP/domain extraction.
-   Add local Tor relay snapshots.
-   Add local IOC matching.
-   Add optional VirusTotal enrichment with consent.

### Milestone 4 --- Tool adapters and hash auditing

-   Implement adapter contract.
-   Add executable detection and version checks.
-   Add a limited number of useful adapters.
-   Add hash-format identification.
-   Add authorized local hash-auditing workflow.
-   Test cancellation, errors, and missing dependencies.

### Milestone 5 --- Configuration Builder

-   Implement template and validation framework.
-   Add one Linux firewall generator.
-   Add Windows Firewall generator.
-   Add preview, diff, export, backup, and rollback guidance.
-   Add more generators only after the framework is tested.

### Milestone 6 --- Correlation and reports

-   Connect findings across modules.
-   Build investigation timeline.
-   Add evidence graph or relationship view only if performance permits.
-   Export HTML, JSON, and PDF reports.

### Milestone 7 --- AI and plugin ecosystem

-   Add AI provider interface.
-   Add local and hosted provider adapters.
-   Add explicit evidence selection and redaction.
-   Add plugin manifest and compatibility checks.
-   Document third-party plugin security.

## 21. Rules for the AI coding agent

The coding agent must follow these rules throughout development.

### Before coding

1.  Read this entire specification.
2.  Inspect the existing repository before changing anything.
3.  Identify the current milestone and the requested task.
4.  Check the installed Python and Qt versions and the project's
    existing dependencies.
5.  Propose a short implementation plan for non-trivial changes.
6.  Identify cross-platform implications and low-resource implications.
7.  Do not assume that a file, class, dependency, or feature exists
    without checking.

### While coding

1.  Implement only the requested milestone or task; do not build the
    entire roadmap in one change.
2.  Keep modules small and responsibilities clear.
3.  Use type hints and meaningful names.
4.  Add docstrings for public interfaces and non-obvious behavior.
5.  Avoid giant files, circular imports, global mutable state, and
    hidden side effects.
6.  Keep GUI operations separate from parsing, storage, and process
    management.
7.  Never block the GUI thread.
8.  Use bounded background concurrency.
9.  Avoid unnecessary dependencies.
10. Use safe subprocess argument arrays; do not use shell execution for
    user-controlled arguments.
11. Validate all imported data and user-provided configuration.
12. Preserve raw evidence and provenance.
13. Do not silently change user settings, system configuration, or
    existing files.
14. Do not add telemetry or automatic external requests.
15. Do not put credentials, API keys, or private sample data in source
    control.
16. Do not claim that a feature works on Windows or Linux until it has
    been tested or its untested status is clearly stated.
17. Do not use placeholder implementations while presenting a feature as
    complete.
18. Add tests with each meaningful feature.

### Before finishing a task

1.  Run relevant tests.
2.  Run formatting, linting, and type checks if configured.
3.  Check imports and startup behavior.
4.  Check that optional dependencies remain optional.
5.  Check for GUI blocking operations.
6.  Check memory behavior on large inputs.
7.  Summarize files changed and design decisions.
8.  State tests run and their actual results.
9.  List known limitations and untested platforms.
10. Give the exact next milestone.

### Prohibited shortcuts

-   Do not rewrite existing third-party CLI tools.
-   Do not silently replace libraries or frameworks.
-   Do not add a complex microservice architecture.
-   Do not require Docker for normal desktop operation.
-   Do not require internet access for core functionality.
-   Do not load entire large evidence files into memory.
-   Do not execute generated firewall or system configurations
    automatically.
-   Do not automatically submit evidence to VirusTotal or AI services.
-   Do not treat AI output as verified security evidence.
-   Do not implement stealth, persistence, evasion, unauthorized access,
    or destructive actions.

## 22. Definition of done

A feature is complete only when:

-   Its purpose and limitations are documented.
-   Its inputs are validated.
-   Errors are handled without crashing the application.
-   It does not block the GUI.
-   It has automated tests.
-   It preserves evidence provenance where relevant.
-   It works offline if it is specified as an offline feature.
-   It does not require optional dependencies unless documented.
-   Its Windows/Linux compatibility has been tested or clearly
    qualified.
-   It has been considered against the low-resource requirements.
-   The UI makes its state and actions understandable.
-   Any system-changing action requires explicit user confirmation.

------------------------------------------------------------------------

# Initial instruction to the AI coding agent

You are the engineering agent for SENTINEL. Treat this document as the
project's governing specification.

**Do not immediately generate the entire application.**

Start by:

1.  Inspecting the repository and reporting what already exists.
2.  Identifying the available development environment and installed
    dependencies.
3.  Proposing a minimal architecture and a milestone-by-milestone plan
    consistent with this document.
4.  Identifying any conflicts between the current repository and this
    specification.
5.  Implementing only Milestone 1 after the plan is accepted, unless the
    project owner explicitly asks you to proceed directly.

The first deliverable should be a small, responsive, low-resource
PySide6 desktop shell with a navigation sidebar, a dashboard
placeholder, settings, SQLite initialization, structured application
logging, and a background job abstraction. It must start without
optional cybersecurity tools installed and must not perform system
changes.

**Prioritize correctness, maintainability, cross-platform behavior, and
performance on older hardware over visual effects or feature count.**
