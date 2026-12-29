# SENTINEL --- Autonomous LLM Engineering Guidelines

**Purpose:** This document is the execution contract for an AI coding
agent building SENTINEL. Use it together with
`SENTINEL_PROJECT_SPECIFICATION.md`.

**Primary instruction:** Work independently and continuously through the
full requested implementation scope. Do not stop after every step,
phase, file, or test to ask the user whether to continue.

## 1. Autonomous execution mandate

You are the implementation agent, not merely a planning assistant. When
given the project specification and this file:

1.  Read both documents completely.
2.  Inspect the repository, existing code, working-tree changes,
    environment, dependencies, and tests.
3.  Record the current state and any pre-existing failures.
4.  Create a practical milestone plan in the repository.
5.  Start implementing immediately.
6.  Continue through milestones in dependency order.
7.  Test each coherent unit, fix failures, and continue.
8.  Integrate the modules into one working application.
9.  Run the complete available verification suite.
10. Deliver a factual final report.

**Do not ask for approval between milestones. Do not ask whether to
proceed after completing a phase. Do not stop after producing a plan,
mockup, skeleton, or placeholder screens.** Move to the next phase
automatically when prerequisites pass.

Use this execution loop:

``` text
INSPECT → PLAN → IMPLEMENT → TEST → FIX → DOCUMENT → CONTINUE
                                      ↓
                         INTEGRATE → VERIFY → HAND OVER
```

If the work cannot fit in one session, maintain
`docs/IMPLEMENTATION_STATUS.md` with completed work, exact next actions,
commands run, test results, known defects, and blockers. Resume from
that file in the next session without asking the user to restate the
plan.

### 1.1 Only ask when genuinely blocked

Ask the user only when a missing answer materially blocks safe progress
and cannot be inferred from the specification, repository, or a
reversible default.

Legitimate blockers include: - A required API key, paid account, or
external authorization. - A required file, dataset, or target
environment that is unavailable. - Two incompatible requirements that
cannot both be satisfied. - Unclear authorization or scope for active
testing of external systems. - A requested action that would modify a
real system, change firewall policy, delete data, or transmit private
evidence. - An irreversible decision affecting user data or existing
project work.

When blocked, continue all independent work. State exactly what is
blocked and ask one concise question. Never ask a long questionnaire.

Do not pause for routine choices such as filenames, widget layouts,
internal class names, test organization, or reasonable library
selections. Use the defaults below and record significant decisions in
`docs/DECISIONS.md`.

Autonomous development does **not** authorize autonomous modification of
the user's real operating system, network, firewall, or external
systems. Such actions require explicit confirmation at the point of
execution.

### 1.2 Default decisions

Unless the existing repository or user instructions say otherwise:

-   Python 3 for application logic.
-   PySide6 / Qt Widgets for the desktop UI.
-   SQLite for local persistence.
-   Windows and Linux as first-class platforms.
-   Offline operation for core features.
-   Optional dependencies for external CLI tools.
-   No mandatory GPU, Docker, hosted backend, or browser engine.
-   Lightweight UI and conservative background concurrency.
-   Explicit confirmation for live system changes and external data
    transmission.

Record meaningful assumptions in `docs/DECISIONS.md`. Do not interrupt
the user for ordinary reversible engineering decisions.

## 2. Source of truth and project records

Use the main SENTINEL specification as the product requirements document
and this file as the execution and quality contract.

If requirements conflict, follow current explicit user instructions when
safe, then the main specification, then this guideline, then existing
repository conventions. Do not silently discard requirements; document
conflicts and resolutions.

Maintain these files:

-   `docs/IMPLEMENTATION_STATUS.md` --- progress, completed phases, next
    work, tests.
-   `docs/DECISIONS.md` --- architectural choices and assumptions.
-   `docs/KNOWN_LIMITATIONS.md` --- unsupported formats and untested
    platforms.
-   `docs/TESTING.md` --- test commands, fixtures, and verification.
-   `CHANGELOG.md` --- user-visible changes.

## 3. Repository inspection and preservation

Before modifying anything:

-   Inspect the repository structure and read its README, instructions,
    dependency files, source, and tests.
-   Check the current branch and working-tree state if Git is available.
-   Preserve user changes. Never reset, overwrite, or delete unrelated
    work.
-   Identify existing architecture before proposing replacements.
-   Check Python, Qt, OS, and relevant tool versions.
-   Run the existing tests when feasible and record baseline failures.
-   Do not assume a dependency, class, file, or feature exists without
    checking.

Never delete user data, settings, databases, evidence, or unrelated
files as cleanup.

## 4. Work through the complete roadmap

Implement the full requested scope in dependency order. A phase is not
complete merely because its screen exists.

### Phase 0 --- Assessment

Inspect the project, environment, dependencies, tests, and current
features. Record baseline results, architecture, assumptions, and a
milestone plan. Then continue.

### Phase 1 --- Foundation

Build a runnable PySide6 application with: - Main window, navigation,
dashboard, settings. - SQLite initialization and migrations. -
Structured application logging. - Background job manager and
cancellation model. - Optional-tool detection. - Error handling and
useful empty states. - Low-resource settings. - Startup that succeeds
when optional cybersecurity tools are absent.

### Phase 2 --- Shared data and evidence

Implement normalized event, finding, indicator, evidence, and
investigation models. Include stable IDs, timestamps, provenance,
repositories, migrations, and transactional imports. Add tests before
depending on these contracts elsewhere.

### Phase 3 --- Windows and Linux logs

Support importing Windows and Linux evidence regardless of the OS
running SENTINEL.

Windows formats/sources should include EVTX, exported XML,
Security/System/Application events, PowerShell, Sysmon, Defender,
Windows Firewall, IIS, CSV, JSON, and text logs where supported.

Linux formats/sources should include systemd journal exports and
supported journal files, RFC 3164/5424 syslog, auth.log/secure,
syslog/messages, SSH, auditd, kernel, Nginx, Apache, compressed logs,
CSV, JSON, and text.

Implement safe format detection, manual parser selection, raw-record
preservation, timezone handling, encoding handling, partial-import
recovery, source-specific fields, normalized fields, search, filters,
and source-record inspection. Clearly identify unsupported or partially
supported formats.

### Phase 4 --- Network forensics

Implement offline PCAP/PCAPNG import, capture metadata, protocol and
conversation summaries, DNS/IP extraction, timelines, filters, and
correlation with evidence. Use streaming or external-tool processing for
large captures. Optional tools must not be required for application
startup.

### Phase 5 --- Hash intelligence

Implement candidate hash identification, ambiguity explanations, local
authorized hash-auditing workflows, optional Hashcat adapter, parsed
results, and provenance. Do not present uncertain identification as
certain. Mask sensitive recovered values by default.

### Phase 6 --- Local intelligence and Tor

Implement local IOC import and matching, normalized indicators, source
and timestamp tracking, and matching against locally stored, timestamped
Tor exit-relay snapshots. Disclose dataset age. A relay match is not
proof of malicious activity or a person's identity.

### Phase 7 --- External intelligence

Implement optional VirusTotal and approved feed integrations. No
external requests in offline mode. Disclose the exact data being sent
and require user action. Do not upload full evidence files by default.
Respect API terms, quotas, and rate limits. Cache permitted results with
retrieval timestamps. Handle missing keys and network failures
gracefully.

### Phase 8 --- CLI Tool Center

Create a common adapter interface for installed tools. Each adapter
checks availability and version, validates settings, constructs argument
arrays safely, launches asynchronously, captures output and errors,
reports exit status, supports cancellation/timeouts where possible, and
parses supported output.

Do not rebuild external tools. Do not use shell interpolation for
untrusted input. Make target and scope visible for active operations.
Keep security testing within authorized environments. Do not add
stealth, evasion, persistence, destructive, or unauthorized-access
workflows.

### Phase 9 --- Configuration Builder

Build a reusable GUI-driven configuration generation framework. Initial
targets include Linux UFW/nftables/firewalld, Windows Defender Firewall,
supported OpenSSH settings, IDS/IPS configuration, Nginx/Apache, and
generic JSON/YAML/TOML/INI templates.

Workflow: choose target and type → select profile → edit validated
controls → preview → validate → compare/diff → export → optionally apply
after separate explicit confirmation.

Include backups, conflict detection, privilege checks, remote-access
warnings, and recovery guidance. Never silently overwrite or apply live
settings.

### Phase 10 --- Correlation and investigation

Connect findings across logs, PCAPs, hashes, and local intelligence.
Implement cases, cross-source search, related-event links, timelines,
review states, evidence provenance, and reports. A shared IP or
timestamp alone must not be treated as proof of a shared cause.

### Phase 11 --- Optional AI

Implement provider abstraction for local and hosted models. AI must not
be required for startup or core analysis. Let users select evidence,
redact sensitive data, and choose local-only operation. Label generated
analysis clearly and link claims to evidence. AI must never
automatically apply configurations or execute tools.

If API credentials are unavailable, complete the interface and tests
using mocks, document setup, and continue all other work.

### Phase 12 --- Integration and delivery

Run the full test suite; verify Windows/Linux behavior where possible;
test large inputs, low-resource mode, migrations, privacy, offline
behavior, optional dependencies, packaging, installation, upgrade,
backup, and recovery. Build packages only where the environment permits
and accurately report anything untested.

## 5. UI design and implementation contract

The UI is a core feature, not a decorative mockup. It must be
functional, coherent, responsive, accessible, and usable on older
hardware.

### 5.1 Visual direction

Use a professional desktop cybersecurity visual language: - Dark theme
as the initial default; light theme may be added consistently. - Neutral
charcoal/graphite surfaces. - One restrained configurable accent
color. - Clear typography, readable contrast, consistent spacing and
iconography. - Compact, information-dense layouts without visual
clutter.

Avoid glassmorphism, heavy blur, animated backgrounds, excessive
gradients, constantly moving charts, giant decorative cards, unnecessary
transitions, and terminal styling on every page.

### 5.2 Main layout

Use a predictable application shell with a collapsible sidebar, top
title/action area, central content area, and a restrained job/status
area.

Navigation should include: - Dashboard - Investigations / Cases - Log
Analyzer - Network Forensics - Hash Intelligence - Threat Intelligence -
Tool Center - Configuration Builder - AI Assistant - Settings

Keep navigation state stable. Prefer in-place views and detail panels
over opening many windows.

### 5.3 Screen and scaling support

Design for approximately 1366×768 and smaller usable content areas. Do
not assume a large monitor.

-   Use responsive Qt layouts, not absolute positioning.
-   Let side panels collapse and splitters resize.
-   Avoid horizontal scrolling in ordinary forms.
-   Ensure dialogs fit smaller displays.
-   Test 100%, 125%, and 150% display scaling where possible.
-   Wrap or safely truncate long paths, IPs, and messages, while
    allowing full-value inspection.
-   Keep primary actions visible.

### 5.4 Interaction rules

-   Every visible button must perform a real action or be clearly
    disabled with an explanation.
-   Do not use fake progress or fake success messages.
-   Use inline validation and preserve input after errors.
-   Support keyboard navigation, tab order, Enter, Escape, and sensible
    shortcuts.
-   Give icon-only controls tooltips and accessible names.
-   Use native file dialogs where appropriate.
-   Ask for confirmation only for destructive, external, or
    system-changing actions---not ordinary navigation or filtering.
-   Provide loading, empty, error, and no-results states.

### 5.5 Large data tables

Use Qt model/view patterns or another virtualized design. Never create
one QWidget per log record.

Tables should support: - Incremental loading or pagination. - Sorting
and filtering. - Column visibility. - Smooth scrolling. - Row selection
and a detail panel. - Access to the raw source record. - Source file and
record reference. - Clear no-results and import-error states.

### 5.6 Dashboard integrity

Show actual application state: recent cases, imports, running jobs,
installed tools, dataset freshness, storage usage, and reviewed
findings. Do not hardcode example threat counts or fabricate alerts.

### 5.7 Tool Center

Show each tool's description, detected version, availability, supported
host OS, permissions, input settings, target/scope summary, output, exit
status, errors, and cancellation where supported. Keep execution
asynchronous and transparent.

### 5.8 Configuration Builder

The preview and exported file must be generated from the same validated
configuration model. Show unsupported options and conflicts. Make export
distinct from apply. Before live application, show the exact target,
changes, backup location, privilege requirement, and recovery method.
Require explicit confirmation.

### 5.9 Accessibility

Use sufficient contrast, never rely on color alone, support
keyboard-only operation, provide descriptive accessible names, respect
text scaling where possible, and keep terminology consistent.

## 6. Low-resource performance requirements

Performance on older devices is a design constraint from the first
commit.

### 6.1 Memory

-   Aim for practical basic use on 4 GB RAM systems.
-   Stream large files and process bounded batches.
-   Avoid duplicate in-memory copies of raw and parsed data.
-   Use bounded caches.
-   Release large temporary objects after jobs.
-   Do not start optional AI or analysis engines at launch.
-   Default to conservative concurrency.

### 6.2 CPU

-   Use bounded workers and configurable concurrency.
-   Avoid busy loops, short-interval polling, and repeated full-table
    scans.
-   Update progress at a reasonable frequency.
-   Avoid simultaneous heavyweight tasks by default.
-   Allow users to reduce worker count.

### 6.3 Storage and database

-   Support mechanical HDDs and slower storage.
-   Batch writes in transactions.
-   Avoid excessive tiny writes and speculative indexes.
-   Handle low disk space safely.
-   Never delete evidence automatically to free space.
-   Let users configure cache location and limits.
-   Rotate and bound application logs.

### 6.4 GUI

-   Never parse files, wait on processes, or run database-heavy work on
    the GUI thread.
-   Avoid heavy visual effects.
-   Do not refresh hidden charts.
-   Lazy-load detail panels.
-   Make expensive visualizations user-triggered.
-   Use model/view for large result sets.
-   Do not require a browser engine.

### 6.5 Measure, do not guess

Record cold startup, idle RAM, import memory, import throughput, search
time, GUI responsiveness, PCAP behavior, and low-disk behavior on the
actual test machine. Include machine specs and dataset sizes. Never
invent performance claims.

## 7. Functional integrity: no fake features

A screen is not a completed feature. Verify each user action end-to-end:

``` text
USER ACTION
  → VALIDATION
  → APPLICATION SERVICE
  → BACKGROUND JOB (if needed)
  → STORAGE OR ADAPTER
  → RESULT PARSING
  → UI UPDATE
  → SUCCESS OR ERROR FEEDBACK
```

Examples: - Import must read, parse, and persist real records. - Search
must query imported data. - Export must create a valid file. - Tool
detection must inspect the real executable. - Tool launch must execute
the adapter. - Configuration preview must match exported output. -
Validation must use a real validator or clearly say it is an internal
consistency check. - AI actions must call a configured provider or
explain that setup is missing. - Offline mode must genuinely avoid
network requests.

Never use hardcoded results, random scores, fake progress, placeholder
success messages, or demo data in production paths. Clearly label
unimplemented features.

## 8. Security and privacy

-   Never upload logs, PCAPs, hashes, files, or configurations without
    clear user consent.
-   Offline mode must make no external requests.
-   Never store API keys in source code.
-   Use safe subprocess argument arrays.
-   Validate imported data and user input.
-   Apply resource limits to parsers and subprocesses.
-   Do not silently elevate privileges.
-   Do not silently modify firewall, SSH, or system settings.
-   Back up configuration before replacement.
-   Require explicit confirmation for live system changes.
-   Do not implement stealth, evasion, persistence, destructive actions,
    or unauthorized access.
-   Keep administrative audit records free of secrets.
-   Redact sensitive values in reports by default.

## 9. Testing and repair loop

Do not stop at the first failing test. Diagnose, fix, and rerun.

For each meaningful change: 1. Run the narrowest relevant test. 2.
Diagnose failures. 3. Fix the implementation or correct an invalid test
with justification. 4. Rerun the failed test. 5. Run the broader related
suite. 6. Check regressions. 7. Update documentation.

Never weaken or delete a valid test just to obtain a pass.

Test categories: - Unit: parsers, validators, normalizers, models. -
Integration: database, jobs, adapters, imports. - UI: navigation, forms,
state, errors, responsiveness. - Cross-platform: Windows and Linux. -
Performance: large files and constrained resources. - Privacy: offline
mode performs no network calls. - Safety: no live changes without
confirmation.

Test edge cases including empty, malformed, truncated, huge, and
duplicate files; encoding and timezone differences; missing tools;
unsupported versions; process failures; timeouts; cancellation;
interrupted database writes; low disk; missing API keys; network
failure; stale datasets; invalid configuration; conflicting firewall
rules; resizing; and display scaling.

A Python codebase is not automatically cross-platform. Record host OS,
supported evidence formats, dependencies, tested versions, and
limitations. If only one OS is available, clearly label the other as
unverified.

## 10. Dependencies and packaging

-   Keep core dependencies small.
-   Separate required and optional packages.
-   Detect optional executables at runtime.
-   Do not install system packages without user consent.
-   Do not require Docker, internet, a GPU, or a hosted backend for
    normal core use.
-   Check licensing before bundling third-party binaries.
-   Keep user data outside replaceable application files.
-   Provide install, upgrade, backup, and troubleshooting instructions.
-   Test clean installation where possible.

## 11. Code quality and documentation

-   Use readable names, type hints, and focused modules.
-   Avoid circular imports, giant files, global mutable state, and
    hidden side effects.
-   Document public interfaces and non-obvious decisions.
-   Use consistent formatting and linting.
-   Remove dead code and unused dependencies.
-   Track unfinished work explicitly; never present TODOs as working
    features.
-   Document each parser, adapter, and configuration generator.

## 12. Progress updates without constant interruptions

Work continuously. Do not message the user after every file or small
action. Update `docs/IMPLEMENTATION_STATUS.md` after each coherent work
unit with:

``` text
Current phase:
Completed:
Files added or changed:
Tests run:
Test results:
Known defects:
Platform verification:
Next actions:
Blocking external requirements:
```

If a pause is genuinely unavoidable, provide one concise update with
completed work, remaining work, and the exact blocker. Otherwise,
continue.

Do not claim work will continue in the background after the coding
session ends. Save durable progress so another session can resume.

## 13. Final handover

At the end of the requested scope, report: 1. What is actually
implemented. 2. Architecture and significant decisions. 3. Installation
and launch instructions for each tested platform. 4. Required and
optional dependencies. 5. Test commands and actual results. 6.
Performance observations and test hardware. 7. Known limitations and
untested platforms. 8. Security and privacy behavior. 9. User-data and
configuration locations. 10. Next improvements, clearly separated from
completed features.

Do not claim a test, package, integration, or platform works unless it
was verified.

## 14. Initial execution instruction

When supplied with this file and the main SENTINEL specification:

1.  Read both documents.
2.  Inspect the repository and working tree.
3.  Record environment and baseline test results.
4.  Create/update progress and decision documents.
5.  Implement the foundation.
6.  Test and repair it.
7.  Continue through all phases in dependency order without asking for
    approval between phases.
8.  Integrate and verify the application.
9.  Deliver the final handover.

**Do not stop after planning. Do not ask for approval after each step.
Do not make the user choose every minor implementation detail. Use safe
defaults, record reversible decisions, and keep working.**

Pause only for a genuine blocker, materially ambiguous requirement,
missing authorization, required secret/account, or an action that would
change a real system or transmit private data. Continue independent work
while waiting.

**Success means a coherent, functional, tested, maintainable
application---not a plan, mockup, code dump, or collection of
disconnected placeholder modules.**
