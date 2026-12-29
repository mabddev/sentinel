# SENTINEL — Implementation Status

**Last updated:** 2026-12-28  
**Current version:** `0.1.0`  
**Repository:** https://github.com/mabddev/sentinel

This document tracks factual progress against every milestone in
[`SENTINEL_PROJECT_SPECIFICATION.md`](../SENTINEL_PROJECT_SPECIFICATION.md)
— separating what is **Done**, **Partial**, and **Remaining**.

---

## Summary Matrix

| Milestone | Backend | Desktop UI | Status |
|---|---|---|---|
| **1 — Foundation** | Done | Done | Complete |
| **2 — Evidence & Log Foundation** | Done (EVTX optional) | Done | Complete (optional `python-evtx` needed for binary `.evtx`) |
| **3 — Network & Intelligence** | Done (dedicated `intelligence` service, persisted `tor_matches`, opt-in VirusTotal enrichment; full IPv6/deeper PCAPNG remains) | Done (offline + opt-in enrichment) | Complete |
| **4 — Tool Adapters & Hash Auditing** | Done (15 adapters) | Done (dynamic forms) | Complete |
| **5 — Configuration Builder** | Done | Done | Complete |
| **6 — Correlation & Reports** | Done (PDF falls back to HTML without ReportLab/wkhtmltopdf) | Done | Mostly complete |
| **7 — AI & Plugin Ecosystem** | Done (live HTTP calls, redaction, safe manifest discovery; plugin execution intentionally metadata-only) | Done | Complete |
| **Packaging & Installers** | Done (`install.sh`, `install.ps1`, `install.bat`, `pyproject.toml`) | — | Linux verified; Windows/macOS scripts pending runtime test |

---

## Detailed Breakdown

### Milestone 1 — Foundation
- **Done:** Project layout (`src/sentinel`), `pyproject.toml` with `sentinel` CLI entrypoint & `python -m sentinel`, PySide6 `MainWindow` with 10-page sidebar & status bar, live `system`/`light`/`dark` theme switching, `ConfigService`, SQLite initialization & migrations (schema v3), `JobManager` (`QThreadPool` bounded concurrency + cooperative cancellation), rotating structured logging, low-resource settings, starts with zero optional tools.
- **Left:** Low-resource hardware benchmarking (4 GB RAM / dual-core startup & import throughput measurement); keyboard shortcut map across tabs; explicit unit tests for `EventBus` and `SettingsPanel` save/theme reload.

### Milestone 2 — Evidence and Log Foundation
- **Done:** `NormalizedEvent`, `Finding`, `EvidenceRecord` contracts; `ParserRegistry` with magic-byte/content/extension detection & streaming SHA-256; JSON/JSONL, CSV, plain-text, Syslog (RFC 3164/5424 incl. `.gz`), Windows Event XML, and graceful EVTX stub/adapter; `LogImporter` transactional persistence; **Log Analyzer UI** with background read-only import, parser override, non-destructive filter, raw/source-specific detail inspector, and Evidence provenance tab.
- **Left:** Full binary EVTX parsing verification with `python-evtx` installed; Windows Event Log live export guidance; automated cross-platform fixture tests running inside CI on Windows & macOS; pagination controls beyond the 5,000-row query cap for very large investigations.

### Milestone 3 — Network and Intelligence
- **Done:** Streaming stdlib `PcapParser` (classic PCAP + basic PCAPNG, no Scapy required), IP/domain extraction & validation (`extract_ips`, `extract_domains`, `normalize_ip`), SQLite schema **v4** for captures/conversations/DNS/Tor snapshots/IOC datasets/matches plus `tor_matches` and `vt_cache`; **Network Forensics UI** with async capture parsing, Conversations/DNS/Packets/Saved Captures tabs, and indicator extractor; dedicated `src/sentinel/modules/intelligence/` service (`IntelligenceService`, `VirusTotalAdapter`) decoupling imports/matching from the GUI; **Threat Intelligence UI** with Tor Matches tab and offline matching against stored events/conversations/DNS; optional opt-in VirusTotal enrichment with explicit consent, `SENTINEL_VT_KEY` env var, single-indicator transmission, local SQLite caching, rate limiting, and background execution off the GUI thread.
- **Left:** Full IPv6 & deeper PCAPNG block parsing (optional Scapy integration path).

### Milestone 4 — Tool Adapters and Hash Auditing
- **Done:** `BaseAdapter` contract (no shell interpolation, continuous pipe draining, stdout/stderr separation, timeout, cancellation, optional safe `cwd`), executable detection & per-tool version flags, `AdapterRegistry`; **15 adapters** (`HashcatAdapter`, `NmapAdapter`, `TSharkAdapter`, `JohnAdapter`, `YaraAdapter`, `ZeekAdapter`, `ClamscanAdapter`, `ExifToolAdapter`, `StringsAdapter`, `TcpdumpAdapter`, `JournalctlAdapter`, `BinwalkAdapter`, `OpenSSLAdapter`, `FileTypeAdapter`, `HashsumAdapter`); declarative `AdapterField` forms; probabilistic `identify_hash` / `identify_hashes` with ambiguity reporting; `HashAuditWorkflow` with explicit authorization & default redaction; **Tool Center UI** with dynamic validated forms, authorization confirmation, exact command preview, and async Run/Cancel; **Hash Intelligence UI**. Mock-executable integration tests cover `run()`, parsing, redaction, cancellation, and option-injection rejection.
- **Left:** Persisting tool run findings directly into the SQLite `findings` table from the UI; live integration tests against real `yara`/`zeek`/`clamscan` installations (not present on the test host).

### Milestone 5 — Configuration Builder
- **Done:** `ConfigGenerator` framework (`generate`, `validate`, `diff`, `backup`, `apply`, `compute_hash`), `UFWGenerator`, `NftablesGenerator` (UDP/TCP bug fixed), `FirewalldGenerator`, `WindowsFirewallGenerator`, `SSHConfigGenerator`; **Configuration Builder UI** with dynamic forms, preview, validation readout, unified diff, export, and backed-up apply behind explicit confirmation.
- **Done (follow-up):** `ConfigGenerator.rollback()` with same-directory and `.sentinel-backup-*` marker checks plus collision-safe microsecond backup names and non-destructive safety backup before restoring; Rollback action in the UI; `validators.py` enforcing strict port/zone/PowerShell display-name/CIDR validation; XML escaping (text + attributes) and `ElementTree` well-formedness checks in `FirewalldGenerator`; hardened UFW/nftables/Windows generators.
- **Left:** Additional generators (only after framework hardening).

### Milestone 6 — Correlation and Reports
- **Done:** `CorrelationEngine` with deterministic rules and fixed numeric severity ranking/sorting, `InvestigationTimeline`, `ReportExporter` (JSON, HTML-escaped HTML, PDF via optional `wkhtmltopdf`/`reportlab` with HTML fallback); **Investigations UI** with Findings table, manual finding creation, correlation clusters, filterable timeline, and report export.
- **Left:** Automated detection rules generating findings from imported events/PCAPs (currently findings are added manually or by tests); editing/reviewing/dismissing finding status (`new`/`reviewed`/`dismissed`/`confirmed`) in the UI; richer styled HTML report layout (tables separating observed facts from interpretations); optional evidence relationship view if performance permits.

### Milestone 7 — AI and Plugin Ecosystem
- **Done:** `AIProvider`, `AIProviderConfig`, `AIResponse`, `AIProviderRegistry`, `OpenAICompatibleProvider`, `OllamaProvider` (local-only flag + `/api/tags` check), consent & redaction flags; `PluginManifest`, `PluginInfo`, `PluginRegistry` with approval gating for `system_access`/`network`/`admin`/`root`; **AI Assistant & Plugins UI**.
- **Done (follow-up):** Live bounded HTTP JSON completion calls for OpenAI-compatible (`/chat/completions`) and local Ollama (`/api/chat`); `redact_sensitive_text` for IPs, emails, secrets, keys, usernames, and hashes with non-leaking summaries; consent gate before any request; local-only loopback guard for Ollama; provider configuration (endpoint/model/env-var) in the UI stored in memory only; AI generation moved off the GUI thread via `JobManager`; manifest-only plugin discovery from the user plugins directory with schema, size, platform, and compatibility validation plus permission approval gating. No third-party plugin code is imported or executed.
- **Left:** OS keyring integration for API credentials (current design uses env vars only, as permitted by spec section 15); optional provider-specific model listing UI; documented third-party plugin developer guide.

### Packaging, Distribution & QA
- **Done:** `pyproject.toml` console script (`sentinel`), `python -m sentinel`, `--version`/`--help`, POSIX `install.sh` (verified on Linux), Windows `install.ps1` + `install.bat`, GitHub Actions CI matrix, issue/PR templates, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`.
- **Left:** Runtime verification of `install.ps1`/`install.bat` on Windows and `install.sh` on macOS; standalone native bundles (PyInstaller / Briefcase / AppImage / MSI) if desired for users without Python; app icon asset referenced by `.desktop` entry and window icon.
