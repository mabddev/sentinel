# Changelog

All notable changes to SENTINEL are documented in this file.

## [Unreleased]

### Added
- Configuration Builder rollback button and `ConfigGenerator.rollback()` (same-directory/marker checks, collision-safe backups, safety backup before restore); strict validators for ports, zones, PowerShell display names, and CIDRs; XML-safe firewalld generation with well-formedness validation.
- Dedicated offline `IntelligenceService` (`src/sentinel/modules/intelligence/`) decoupling Tor/IOC imports and matching from the GUI; SQLite schema v4 persists Tor relay sightings in `tor_matches` with relay/snapshot references.
- Optional, strictly opt-in `VirusTotalAdapter` with explicit consent, `SENTINEL_VT_KEY` env var, single-indicator transmission, local SQLite cache (`vt_cache`), rate limiting, and background off-GUI-thread lookup.
- Live optional AI completions for OpenAI-compatible and local Ollama providers (off-GUI-thread via `JobManager`), with consent enforcement, sensitive-data redaction, in-memory endpoint/model/env-var configuration, and local-only loopback guard.
- Safe plugin manifest discovery from the user plugins directory with schema/platform/compatibility validation and permission approval gating (metadata-only; no third-party code execution).
- Expanded CLI tool ecosystem from 3 to **15 adapters**: added `john`, `yara`, `zeek`, `clamscan`, `exiftool`, `strings`, `tcpdump` (offline read-only), `journalctl` (read-only), `binwalk` (signature-only), `openssl x509`, `file`, and `sha256sum`/`sha1sum`/`md5sum`.
- Declarative `AdapterField` form specifications; Tool Center now builds validated forms dynamically for every adapter, shows authorization confirmation for active tools, and previews exact argv lists.
- Native PySide6 GUI panels for all 10 navigation modules (no placeholder pages remaining):
  - **Dashboard** with live SQLite counts, quick actions, and optional CLI tool readiness.
  - **Log Analyzer** with background read-only import, parser override, and Evidence provenance tab.
  - **Network Forensics** with streaming PCAP/PCAPNG import, Conversations/DNS/Packets/Saved Captures tabs, and IP/domain extractor.
  - **Hash Intelligence** with batch probabilistic format identification and authorized Hashcat audit UI.
  - **Threat Intelligence** with local Tor exit-relay & IOC dataset import and offline matching.
  - **Configuration Builder** with UFW, nftables, firewalld, Windows Defender Firewall, and OpenSSH forms, preview, validation, unified diff, export, and backed-up apply with confirmation.
  - **Tool Center** with adapter scanning, live argument-list preview, authorization checks, and async Run/Cancel.
  - **Investigations** with Findings table, manual finding entry, deterministic correlation clusters, chronological timeline, and HTML/JSON/PDF report export.
  - **AI Assistant & Plugins** with provider availability, explicit evidence selection, consent/redaction controls, hypothesis labeling, and plugin manifest table.
  - **Settings** with live `system`/`light`/`dark` theme switching, log level reconfiguration, and database path picker.
- Centralized calm slate Light/Dark/System QSS theme (`src/sentinel/gui/theme.py`) and shared widgets (`src/sentinel/gui/widgets.py`).
- Cross-platform isolated installers (`install.sh`, `install.ps1`, `install.bat`), `sentinel` CLI entrypoint, `python -m sentinel`, and `--version`/`--help` flags.
- GitHub Actions CI matrix (Linux, macOS, Windows), issue/PR templates, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/IMPLEMENTATION_STATUS.md`.

### Fixed
- `TSharkAdapter` no longer repeats `-T fields` per field; version detection now uses per-tool flags with a short timeout to avoid blocking the GUI thread.
- `BaseAdapter.run` drains stdout/stderr continuously to avoid pipe-buffer deadlocks and supports an explicit safe working directory.
- `NmapAdapter` now restricts scan types to non-evasive options and validates target/ports.
- `MainWindow` now honors `config.settings.database_path`.
- `LogViewer` non-destructive search filtering, missing `destination_ip` column, and startup error handling.
- `NftablesGenerator` using the parsed protocol instead of hardcoding `tcp`.
- `CorrelationEngine` numeric severity ranking and sorting.
- HTML escaping in `ReportExporter._render_html()`.
- Python 3.14+/3.15 deprecation warning in `parse_timestamp()` for yearless syslog timestamps.
- `pyproject.toml` SPDX license metadata (`setuptools>=77.0.0`).
- Test suite `QApplication` metadata isolation in `tests/conftest.py`.

## [0.1.0] - 2026-12-28
- Completed Milestones 1–7 core backend foundation, models, parsers, streaming PCAP parser, tool adapters, hash identification/audit workflow, config generators, correlation/timeline/report exporter, AI provider interfaces, and plugin manifest registry.
