# Changelog

All notable changes to SENTINEL are documented in this file.

## [0.6.0] - 2026-12-31

### Added
- **A fast log reader written in Rust** for every log format, and for choosing which events the rules must look at. On the logs of three clean Windows computers, checking 1.16 million events took about a fifth of the time. It gave the same findings as the Python code on all recordings compared. The Windows setup file contains it, and the install scripts add it where one is ready for your system. Without it, everything still works, only slower.
- Linux journal files (`.journal`) open on Windows and macOS too, with the fast reader.
- **Explain this** on every finding says in plain words what happened, why it matters, and what to do. **In plain words** does the same for a check of the computer and for an attack story. This needs no AI. If you have set up a provider, it can write the text again, after you agree to send it.
- **Type a question as a search:** "who failed to log in yesterday?" becomes a filter when you press Enter. An AI model can write harder ones, which you see before they are used.
- Filters accept alternatives, such as `4625|4771`.
- About 90 more checks for Windows logs: command lines, registry values, planted files, requests from other computers, and lookups of tunnel and file sharing sites. With only its own rules, SENTINEL now flags 69% of the attack recordings held back for testing, up from 61%. With the community rules it is 89%, up from 88%.

### Changed
- Kerberos tickets with old encryption are recognized however the log writes the number.
- Command lines made to slow down a rule no longer hold up a scan.

### Fixed
- Several Sigma rules that compare fields or registry values did not match Windows security logs.
- Addresses reserved for examples, as in the demo, were said to be inside your network.

## [0.5.0] - 2026-12-31

### Added
- **Check this computer** looks for signs of an attack in programs, autostart entries, connections, accounts, protection settings, and the logs of the last 7 days, on Windows and Linux, including web server logs and web shells. Remember a clean state, and later checks report what has changed. `sentinel --check-computer` does the same without a window.
- **Malware check** for this computer or any folder: known-malware hashes, disguised programs, ransom notes, macros, and scripts that hide what they do. It is not an antivirus and removes nothing.
- The full rule sets of the Sigma and Hayabusa projects, over 3,000 rules, in place of the 1,000 core Sigma rules. With them, SENTINEL flags 88% of the attack recordings held back for testing, up from 72%.
- About 40 more checks for Windows logs.
- Suricata alerts (`eve.json`) and Nmap results (`nmap -oX`) open like any other log. Alerts join the attack story, and risky open services are reported.
- **More logs, mainly on Linux:** the systemd journal, `auditd`, `wtmp` and `btmp`, IIS, Windows firewall, Zeek, and Docker logs; `.xz` and `.bz2` files; and the ISO dates of new Ubuntu and Debian versions. Live Monitor lists the logs of your computer and follows them.
- **What to do next** for every finding, with Windows and Linux commands to copy. SENTINEL never runs them.
- **Search everything** (Ctrl+K), and filters such as `user:root -cron after:2026-01-15` that you can save.
- **Verify evidence** checks that no file changed since it was opened. An activity record shows what was opened, reviewed, and exported, and whether an entry was altered.
- Two rules for unusual behaviour: a login from a new network or at an unusual hour, and a program that never ran before in a folder anyone can write to.
- **Logins** tab: who logged in from where, and how often it failed.
- Notes on findings, Base64 text shown in clear, events around a finding, and a layer for the ATT&CK Navigator.
- Your own AI providers, by address and key.
- Steps for a first investigation, keyboard shortcuts (F1), and error messages that say what to do. Window size, page, filters, and column widths are remembered.
- [How well SENTINEL detects](https://github.com/mabddev/sentinel/blob/master/docs/DETECTION.md), compared with Hayabusa and Chainsaw, and what it misses.

### Changed
- Detections and Log Analyzer show more of the list and fewer buttons.
- Checking an event against the rules is about four times faster with the same rules, so the larger rule set does not slow scans down.
- A program that could change another one, but did not, is now a medium finding. Installers do this too.
- The list of AI providers is shorter: OpenAI, Google Gemini, Anthropic Claude, and Ollama. Providers you had set up are kept.

### Fixed
- `access_log` and `error_log` were read as tables.
- Findings with a note are kept when evidence is scanned again.

### Removed
- **Tool Center.** Other tools are easier to run in their own terminal; open the results they save instead.
- The list of plugins, which never ran any.

## [0.4.0] - 2026-12-30

### Added
- **Web app** that scans logs and captures inside the browser, and a project website.
- `.evtx` files can be read without the compiled `evtx` package.
- Three new rules, for programs that gain administrator or SYSTEM rights, planted libraries and drivers, and unusual connections, and many more Windows techniques in the existing ones.
- **Add finding** on the Detections page records something you noticed yourself.
- Double-click an ATT&CK technique to see its findings.

### Changed
- Fewer pages and tabs:
  - Hash Intelligence is gone. **Find in text** on the Threat Intelligence page recognizes hash formats, and Hashcat runs from the Tool Center.
  - Threat list and Tor matches share one table, and so do the lists themselves.
  - DNS queries and web requests share one table.
  - All findings, including your own and those saved from tools, are on the Detections page. Exceptions are below the rules.
  - **Export report** is a button on the Investigations page.
  - Plugins moved to Settings.

## [0.3.0] - 2026-12-30

### Added
- **Attack story**: related findings joined into one timeline, in plain words. Also in reports and for the AI assistant.
- **Live Monitor**: watches Windows event logs and log files, with desktop alerts.
- **Online threat data without an account**: Tor relays, Spamhaus DROP, Feodo Tracker, Emerging Threats, CINS Army, and blocklist.de, plus lookups of addresses, domains, links, and hashes.
- **Sigma rules**, downloaded on first start or imported from files, and your own rules and exceptions.
- Eight new Windows rules, such as password theft, code injection, unusual parent programs, and Remote Desktop tunnels.
- Dashboard charts, first steps, and the most serious findings.
- Windows setup file that does not need Python.
- `.evtx` files open without extra packages. Large logs and captures are read in pieces.

### Changed
- Open several files at once from anywhere, by dropping them on the window or with Ctrl+O.
- Imports can be cancelled, and imported files removed.
- The event filter searches all events, not only the newest 5,000.
- The AI sees numbered labels such as `IP-1` in place of hidden addresses and names.

### Fixed
- Syslog files longer than one line were read as plain text, without host and user names.
- Clock times were taken for IPv6 addresses.
- Failed logins reported by PAM, Kerberos, and SQL Server were not counted.
- Findings without a user name were grouped under "None".

## [0.2.0] - 2026-12-29

### Added
- **Detections page** with 26 rules for logs and captures, mapped to MITRE ATT&CK. Evidence is scanned as soon as it is opened. Includes review status, filters, CSV export, adjustable sensitivity, and demo evidence.
- **AI assistant that can see SENTINEL**: it reads findings, imported logs, captures, tool results, and running tasks to answer, and can open pages, findings, and (after you approve) files. It can fill in a tool or lookup but not start it.
- AI providers: Google Gemini, Anthropic Claude, Groq, Mistral, DeepSeek, OpenRouter, and LM Studio, with a model list and saved settings.
- VirusTotal: links, several indicators at once, file hashing without uploading, engine results, and in-app key entry.
- Tool Center: search, filters, favorites, presets, time limits, extra arguments, custom program paths, your own tools, run history, export, and saving results as findings.
- Network: IPv6, VLAN, web requests, TLS server names, and cleartext login detection.
- Windows: SENTINEL appears in the Start menu, with its own icon and no console window.
- Readable HTML reports with a severity summary and an ATT&CK table.
- Ten read-only CLI adapters (**25 in total**): `capinfos`, `suricata` (offline PCAP replay), `gitleaks` (redacted), `ssdeep`, `readelf` (ELF hardening), `mmls`, `vol` (Volatility 3, `--offline`, listing plugins only), `ssh-keygen -l`, `gpg --verify`, and `wevtutil` (Windows Event Log queries).
- Adapters can declare an `install_hint`, extra `success_exit_codes`, and `directory` form fields, which open a folder picker.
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
- GitHub Actions CI matrix (Linux, macOS, Windows), issue/PR templates, `CONTRIBUTING.md`, and `SECURITY.md`.

### Fixed
- The app took several seconds longer to start because it looked for a local AI server each time.
- Unticked checkboxes were invisible in the light and dark themes.
- Buttons and tabs with "&" in their name showed an underscore instead.
- Tool Center lost inputs after each run, and its tool list was cut off.
- Cancelling a capture left the Network page unusable until restart.
- Recent files were never restored from the settings.
- CI: Linux jobs install the system libraries PySide6 needs (`libEGL.so.1` was missing, so no test ran), and fake-tool tests now work on Windows.
- `HashsumAdapter` returned a wrong digest for Windows paths, because `sha256sum` prefixes escaped lines with a backslash.
- Configuration Builder no longer writes Linux configs with CRLF line endings when run on Windows.
- Adapters launch the exact executable that was detected, refuse Windows `.bat`/`.cmd` wrappers (they pass arguments through `cmd.exe`), and tolerate output that is not valid UTF-8.
- `ClamscanAdapter` reported "failed" when a scan succeeded and found a signature.
- The Zeek output directory field opened a file picker instead of a folder picker.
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
