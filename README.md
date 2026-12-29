# SENTINEL

**Offline-first desktop cybersecurity analysis, investigation, tool-orchestration, and configuration platform.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![GUI: PySide6](https://img.shields.io/badge/GUI-PySide6%20%2F%20Qt-41CD52.svg)](https://doc.qt.io/qtforpython-6/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#installation)
[![Offline-First](https://img.shields.io/badge/mode-offline--first-0A66C2.svg)](#design-principles)
[![CI](https://github.com/mabddev/sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/mabddev/sentinel/actions/workflows/ci.yml)

SENTINEL brings log analysis, offline packet-capture inspection, hash identification & authorized auditing, local threat-intelligence matching, firewall/SSH configuration building, external CLI tool orchestration, correlation/reporting, and optional AI assistance into **one native desktop workspace** — built with PySide6 / Qt Widgets (no browser engine, no mandatory cloud backend, no GPU required).

---

## Features & Current UI Coverage

Every sidebar section is wired to a native desktop panel (no placeholder pages):

| Module | What works now | Notes / Status |
|---|---|---|
| **Dashboard** | Live SQLite counts, quick navigation, CLI tool readiness | Refreshes on demand (no polling) |
| **Log Analyzer** | Read-only import (JSON/JSONL, CSV, Syslog RFC 3164/5424 incl. `.gz`, plain text, Windows Event XML), parser override, SHA-256 provenance tab, non-destructive filter, raw record inspector | Binary `.evtx` requires optional `python-evtx` |
| **Network Forensics** | Streaming stdlib PCAP/PCAPNG parser, Conversations/DNS/Packets/Saved Captures tabs, IP/domain indicator extractor | Scapy/TShark optional |
| **Hash Intelligence** | Single & batch probabilistic format identification with ambiguity flags; authorized local Hashcat audit workflow (redacted by default) | Requires `hashcat` on `PATH` for auditing |
| **Threat Intelligence** | Import local Tor exit-relay snapshots & IOC lists (CSV/text), offline matching against stored events/conversations/DNS, persisted `tor_matches` table, opt-in consent-gated VirusTotal enrichment with local cache & rate limit | VirusTotal requires `SENTINEL_VT_KEY` and explicit consent; no automatic external lookups |
| **Configuration Builder** | UFW, nftables, firewalld, Windows Defender Firewall, and OpenSSH client/server forms, strict input validation, unified diff, export, backed-up apply with confirmation, and one-click rollback | Safe-by-default; no automatic system changes |
| **Tool Center** | Detects 15 optional CLI tools (`nmap`, `tshark`, `hashcat`, `john`, `yara`, `zeek`, `clamscan`, `exiftool`, `strings`, `tcpdump`, `journalctl`, `binwalk`, `openssl`, `file`, `sha256sum`), dynamic validated forms, exact argument-list preview (no shell interpolation), async Run/Cancel with timeout & authorization checks | Optional tools detected at runtime |
| **Investigations** | Findings table, manual finding entry, deterministic correlation engine, filterable timeline, JSON/HTML/PDF report export | PDF falls back to HTML if ReportLab/wkhtmltopdf absent |
| **AI Assistant & Plugins** | Live OpenAI-compatible & local Ollama completions (off GUI thread), endpoint/model/env-var config, explicit evidence picker, consent & sensitive-data redaction, hypothesis labeling, safe plugin manifest discovery & approval gating | API keys read from env vars only; plugins are metadata-only (no third-party code execution) |
| **Settings** | Low-resource mode, max concurrent jobs, live `system` / `light` / `dark` themes, log level, custom SQLite DB path | Credentials are never stored in `settings.json` |

See [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) for the full milestone-by-milestone breakdown of **what's done, what's partial, and what's left**.

---

## Installation

SENTINEL installs into an **isolated user virtual environment** so it never modifies your system Python packages (PEP 668 safe, no `sudo` or administrator rights required). The installer places a `sentinel` launcher on your `PATH` so you can run it from any terminal without activating a virtual environment.

**Requirement:** Python 3.9+

### Linux / macOS / WSL / BSD

From a local clone:

```sh
./install.sh
```

Or directly from GitHub:

```sh
curl -fsSL https://raw.githubusercontent.com/mabddev/sentinel/master/install.sh | sh
```

| Flag | Purpose |
|---|---|
| `--editable` / `-e` | Editable install from local source checkout |
| `--dev` | Install optional test dependencies (`pytest`, `pytest-qt`) |
| `--no-path` | Skip updating shell profile `PATH` |
| `--no-desktop` | Skip creating the Linux `.desktop` launcher entry |
| `--uninstall` | Remove isolated venv, launcher, and `.desktop` entry (keeps user data) |

### Windows

From PowerShell in a local clone:

```powershell
.\install.ps1
```

Or from Command Prompt / double-click:

```bat
install.bat
```

Supported flags: `-Editable`, `-Dev`, `-NoPath`, `-Uninstall`.

### Usage

After opening a new terminal:

```sh
sentinel            # Launch the desktop GUI
sentinel --version  # Print version without starting the GUI
sentinel --help     # Show CLI options
```

You can also run `python -m sentinel` or `python -m sentinel.app`.

---

## Design Principles

- **Offline-first:** Core parsing, searching, correlation, config generation, and reports run without internet access.
- **Safe-by-default:** Evidence files are opened read-only; active scans and hash audits require explicit authorization; config applies always create a timestamped backup and require confirmation.
- **No shell interpolation:** External CLI adapters always pass argument lists to `subprocess`.
- **Evidence-based:** Findings preserve provenance and distinguish observed facts from interpretations or AI hypotheses.
- **Low-resource:** Native Qt widgets, streaming parsers, bounded `QThreadPool` workers, zero polling timers, zero animations.

---

## Development

```sh
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# Run the app
sentinel

# Run the test suite (headless-safe)
QT_QPA_PLATFORM=offscreen pytest -v
```

### Repository Layout

```text
sentinel/
├── .github/                  # CI workflow, issue & PR templates
├── docs/
│   └── IMPLEMENTATION_STATUS.md
├── src/sentinel/
│   ├── app.py                # Application entrypoint & CLI flags
│   ├── __main__.py           # `python -m sentinel` support
│   ├── core/                 # Config, SQLite DB & migrations, JobManager, EventBus, logging
│   ├── models/               # NormalizedEvent, Finding, EvidenceRecord contracts
│   ├── modules/              # Logs, network, hashes, adapters, config_builder, correlation, AI, plugins
│   └── gui/                  # Native PySide6 theme, shared widgets, and all 10 module panels
├── tests/                    # Unit & headless Qt GUI tests + synthetic fixtures
├── install.sh                # Linux/macOS/WSL/BSD isolated installer
├── install.ps1 / install.bat # Windows isolated installer
├── pyproject.toml
├── CONTRIBUTING.md
├── SECURITY.md
└── CHANGELOG.md
```

Generated databases, logs, caches, imported evidence, and user configuration live in the platform app-data directory outside the source tree.

---

## Documentation

- [`SENTINEL_PROJECT_SPECIFICATION.md`](SENTINEL_PROJECT_SPECIFICATION.md) — Governing project specification & roadmap
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) — Detailed progress matrix (done vs partial vs remaining)
- [`CHANGELOG.md`](CHANGELOG.md) — Release and change history
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contributor guidelines
- [`SECURITY.md`](SECURITY.md) — Vulnerability reporting & security design commitments

## License

MIT License — see [`LICENSE`](LICENSE).
