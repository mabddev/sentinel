# SENTINEL

Offline-first desktop cybersecurity analysis, investigation, tool-orchestration, and configuration platform.

## Project status

Milestones 1–7 complete (Foundation, Evidence/Log foundation, Network &
intelligence, Tool adapters & hash auditing, Configuration Builder,
Correlation & reports, AI & plugin ecosystem).

## Overview

SENTINEL is a cross-platform desktop application for Windows and Linux that provides a single graphical workspace for:

- Analyzing Windows and Linux logs
- Inspecting packet-capture files
- Identifying and auditing hashes
- Comparing indicators against local threat-intelligence datasets
- Identifying Tor exit-relay matches
- Optional online integrations (VirusTotal, AI providers)
- Launching installed command-line tools through controlled adapters
- Generating and applying system configuration files (only after explicit confirmation)

## Design goals

- Offline-first
- Cross-platform (Windows, Linux)
- Low-resource (usable on older dual-core hardware with 4 GB RAM)
- Modular with documented interfaces
- Safe-by-default (disruptive actions require explicit confirmation)
- Evidence-based, privacy-conscious, no hidden activity

## Technology

- Language: Python 3
- GUI: PySide6 / Qt (native desktop widgets, no browser engine)
- Database: SQLite (local, serverless)
- Packaging: platform-specific

See `SENTINEL_PROJECT_SPECIFICATION.md` for the full governing specification.

## Installation

SENTINEL installs into an isolated user virtual environment so it never modifies
your system Python packages (PEP 668 safe, no `sudo` or administrator rights
required). The installer places a `sentinel` launcher on your `PATH` so you can
run `sentinel` from any terminal without activating a virtual environment.

Requires **Python 3.9+**.

### Linux / macOS / WSL / BSD

From a local clone:

```sh
./install.sh
```

Or directly from GitHub:

```sh
curl -fsSL https://raw.githubusercontent.com/mabddev/sentinel/master/install.sh | sh
```

Useful flags:

- `./install.sh --editable` — editable install from local checkout
- `./install.sh --dev` — include `pytest` and `pytest-qt`
- `./install.sh --no-path` — skip shell profile `PATH` update
- `./install.sh --no-desktop` — skip Linux `.desktop` launcher creation
- `./install.sh --uninstall` — remove the isolated venv, launcher, and `.desktop` entry (preserves user data/settings/DB)

### Windows

From PowerShell in a local clone:

```powershell
.\install.ps1
```

Or double-click / run from Command Prompt:

```bat
install.bat
```

Useful flags: `-Editable`, `-Dev`, `-NoPath`, `-Uninstall`.

### Usage

After opening a new terminal:

```sh
sentinel            # Launch the desktop GUI
sentinel --version  # Verify installation without starting the GUI
sentinel --help     # Show CLI options
```

You can also run `python -m sentinel` or `python -m sentinel.app` inside any
environment where SENTINEL is installed.

## Development

This project uses a virtual environment to avoid modifying the system Python (PEP 668).

```sh
# Create and activate the virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -e ".[dev]"

# Run the application
sentinel
# (or: python -m sentinel)

# Run tests
pytest
```

## Repository layout

```
sentinel/
├── pyproject.toml
├── README.md
├── LICENSE
├── docs/
├── src/sentinel/
├── tests/
└── packaging/
```

Generated databases, caches, imported evidence, and user configuration are kept out of the source tree and version control.

## License

MIT License. See `LICENSE`.
