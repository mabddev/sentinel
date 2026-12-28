# SENTINEL

Offline-first desktop cybersecurity analysis, investigation, tool-orchestration, and configuration platform.

## Project status

Milestones 1–5 complete (Foundation, Evidence/Log foundation, Network &
intelligence, Tool adapters & hash auditing, Configuration Builder).
Milestone 6 (Correlation & reports) in progress.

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

## Development

This project uses a virtual environment to avoid modifying the system Python (PEP 668).

```sh
# Create and activate the virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -e ".[dev]"

# Run the application
python -m sentinel.app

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
