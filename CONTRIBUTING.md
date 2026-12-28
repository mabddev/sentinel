# Contributing to SENTINEL

Thank you for contributing to SENTINEL!

## Core principles
Every contribution should respect the project principles in [`SENTINEL_PROJECT_SPECIFICATION.md`](SENTINEL_PROJECT_SPECIFICATION.md):

- **Offline-first:** Core features must work without internet access.
- **Cross-platform:** Keep Linux, macOS, and Windows paths/APIs portable.
- **Low-resource:** Avoid blocking the Qt event loop, unnecessary polling timers, heavy animations, or loading large captures into RAM.
- **Safe-by-default:** Never use shell interpolation for user-supplied subprocess arguments; require explicit confirmation before system modifications or external data transmission.
- **Evidence-based:** Preserve source provenance and separate observed facts from interpretations or AI hypotheses.

## Development setup

```sh
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running tests

```sh
QT_QPA_PLATFORM=offscreen pytest -v
```

## Pull requests
- Keep changes focused and add unit tests for new behavior or bug fixes.
- Use synthetic or redacted fixtures in `tests/fixtures/` — never commit real logs, captures, databases, or secrets.
- Verify `sh -n install.sh` if you modify the Unix installer.
